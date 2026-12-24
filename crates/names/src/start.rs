// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the name service starts over a store (ADR 0078, rule 11): it waits for
//! the node's authority, finds its root directory or makes it once, and reads
//! the directories.
//!
//! **In pieces.** The service answers calls from its first moment, and the
//! boot waits for none of this. So a program's loop makes one piece at a time
//! ([`Start::piece`], and `server::turn`, which is such a loop's turn) and
//! serves whoever calls in between, up to [`MESSAGES`] calls.
//! [`Start::due`] says when the next piece is wanted. No piece takes longer
//! than a change ([`Backing::begin`](crate::stored::Backing::begin)).
//!
//! **The root has a mark** ([`MARK`](crate::stored::MARK)), an attribute of
//! its object, and is found by it among the service's own objects. So neither
//! a new authority loses it nor a volume that comes back without the key
//! slot. Each object is reverted before it counts: the last run may have
//! ended in the middle of a change, and one that nobody committed is gone
//! then.
//!
//! | What is found, once all were listed | What happens |
//! |---|---|
//! | No object | A root is made: its object, its header and its mark, in one commit |
//! | One marked | It is the root, and the tree is read from it |
//! | Objects, and none marked, or more than one | [`Why`]. `/` stays unavailable for this run |
//!
//! **An empty root never hides a lost one.** It is made only where there is
//! nothing at all, by a search that came to its end.
//!
//! **What fails is tried again.** A call that fails has the search begin
//! anew, within the same [bounds](CALLS). A directory at which the store fails
//! gets [`TRIES`]. A root that couldn't be made is looked for again, since
//! something of it may be left. Between two tries there is always a wait.

use aspis_call::limits::Timing;
use aspis_object_id::{Class, ObjectId, Uuid};

use crate::{
    stored::{LISTED, NotDone, Outcome, Search},
    tree::{DirId, Read, Refused, Tree, store_root},
};

/// How long after a question for the authority the next one is asked, in
/// milliseconds, as are all of these.
pub const ASK_AGAIN_MS: u64 = 2_000;
/// How long after a failure the store is asked again.
pub const TRY_AGAIN_MS: u64 = 5_000;
/// How often a directory at which the store fails is read. After that it
/// answers [`Refused::StorageFailed`] until the service starts again.
pub const TRIES: u8 = 3;
/// The calls to list objects of one search, with those that failed.
pub const CALLS: u32 = 1_024;
/// How long one search may take.
pub const SEARCH_MS: u64 = 600_000;
/// The most objects of its own that one search takes. The tables hold fewer
/// than a tenth.
pub const OBJECTS: u32 = 1_024;
/// The messages that a loop serves at most while a piece is due.
pub const MESSAGES: u8 = 32;

/// Who knows the node's authority: the key service, on a node.
pub trait Authority {
    /// The authority that the node has now. None while it has none, or if
    /// there is no answer. It is asked every [`ASK_AGAIN_MS`], so one question
    /// has a limit on its time.
    fn node(&mut self) -> Option<Uuid>;
}

/// Why `/` stays unavailable for this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// There are so many objects, and none has the mark.
    NoneMarked { objects: u32 },
    /// More than one has it.
    Marked { roots: u32 },
    /// The search didn't end within [`CALLS`].
    Calls,
    /// Nor within [`SEARCH_MS`].
    Time,
    /// It found more than [`OBJECTS`].
    Objects,
}

/// What a piece came to, for the log. What happens again and again is said
/// once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    Nothing,
    /// The node has no authority yet.
    NoAuthority,
    Authority(Uuid),
    /// The store failed in the search, which begins anew.
    SearchFailed,
    /// This is the root directory's object.
    Found([u8; 32]),
    /// It is new.
    Made([u8; 32]),
    /// It surely wasn't made, and is tried again.
    NotMade(NotDone),
    /// This directory can't be used.
    Unusable(DirId, Refused),
    /// All are read. So many directories are stored, and there are so many
    /// objects that no entry leads to. They may belong to a directory that is
    /// damaged, so they stay.
    Ready {
        directories: u32,
        others: u32,
    },
    GaveUp(Why),
    /// Nobody knows whether the root was made. The program ends itself
    /// ([`Tree::is_unsure`]).
    Unsure,
}

/// What a search has found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Found {
    /// There is none before the first call, and after a failure.
    begun: bool,
    objects: u32,
    roots: u32,
    root: [u8; 32],
}

impl Found {
    const NONE: Found = Found {
        begun: false,
        objects: 0,
        roots: 0,
        root: [0; 32],
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Finding {
        calls: u32,
        /// The count at which the search has taken too long.
        end: u64,
        found: Found,
    },
    Making,
    Reading {
        tries: u8,
    },
    Over,
}

/// The start of one run (module docs).
#[derive(Debug)]
pub struct Start {
    timing: Timing,
    state: State,
    /// The count from which on the next piece is wanted.
    due: u64,
    /// The messages served since then.
    messages: u8,
    /// The ID that a new root gets, once there is one. It is kept, so that no
    /// try takes another number.
    new: Option<[u8; 32]>,
    /// The objects that were found.
    objects: u32,
    /// An object of the service that is no directory's.
    strange: Option<[u8; 32]>,
    /// What was told, a bit for each cause.
    told: u8,
}

/// The causes that are told once.
const NO_AUTHORITY: u8 = 1;
const SEARCH_FAILED: u8 = 2;
const NOT_MADE: u8 = 4;

impl Start {
    /// For a tree after [`Tree::start_waiting`]. The first piece is due at
    /// once.
    pub const fn new(timing: Timing) -> Start {
        Start {
            timing,
            state: State::Waiting,
            due: 0,
            messages: 0,
            new: None,
            objects: 0,
            strange: None,
            told: 0,
        }
    }

    /// The count from which on the next piece is wanted. None when the start
    /// is over, whether or not `/` can be used.
    pub fn due(&self) -> Option<u64> {
        (self.state != State::Over).then_some(self.due)
    }

    /// Says that a message was served, at this count. True when the next piece
    /// comes before another message.
    pub fn served(&mut self, now: u64) -> bool {
        if self.due().is_none_or(|due| now < due) {
            return false;
        }
        self.messages = self.messages.saturating_add(1);
        self.messages >= MESSAGES
    }

    /// An object of the service that isn't of the class `directory`, if the
    /// search met one. It is never taken for a root, nor touched.
    pub fn strange(&self) -> Option<&[u8; 32]> {
        self.strange.as_ref()
    }

    /// Makes the next piece. `now` gives the node's virtual count.
    pub fn piece<S: Search, const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        store: &mut S,
        authority: &mut impl Authority,
        now: impl Fn() -> u64,
    ) -> Told {
        self.messages = 0;
        let (told, wait) = match self.state {
            State::Waiting => match authority.node() {
                Some(node) => {
                    tree.has_authority(&node);
                    store.has_authority(&node);
                    self.search(now());
                    (Told::Authority(node), 0)
                }
                None => (self.once(NO_AUTHORITY, Told::NoAuthority), ASK_AGAIN_MS),
            },
            State::Finding { calls, end, found } => {
                self.find(tree, store, (calls, end, found), now())
            }
            State::Making => self.make(tree, store, now()),
            State::Reading { tries } => match tree.read_next(store, tries + 1 >= TRIES) {
                Read::Again(_) => {
                    self.state = State::Reading { tries: tries + 1 };
                    (Told::Nothing, TRY_AGAIN_MS)
                }
                Read::One(dir, r) => {
                    self.state = State::Reading { tries: 0 };
                    (r.err().map_or(Told::Nothing, |e| Told::Unusable(dir, e)), 0)
                }
                Read::All => {
                    self.state = State::Over;
                    let directories = tree.stored() as u32;
                    let others = self.objects.saturating_sub(directories);
                    (
                        Told::Ready {
                            directories,
                            others,
                        },
                        0,
                    )
                }
            },
            State::Over => (Told::Nothing, 0),
        };
        self.due = self.after(now(), wait);
        told
    }

    fn after(&self, now: u64, ms: u64) -> u64 {
        now.saturating_add(self.timing.counts(ms * 1_000_000))
    }

    /// Says something that was never said.
    fn once(&mut self, cause: u8, told: Told) -> Told {
        let new = self.told & cause == 0;
        self.told |= cause;
        if new { told } else { Told::Nothing }
    }

    /// The next piece begins a search.
    fn search(&mut self, now: u64) {
        self.state = State::Finding {
            calls: 0,
            end: self.after(now, SEARCH_MS),
            found: Found::NONE,
        };
    }

    fn give_up(&mut self, why: Why) -> (Told, u64) {
        self.state = State::Over;
        (Told::GaveUp(why), 0)
    }

    /// One call for the next objects, and what comes after the last.
    fn find<S: Search, const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        store: &mut S,
        (calls, end, mut found): (u32, u64, Found),
        now: u64,
    ) -> (Told, u64) {
        if now >= end {
            return self.give_up(Why::Time);
        }
        if calls >= CALLS {
            return self.give_up(Why::Calls);
        }
        let mut finding = |found| {
            self.state = State::Finding {
                calls: calls + 1,
                end,
                found,
            };
        };
        let Some(done) = look(store, &mut found, &mut self.strange) else {
            finding(Found::NONE);
            let told = self.once(SEARCH_FAILED, Told::SearchFailed);
            return (told, TRY_AGAIN_MS);
        };
        if found.objects > OBJECTS {
            return self.give_up(Why::Objects);
        }
        if !done {
            finding(found);
            return (Told::Nothing, 0);
        }
        self.objects = found.objects;
        match (found.roots, found.objects) {
            (0, 0) => {
                self.state = State::Making;
                (Told::Nothing, 0)
            }
            (1, _) => {
                tree.has_root(&found.root);
                self.state = State::Reading { tries: 0 };
                (Told::Found(found.root), 0)
            }
            (0, objects) => self.give_up(Why::NoneMarked { objects }),
            (roots, _) => self.give_up(Why::Marked { roots }),
        }
    }

    /// Makes the root, of which nothing is there.
    fn make<S: Search, const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        store: &mut S,
        now: u64,
    ) -> (Told, u64) {
        // Whatever is left of a try, the search finds it.
        self.search(now);
        let new = match store.begin() {
            Ok(()) => self.new.map_or_else(|| store.fresh(), Ok),
            Err(e) => Err(e),
        };
        let id = match new {
            Ok(id) if tree.may_be_new(&id) => id,
            Ok(_) => {
                return (
                    self.once(NOT_MADE, Told::NotMade(NotDone::Failed)),
                    TRY_AGAIN_MS,
                );
            }
            Err(e) => return (self.once(NOT_MADE, Told::NotMade(e)), TRY_AGAIN_MS),
        };
        self.new = Some(id);
        match store_root(store, &id) {
            Outcome::Done => {
                self.objects = 1;
                tree.has_root(&id);
                self.state = State::Reading { tries: 0 };
                (Told::Made(id), 0)
            }
            Outcome::Not(e) => (self.once(NOT_MADE, Told::NotMade(e)), TRY_AGAIN_MS),
            Outcome::Unknown => {
                tree.now_unsure();
                self.state = State::Over;
                (Told::Unsure, 0)
            }
        }
    }
}

/// Makes one call of a search, and looks at each object that it gives.
/// Whether that was the last. None if the store failed.
fn look<S: Search>(
    store: &mut S,
    found: &mut Found,
    strange: &mut Option<[u8; 32]>,
) -> Option<bool> {
    store.begin().ok()?;
    let mut ids = [[0; 32]; LISTED];
    let (count, done) = store.objects(!found.begun, &mut ids).ok()?;
    found.begun = true;
    for id in ids.iter().take(count) {
        if ObjectId::from_octets(*id).class() != Class::DIRECTORY {
            *strange = strange.or(Some(*id));
            found.objects += 1;
            continue;
        }
        store.revert(id).ok()?;
        // One that nobody committed was none.
        let Some(marked) = store.is_marked(id).ok()? else {
            continue;
        };
        found.objects += 1;
        if marked {
            found.roots += 1;
            found.root = *id;
        }
    }
    Some(done)
}
