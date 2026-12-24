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
//! | Objects, and none marked, or more than one | [`Why`]. `/` is damaged for this run |
//! | Something is missing: the store's own list is damaged | The search is made again, [`TRIES`] in all. Then the one root that was seen is used, and without one `/` is damaged for this run |
//!
//! **An empty root never hides a lost one.** It is made only where there is
//! nothing at all, by a search that came to its end. A run in which the store
//! once said that something is missing makes none, whatever a later search
//! says.
//!
//! **What fails is tried again.** Between two tries there is always a wait.
//!
//! - A search whose list fails, or has something missing, begins anew within
//!   the same [bounds](CALLS), and keeps a root that it has seen. An object
//!   that can't be reverted or looked at after [`TRIES`] is passed over.
//! - **A search that can't come to its end takes the one root that it saw,**
//!   after [`TRIES`] failures or at a bound ([`Told::FoundIncomplete`]). What
//!   it couldn't look at may be another manager's, and says nothing of the
//!   directories. Without a root it goes on, and makes none. Two marked
//!   ones are too many, also in a search that has no end.
//! - One that took too long or too many calls comes again after [`REST_MS`],
//!   and `/` isn't ready until then.
//! - A directory at which the store fails gets [`TRIES`]. A root that
//!   couldn't be made is looked for again, since something of it may be left.
//!
//! **A store that is slow hasn't failed.** What a piece has no time for, the
//! next one goes on with, at the same object or page. Only after
//! [`STALLED_MS`] without any progress is a directory passed over.
//!
//! **What was passed over comes back.** Every [`REST_MS`] one of the
//! directories at which the store failed is looked at. If it can be read, the
//! program ends itself for it ([`Told::ReadAgain`]), and its next run reads
//! all of them.

use aspis_call::limits::Timing;
use aspis_object_id::{Class, ObjectId, Uuid};

use crate::{
    stored::{Backing, LISTED, NotDone, Outcome, Search, Unread},
    tree::{DirId, Read, Refused, Tree, store_root},
};

/// How long after a question for the authority the next one is asked, in
/// milliseconds, as are all of these.
pub const ASK_AGAIN_MS: u64 = 2_000;
/// How long after a failure the store is asked again.
pub const TRY_AGAIN_MS: u64 = 5_000;
/// How often a directory at which the store fails is read. After that it
/// answers [`Refused::StorageFailed`] until the service starts again. An
/// object that the search can't look at gets as many.
pub const TRIES: u8 = 3;
/// How long a directory is waited for while the store has no time for any of
/// it.
pub const STALLED_MS: u64 = 600_000;
/// How long the start rests before it tries again what it had given up.
pub const REST_MS: u64 = 600_000;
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

/// Why a search came to nothing. After [`Why::Calls`] and [`Why::Time`] there
/// is another. After the others `/` is damaged for this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The store's list of objects is damaged, and what can be read of it has
    /// no root.
    Damaged,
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
    /// The store failed in the search, which goes on or begins anew.
    SearchFailed,
    /// The store has no time. The start goes on as it finds some.
    Slow,
    /// This is the root directory's object.
    Found([u8; 32]),
    /// The same, by a search that couldn't look at everything.
    FoundIncomplete([u8; 32]),
    /// It is new.
    Made([u8; 32]),
    /// It surely wasn't made, and is tried again.
    NotMade(NotDone),
    /// This directory can't be used.
    Unusable(DirId, Refused),
    /// All are read. So many directories are stored, and of the objects that
    /// the search found no entry leads to so many. They may belong to a
    /// directory that is damaged, so they stay.
    Ready {
        directories: u32,
        others: u32,
    },
    GaveUp(Why),
    /// The store failed at this directory, and gives it now. The program ends
    /// itself, and its next run reads it.
    ReadAgain(DirId),
    /// Nobody knows whether the root was made. The program ends itself
    /// ([`Tree::is_unsure`]).
    Unsure,
}

/// What a search has found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Found {
    objects: u32,
    /// Those of them that couldn't be looked at.
    unread: u32,
    roots: u32,
    root: [u8; 32],
    /// The store said that there may be more, which it can't list.
    missing: bool,
    /// The root that was seen before the search began anew, until it is seen
    /// again.
    before: Option<[u8; 32]>,
}

impl Found {
    const NONE: Found = Found {
        objects: 0,
        unread: 0,
        roots: 0,
        root: [0; 32],
        missing: false,
        before: None,
    };

    fn has(&mut self, root: &[u8; 32]) {
        if self.before == Some(*root) {
            self.before = None;
        }
        self.roots += 1;
        self.root = *root;
    }

    /// The same with the root of before among those that were seen.
    fn all(mut self) -> Found {
        if let Some(root) = self.before.take() {
            self.has(&root);
        }
        self
    }

    /// What stays of these when the search begins anew: the one root.
    fn anew(self) -> Found {
        Found {
            before: (self.roots == 1).then_some(self.root),
            ..Found::NONE
        }
    }
}

/// The objects of the last call of a search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Batch {
    ids: [[u8; 32]; LISTED],
    count: usize,
    /// How many of them were looked at.
    at: usize,
    /// There are none after these.
    last: bool,
    /// The next call goes on after these.
    begun: bool,
}

impl Batch {
    const NONE: Batch = Batch {
        ids: [[0; 32]; LISTED],
        count: 0,
        at: 0,
        last: false,
        begun: false,
    };

    fn is_done(&self) -> bool {
        self.at >= self.count
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Finding {
        calls: u32,
        /// The count at which the search has taken too long.
        end: u64,
        found: Found,
        /// The calls for a list that failed, and the lists with something
        /// missing.
        failures: u8,
        /// The tries of the object that is next.
        tries: u8,
    },
    Making,
    Reading {
        tries: u8,
        /// The count until which something has to come of this directory.
        end: u64,
    },
    /// The tree is read, but for some directories at which the store failed.
    /// This one was looked at last, up to this page if it isn't 0.
    Resting {
        last: Option<DirId>,
        page: u32,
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
    /// The objects that are listed and not all looked at.
    batch: Batch,
    /// The objects that were found.
    objects: u32,
    /// An object of the service that is no directory's.
    strange: Option<[u8; 32]>,
    /// The searches of this run that ended with something missing.
    gaps: u8,
    /// What was told, a bit for each cause.
    told: u8,
}

/// The causes that are told once.
const NO_AUTHORITY: u8 = 1;
const SEARCH_FAILED: u8 = 2;
const NOT_MADE: u8 = 4;
const SLOW: u8 = 8;
const TOO_LONG: u8 = 16;
const TOO_MANY_CALLS: u8 = 32;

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
            batch: Batch::NONE,
            objects: 0,
            strange: None,
            gaps: 0,
            told: 0,
        }
    }

    /// The count from which on the next piece is wanted. None when the start
    /// is over, whether or not `/` can be used, and nothing is left to look
    /// at.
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

    /// The tree has a directory at which the store failed, also after the
    /// start: it is looked at when this one has rested.
    pub(crate) fn has_failed(&mut self, now: u64) {
        if self.state == State::Over {
            self.rest();
            self.due = self.after(now, REST_MS);
        }
    }

    fn rest(&mut self) {
        self.state = State::Resting {
            last: None,
            page: 0,
        };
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
            State::Finding { .. } => self.find(tree, store, now()),
            State::Making => self.make(tree, store, now()),
            State::Reading { tries, end } => self.read(tree, store, (tries, end), &now),
            State::Resting { last, page } => self.look_again(tree, store, (last, page)),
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
        self.batch = Batch::NONE;
        self.state = State::Finding {
            calls: 0,
            end: self.after(now, SEARCH_MS),
            found: Found::NONE,
            failures: 0,
            tries: 0,
        };
    }

    /// The next pieces read the tree.
    fn reads(&mut self, now: u64) {
        self.state = State::Reading {
            tries: 0,
            end: self.after(now, STALLED_MS),
        };
    }

    /// Looks at the objects that are listed, or at the next ones, and says
    /// what comes after the last.
    fn find<S: Search, const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        store: &mut S,
        now: u64,
    ) -> (Told, u64) {
        let State::Finding {
            mut calls,
            end,
            mut found,
            mut failures,
            mut tries,
        } = self.state
        else {
            return (Told::Nothing, 0);
        };
        if now >= end {
            return self.ends_early(tree, Why::Time, found, now);
        }
        let lists = self.batch.is_done() && !self.batch.last;
        if lists && calls >= CALLS {
            return self.ends_early(tree, Why::Calls, found, now);
        }
        calls += u32::from(lists);
        let at = self.batch.at;
        let (told, wait) = match self.look(store, &mut found) {
            Ok(true) if found.missing && found.objects <= OBJECTS => {
                self.gaps = self.gaps.saturating_add(1);
                failures = failures.saturating_add(1);
                found = match self.search_again(tree, found, failures, now) {
                    Ok(found) => found,
                    Err(over) => return over,
                };
                (self.once(SEARCH_FAILED, Told::SearchFailed), TRY_AGAIN_MS)
            }
            Ok(true) => return self.looked(tree, found, (calls, end), now),
            Ok(false) => {
                tries = 0;
                (Told::Nothing, 0)
            }
            Err(e) => {
                if self.batch.at > at {
                    tries = 0;
                }
                if !self.batch.is_done() {
                    // At one object, which has its tries. The others wait.
                    tries += u8::from(e != Unread::Busy);
                    if tries >= TRIES {
                        tries = 0;
                        found.objects += 1;
                        found.unread += 1;
                        self.batch.at += 1;
                    }
                } else {
                    // Nobody knows where the store's place is.
                    failures = failures.saturating_add(u8::from(e != Unread::Busy));
                    found = match self.search_again(tree, found, failures, now) {
                        Ok(found) => found,
                        Err(over) => return over,
                    };
                }
                match e {
                    Unread::Busy => (self.once(SLOW, Told::Slow), TRY_AGAIN_MS),
                    _ => (self.once(SEARCH_FAILED, Told::SearchFailed), TRY_AGAIN_MS),
                }
            }
        };
        if found.objects > OBJECTS {
            return self.ends_early(tree, Why::Objects, found, now);
        }
        self.state = State::Finding {
            calls,
            end,
            found,
            failures,
            tries,
        };
        (told, wait)
    }

    /// A search ended before it had listed everything, and so many have so far.
    /// It gives what the next one begins with, or what comes instead of that.
    fn search_again<const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        found: Found,
        failures: u8,
        now: u64,
    ) -> Result<Found, (Told, u64)> {
        self.batch = Batch::NONE;
        let all = found.all();
        match all.roots {
            // A device that fails may work again, and damage stays.
            0 if self.gaps >= TRIES => Err(self.give_up(tree, Why::Damaged)),
            1 if failures >= TRIES => Err(self.found_incomplete(tree, all, now)),
            0 | 1 => Ok(all.anew()),
            roots => Err(self.give_up(tree, Why::Marked { roots })),
        }
    }

    /// Every object was looked at.
    fn looked<const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        found: Found,
        (calls, end): (u32, u64),
        now: u64,
    ) -> (Told, u64) {
        let found = found.all();
        if found.objects > OBJECTS {
            return self.ends_early(tree, Why::Objects, found, now);
        }
        match (found.roots, found.objects) {
            // What was missing before may be the root.
            (0, 0) if self.gaps > 0 => self.give_up(tree, Why::Damaged),
            (0, 0) => {
                self.state = State::Making;
                (Told::Nothing, 0)
            }
            (0, _) if found.unread > 0 => {
                // One of those may be the root.
                self.search(now);
                if let State::Finding {
                    calls: c, end: e, ..
                } = &mut self.state
                {
                    (*c, *e) = (calls, end);
                }
                (self.once(SEARCH_FAILED, Told::SearchFailed), TRY_AGAIN_MS)
            }
            (1, _) if found.unread > 0 => self.found_incomplete(tree, found, now),
            (1, _) => {
                self.found(tree, found, now);
                (Told::Found(found.root), 0)
            }
            (0, objects) => self.give_up(tree, Why::NoneMarked { objects }),
            (roots, _) => self.give_up(tree, Why::Marked { roots }),
        }
    }

    fn found<const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        found: Found,
        now: u64,
    ) {
        self.objects = found.objects;
        tree.has_root(&found.root);
        self.reads(now);
    }

    fn found_incomplete<const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        found: Found,
        now: u64,
    ) -> (Told, u64) {
        self.found(tree, found, now);
        (Told::FoundIncomplete(found.root), 0)
    }

    /// A search has come to a bound before its end.
    fn ends_early<const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        why: Why,
        found: Found,
        now: u64,
    ) -> (Told, u64) {
        let found = found.all();
        let cause = match why {
            _ if found.roots == 1 => return self.found_incomplete(tree, found, now),
            _ if found.roots > 1 => {
                return self.give_up(tree, Why::Marked { roots: found.roots });
            }
            Why::Time => TOO_LONG,
            Why::Calls => TOO_MANY_CALLS,
            why => return self.give_up(tree, why),
        };
        self.search(self.after(now, REST_MS));
        (self.once(cause, Told::GaveUp(why)), REST_MS)
    }

    /// Nothing in this run can find the root.
    fn give_up<const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        why: Why,
    ) -> (Told, u64) {
        tree.give_up();
        self.state = State::Over;
        (Told::GaveUp(why), 0)
    }

    /// Reads one directory, or some of it.
    fn read<B: Backing, const E: usize, const D: usize, const L: usize, const SLOTS: usize>(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        store: &mut B,
        (tries, end): (u8, u64),
        now: &impl Fn() -> u64,
    ) -> (Told, u64) {
        let (told, wait) = match tree.read_next(store) {
            Read::One(dir, r) => {
                self.reads(now());
                return (r.err().map_or(Told::Nothing, |e| Told::Unusable(dir, e)), 0);
            }
            Read::All => {
                self.state = State::Over;
                let wait = if tree.next_failed(None).is_some() {
                    self.rest();
                    REST_MS
                } else {
                    0
                };
                let others = self.objects.saturating_sub(tree.objects() as u32);
                let directories = tree.stored() as u32;
                let told = Told::Ready {
                    directories,
                    others,
                };
                return (told, wait);
            }
            Read::Later { got: true, .. } => {
                let end = self.after(now(), STALLED_MS);
                self.state = State::Reading { tries, end };
                (self.once(SLOW, Told::Slow), 0)
            }
            Read::Later { .. } if now() < end => (self.once(SLOW, Told::Slow), TRY_AGAIN_MS),
            Read::Again(_) if tries + 1 < TRIES => {
                let tries = tries + 1;
                self.state = State::Reading { tries, end };
                (Told::Nothing, TRY_AGAIN_MS)
            }
            Read::Later { dir, .. } | Read::Again(dir) => {
                tree.leave_next();
                self.reads(now());
                (Told::Unusable(dir, Refused::StorageFailed), 0)
            }
        };
        (told, wait)
    }

    /// Looks at one directory at which the store failed.
    fn look_again<
        B: Backing,
        const E: usize,
        const D: usize,
        const L: usize,
        const SLOTS: usize,
    >(
        &mut self,
        tree: &mut Tree<E, D, L, SLOTS>,
        store: &mut B,
        (last, page): (Option<DirId>, u32),
    ) -> (Told, u64) {
        let same = last.filter(|_| page > 0);
        let Some(dir) = same.or_else(|| tree.next_failed(last)) else {
            self.state = State::Over;
            return (Told::Nothing, 0);
        };
        let (page, wait) = match tree.would_read(store, dir, page) {
            Ok(true) => {
                self.state = State::Over;
                return (Told::ReadAgain(dir), 0);
            }
            // Slow, but it gets on.
            Err(to) if to > page => (to, TRY_AGAIN_MS),
            Ok(false) | Err(_) => (0, REST_MS),
        };
        self.state = State::Resting {
            last: Some(dir),
            page,
        };
        (Told::Nothing, wait)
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
                self.reads(now);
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

    /// Lists the next objects, if all of the last were looked at, and looks at
    /// each. Whether that was the last. After an error the next call goes on
    /// where this one stopped: at an object, or at the list if none is left.
    fn look<S: Search>(&mut self, store: &mut S, found: &mut Found) -> Result<bool, Unread> {
        store.begin().map_err(|e| match e {
            NotDone::Busy => Unread::Busy,
            _ => Unread::Failed,
        })?;
        let batch = &mut self.batch;
        if batch.is_done() && !batch.last {
            let part = store.objects(!batch.begun, &mut batch.ids)?;
            (batch.begun, batch.at) = (true, 0);
            (batch.count, batch.last) = (part.count.min(LISTED), part.done);
            found.missing |= part.missing;
        }
        while let Some(id) = batch.ids.iter().take(batch.count).nth(batch.at) {
            if ObjectId::from_octets(*id).class() != Class::DIRECTORY {
                self.strange = self.strange.or(Some(*id));
                found.objects += 1;
            } else {
                store.revert(id).map_err(|e| match e {
                    NotDone::Busy => Unread::Busy,
                    _ => Unread::Failed,
                })?;
                // One that nobody committed was none.
                if let Some(marked) = store.is_marked(id)? {
                    found.objects += 1;
                    if marked {
                        found.has(id);
                    }
                }
            }
            batch.at += 1;
        }
        Ok(batch.last)
    }
}
