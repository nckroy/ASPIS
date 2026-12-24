// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A store of directories in memory, what a tree has of one, and a script of
//! both, for the crate's tests and the fuzz target `names-stored`.
//!
//! [`Memory`] is a [`Backing`] that keeps committed and uncommitted pages
//! apart, and fails when it is told to ([`Faults`]). [`dump`] says all that
//! anybody could ask a tree, and [`agrees`] whether a tree that was read says
//! the same as the one that wrote it.
//!
//! **A script** ([`Script::read`], [`Script::write`]) is what a store has,
//! and changes:
//!
//! - an octet of the number of objects, 1 to 4, in its low two bits. The
//!   first is the root, [`directory`]`(0)`, and the others are
//!   `directory(1)` to `directory(3)`;
//! - for each, how many pages it has, modulo 7. A [`Little`] tree takes 5;
//! - pieces, until an octet with its high bit set: the object, the page, the
//!   place in the page and the length, each a big-endian `u16` modulo 4096
//!   and 1025, and as many octets, which stand there as they are;
//! - and changes of four octets each, as [`Script::changes`] says.
//!
//! What a script lacks at its end reads as zeros, but no change begins there.

extern crate std;

use std::{
    boxed::Box,
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    format,
    rc::Rc,
    string::String,
    vec,
    vec::Vec,
};

use aspis_interfaces::aspis::directory::record::v1::{consts, types};
use aspis_manager::feed::MemberKind;
use aspis_object_id::{Class, ObjectId, Random, Uuid, well_known};
use idl_rt::wire::EncodeCx;

use crate::{
    stored::{
        Backing, IN_PAGE, LISTED, Listed, NotDone, Outcome, PAGE, SLOT, Search, Unread, get, pages,
        put,
    },
    tree::{Changed, DirId, Found, Refused, Tree},
};

pub type Page = [u8; PAGE];
type Id = [u8; 32];

/// A node's authority.
pub fn node() -> Uuid {
    Uuid::v8_from_hash(&[0x23; 16])
}

/// An ID that the node made.
pub fn minted(class: Class, n: u64) -> Id {
    let sequence = ObjectId::FIRST_MINTED + n;
    let random = Random::from_octets([7; 5]);
    ObjectId::from_parts(node(), sequence, ObjectId::VERSION_1, class, random).octets()
}

/// The ID of a directory. The first is the root's.
pub fn directory(n: u64) -> Id {
    minted(Class::DIRECTORY, n)
}

/// What fails in a call of a [`Memory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// This call, and nothing else.
    Fails,
    NoSpace,
    /// The store has no time for this call. A revert is owed then, and made
    /// when something else begins.
    Busy,
    /// The page isn't what was written.
    Damaged,
    /// The store stops in this call. If it is a commit, nobody is told
    /// whether it was made, and `made` says it here.
    Stops {
        made: bool,
    },
    /// The same of a commit, but the store goes on. Any other call fails.
    Unknown {
        made: bool,
    },
}

/// When a [`Memory`] fails, and what it was asked for. A test keeps one
/// handle, and the tree has the store.
#[derive(Debug, Default)]
pub struct Faults {
    /// The call that fails, counted from now, and whether each after it does.
    next: Cell<Option<(u64, Fault, bool)>>,
    pub calls: Cell<u64>,
    pub reads: Cell<u64>,
    pub commits: Cell<u64>,
    /// The list of objects is damaged.
    pub gap: Cell<Option<Gap>>,
}

/// A part of the list of objects that is damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    /// It has the IDs from this one on.
    pub from: Id,
    /// Those from here on are listed again. None: a search ends at the gap.
    pub to: Option<Id>,
    /// After so many searches there is no damage any more.
    pub searches: u32,
}

impl Faults {
    /// Makes the call after the next `after` calls fail.
    pub fn after(&self, after: u64, fault: Fault) {
        self.next.set(Some((after, fault, false)));
    }

    /// The same, and every call after it.
    pub fn from(&self, after: u64, fault: Fault) {
        self.next.set(Some((after, fault, true)));
    }

    /// Ends every fault. True if there was one that nothing had met.
    pub fn end(&self) -> bool {
        self.next.take().is_some()
    }

    fn call(&self) -> Option<Fault> {
        self.calls.set(self.calls.get() + 1);
        let (after, fault, lasts) = self.next.get()?;
        if after > 0 {
            self.next.set(Some((after - 1, fault, lasts)));
            return None;
        }
        if !lasts {
            self.next.set(None);
        }
        Some(fault)
    }
}

/// An object's pages, and whether it has the mark of a root.
#[derive(Debug, Clone, Default)]
struct Object {
    pages: Vec<Rc<Page>>,
    marked: bool,
}

/// A store in memory.
#[derive(Clone)]
pub struct Memory {
    committed: BTreeMap<Id, Object>,
    /// What isn't committed. None is an object that was deleted.
    working: BTreeMap<Id, Option<Object>>,
    buffer: Box<Page>,
    stopped: bool,
    next: u64,
    /// What isn't reverted yet.
    owed: Vec<Id>,
    /// Where a search goes on.
    place: Option<Id>,
    /// The most IDs that a call of a search gives.
    pub listed: usize,
    pub faults: Rc<Faults>,
    /// Asked at each commit, before anything of it is done.
    pub at_commit: Option<Rc<dyn Fn()>>,
}

impl core::fmt::Debug for Memory {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Memory({} objects)", self.committed.len())
    }
}

impl Default for Memory {
    fn default() -> Memory {
        Memory::new()
    }
}

impl Memory {
    /// One with nothing in it. Its new directories are `directory(100)` and
    /// on.
    pub fn new() -> Memory {
        Memory {
            committed: BTreeMap::new(),
            working: BTreeMap::new(),
            buffer: Box::new([0; PAGE]),
            stopped: false,
            next: 100,
            owed: Vec::new(),
            place: None,
            listed: LISTED,
            faults: Rc::default(),
            at_commit: None,
        }
    }

    /// Puts an object there, committed.
    pub fn set(&mut self, id: Id, pages: Vec<Page>) {
        let pages = pages.into_iter().map(Rc::new).collect();
        let marked = self.committed.get(&id).is_some_and(|o| o.marked);
        self.committed.insert(id, Object { pages, marked });
    }

    /// Takes a committed object away.
    pub fn remove(&mut self, id: &Id) {
        self.committed.remove(id).expect("an object");
    }

    /// Gives a committed object the mark of a root, or takes it.
    pub fn set_mark(&mut self, id: &Id, marked: bool) {
        self.committed.get_mut(id).expect("an object").marked = marked;
    }

    /// The committed objects with the mark of a root.
    pub fn marked(&self) -> Vec<Id> {
        let all = self.committed.iter().filter(|(_, o)| o.marked);
        all.map(|(id, _)| *id).collect()
    }

    /// A committed object's pages.
    pub fn get(&self, id: &Id) -> Option<Vec<Page>> {
        let object = self.committed.get(id)?;
        Some(object.pages.iter().map(|p| **p).collect())
    }

    /// How many objects are committed.
    pub fn objects(&self) -> usize {
        self.committed.len()
    }

    /// The store starts again: what wasn't committed is gone. The manager's
    /// next run has a store with no faults.
    pub fn restart(&mut self) {
        self.working.clear();
        self.stopped = false;
        self.owed.clear();
        self.place = None;
        self.faults = Rc::default();
    }

    /// The manager starts again, and the store doesn't.
    pub fn crash_of_the_manager(&mut self) {
        self.owed.clear();
        self.faults = Rc::default();
    }

    /// The manager starts again, and the store does if it has stopped.
    fn start_again(&mut self) {
        if self.stopped {
            self.restart();
        } else {
            self.crash_of_the_manager();
        }
    }

    /// Damage at rest: one bit of a committed page is another. The same again
    /// undoes it. The object's ID comes back, if it has a page.
    fn damage(&mut self, object: usize, page: usize, octet: usize) -> Option<Id> {
        let n = object % self.committed.len().max(1);
        let (id, Object { pages, .. }) = self.committed.iter_mut().nth(n)?;
        let page = page % pages.len().max(1);
        let page = Rc::make_mut(pages.get_mut(page)?);
        page[octet % PAGE] ^= 1;
        Some(*id)
    }

    /// The objects with changes that a commit could still take along.
    pub fn uncommitted(&self) -> Vec<Id> {
        let all = self.working.keys().copied();
        all.filter(|id| !self.stopped && !self.owed.contains(id))
            .collect()
    }

    fn object(&self, id: &Id) -> Option<&Object> {
        match self.working.get(id) {
            Some(w) => w.as_ref(),
            None => self.committed.get(id),
        }
    }

    /// The working version of an object that is there.
    fn changing(&mut self, id: &Id) -> Result<&mut Object, NotDone> {
        let now = self.object(id).ok_or(NotDone::Failed)?.clone();
        let w = self.working.entry(*id).or_insert(None);
        Ok(w.insert(now))
    }

    /// What a change gets that fails, or that comes when all has stopped.
    fn change(&mut self) -> Result<(), NotDone> {
        let fault = self.faults.call();
        if self.stopped {
            return Err(NotDone::Stopped);
        }
        match fault {
            None => Ok(()),
            Some(Fault::NoSpace) => Err(NotDone::NoSpace),
            Some(Fault::Busy) => Err(NotDone::Busy),
            Some(Fault::Fails | Fault::Damaged | Fault::Unknown { .. }) => Err(NotDone::Failed),
            Some(Fault::Stops { .. }) => {
                self.stopped = true;
                Err(NotDone::Failed)
            }
        }
    }

    fn reading(&mut self) -> Result<(), Unread> {
        match self.faults.call() {
            None => Ok(()),
            Some(Fault::Damaged) => Err(Unread::Damaged),
            Some(Fault::Busy) => Err(Unread::Busy),
            Some(Fault::Fails | Fault::NoSpace | Fault::Unknown { .. }) => Err(Unread::Failed),
            Some(Fault::Stops { .. }) => {
                self.stopped = true;
                Err(Unread::Failed)
            }
        }
    }
}

impl Backing for Memory {
    fn begin(&mut self) -> Result<(), NotDone> {
        for id in core::mem::take(&mut self.owed) {
            self.working.remove(&id);
        }
        Ok(())
    }

    fn fresh(&mut self) -> Result<Id, NotDone> {
        if let Some(fault) = self.faults.call() {
            self.stopped |= matches!(fault, Fault::Stops { .. });
            return Err(match fault {
                Fault::Busy => NotDone::Busy,
                _ => NotDone::Failed,
            });
        }
        self.next += 1;
        Ok(directory(self.next - 1))
    }

    fn pages(&mut self, id: &Id) -> Result<u32, Unread> {
        self.reading()?;
        Ok(self.object(id).map_or(0, |o| o.pages.len() as u32))
    }

    fn buffer(&mut self) -> &mut [u8] {
        &mut self.buffer[..]
    }

    fn read(&mut self, id: &Id, page: u32) -> Result<(), Unread> {
        self.faults.reads.set(self.faults.reads.get() + 1);
        self.reading()?;
        let object = self.object(id);
        let page = object.and_then(|o| o.pages.get(page as usize)).cloned();
        *self.buffer = *page.expect("a page past the object's end was read");
        Ok(())
    }

    fn write(&mut self, id: &Id, page: u32) -> Result<(), NotDone> {
        self.change()?;
        let new = Rc::new(*self.buffer);
        let object = self.changing(id)?;
        let to = object.pages.get_mut(page as usize);
        *to.expect("a page past the object's end was written") = new;
        Ok(())
    }

    fn create(&mut self, id: &Id, pages: u32) -> Result<(), NotDone> {
        self.change()?;
        assert!(self.object(id).is_none(), "{id:?} is there");
        let zero = Rc::new([0; PAGE]);
        let object = Object {
            pages: (0..pages).map(|_| zero.clone()).collect(),
            marked: false,
        };
        self.working.insert(*id, Some(object));
        Ok(())
    }

    fn resize(&mut self, id: &Id, pages: u32) -> Result<(), NotDone> {
        self.change()?;
        let object = self.changing(id)?;
        assert!(object.pages.len() < pages as usize, "it doesn't grow");
        object.pages.resize(pages as usize, Rc::new([0; PAGE]));
        Ok(())
    }

    fn delete(&mut self, id: &Id) -> Result<(), NotDone> {
        self.change()?;
        self.changing(id)?;
        self.working.insert(*id, None);
        Ok(())
    }

    fn mark(&mut self, id: &Id) -> Result<(), NotDone> {
        self.change()?;
        self.changing(id)?.marked = true;
        Ok(())
    }

    fn revert(&mut self, id: &Id) -> Result<(), NotDone> {
        let r = self.change();
        if r == Err(NotDone::Busy) {
            self.owed.push(*id);
        }
        r?;
        self.working.remove(id);
        Ok(())
    }

    fn commit(&mut self, ids: &[Id]) -> Outcome {
        if let Some(f) = &self.at_commit {
            f();
        }
        self.faults.commits.set(self.faults.commits.get() + 1);
        let once: BTreeSet<_> = ids.iter().collect();
        assert!((1..=3).contains(&ids.len()) && once.len() == ids.len());
        assert!(self.owed.is_empty(), "a revert is owed");
        if self.stopped {
            return Outcome::Not(NotDone::Stopped);
        }
        let (made, known) = match self.faults.call() {
            None => (true, true),
            Some(Fault::NoSpace) => return Outcome::Not(NotDone::NoSpace),
            Some(Fault::Busy) => return Outcome::Not(NotDone::Busy),
            Some(Fault::Fails | Fault::Damaged) => return Outcome::Not(NotDone::Failed),
            Some(Fault::Stops { made }) => {
                self.stopped = true;
                (made, false)
            }
            Some(Fault::Unknown { made }) => (made, false),
        };
        if made {
            for id in ids {
                match self.working.remove(id) {
                    Some(Some(object)) => drop(self.committed.insert(*id, object)),
                    Some(None) => drop(self.committed.remove(id)),
                    None => assert!(self.committed.contains_key(id), "no such object"),
                }
            }
        }
        match known {
            true => Outcome::Done,
            false => Outcome::Unknown,
        }
    }
}

impl Search for Memory {
    fn objects(&mut self, from_start: bool, found: &mut [Id; LISTED]) -> Result<Listed, Unread> {
        self.reading()?;
        if from_start {
            self.place = None;
        }
        // Also what isn't committed, whether it was made or deleted.
        let all: BTreeSet<Id> = self
            .committed
            .keys()
            .chain(self.working.keys())
            .copied()
            .collect();
        let gap = self.faults.gap.get().filter(|g| g.searches > 0);
        let before = self.place;
        let left: Vec<Id> = all
            .into_iter()
            .filter(|id| self.place.is_none_or(|p| *id > p))
            .filter(|id| gap.is_none_or(|g| *id < g.from || g.to.is_some_and(|to| *id >= to)))
            .collect();
        let count = left.len().min(self.listed);
        found[..count].copy_from_slice(&left[..count]);
        self.place = left[..count].last().copied().or(self.place);
        let done = count == left.len();
        if let Some(g) = gap.filter(|_| done) {
            let searches = g.searches - 1;
            self.faults.gap.set(Some(Gap { searches, ..g }));
        }
        // The call that comes to the gap says so, and no other.
        let missing = gap.is_some_and(|g| {
            let ahead = before.is_none_or(|p| p < g.from);
            ahead && (done || self.place.is_some_and(|p| p >= g.from))
        });
        Ok(Listed {
            count,
            done,
            missing,
        })
    }

    fn is_marked(&mut self, id: &Id) -> Result<Option<bool>, Unread> {
        self.reading()?;
        Ok(self.object(id).map(|o| o.marked))
    }
}

// ---- Pages by hand --------------------------------------------------------

/// Writes a header, sound or not, into a directory's first page.
pub fn put_header(page: &mut Page, parent: Option<Id>, highest: u64, floor: u64) {
    let h = types::Header {
        format: consts::FORMAT,
        parent: parent.map_or(
            types::Parent::Top(types::Top::Root),
            types::Parent::Directory,
        ),
        highest_position: highest,
        floor,
    };
    put(page, |w| h.encode(w, &EncodeCx::ANY)).expect("a header");
}

/// Writes an entry, sound or not, into a slot of a page.
pub fn put_entry(page: &mut Page, slot: usize, e: &types::Entry<'_>) {
    let slot = &mut page[slot * SLOT..(slot + 1) * SLOT];
    put(slot, |w| e.encode(w, &EncodeCx::ANY)).expect("an entry");
}

/// The pages of a directory with these entries, one after the other.
pub fn written(
    parent: Option<Id>,
    highest: u64,
    floor: u64,
    entries: &[types::Entry<'_>],
) -> Vec<Page> {
    let mut all = vec![[0; PAGE]; pages(entries.len()) as usize];
    put_header(&mut all[0], parent, highest, floor);
    for (i, e) in entries.iter().enumerate() {
        put_entry(&mut all[1 + i / IN_PAGE], i % IN_PAGE, e);
    }
    all
}

/// An entry that is there.
pub fn entry<'e>(name: &'e str, position: u64, target: types::Target<'e>) -> types::Entry<'e> {
    types::Entry {
        name: name.as_bytes().into(),
        position,
        gone: false,
        target,
    }
}

// ---- What a tree has --------------------------------------------------------

/// A member of a directory, or its tombstone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub kind: u8,
    pub object: Option<Id>,
    /// A link's target, as long as it is there.
    pub target: Vec<u8>,
    pub position: u64,
    pub gone: bool,
}

/// A directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub id: Option<Id>,
    pub members: BTreeMap<Vec<u8>, Member>,
    pub last: u64,
    pub floor: u64,
}

/// Every directory below `/`, by its path. One that can't be used says why.
pub type Dump = BTreeMap<Vec<u8>, Result<Listing, Refused>>;

/// Reads a whole tree through its public functions.
pub fn dump<const E: usize, const D: usize, const L: usize, const S: usize>(
    t: &Tree<E, D, L, S>,
) -> Dump {
    let mut all = Dump::new();
    let mut left = vec![(Vec::new(), DirId::ROOT)];
    while let Some((path, dir)) = left.pop() {
        assert!(all.len() < D, "more directories than rows");
        let Some((rows, history)) = t.feed(dir) else {
            let why = t.check(dir).expect_err("it has no feed");
            all.insert(path, Err(why));
            continue;
        };
        let mut members = BTreeMap::new();
        for r in rows {
            let mut m = Member {
                kind: r.kind.0,
                object: r.object,
                target: Vec::new(),
                position: r.position,
                gone: r.gone,
            };
            let mut below = path.clone();
            if !below.is_empty() {
                below.push(b'/');
            }
            below.extend(r.key);
            let found = t.walk(dir, r.key).map(|w| w.found);
            match found {
                _ if r.gone => assert_eq!(found, Err(no_entry())),
                Ok(Found::Object(id)) => assert_eq!(Some(*id), r.object),
                Ok(Found::Link { kind, target }) => {
                    assert_eq!(kind, r.kind);
                    m.target = target.to_vec();
                }
                Ok(Found::Directory(d)) => {
                    assert_eq!((t.id(d), r.kind), (r.object, MemberKind::COLLECTION));
                    assert_eq!(t.ancestors(d).next(), Some(dir));
                    left.push((below, d));
                }
                Err(why) => {
                    assert_eq!(r.kind, MemberKind::COLLECTION);
                    assert!([Refused::Damaged, Refused::StorageFailed].contains(&why));
                    all.insert(below, Err(why));
                }
            }
            assert_eq!(members.insert(r.key.to_vec(), m), None, "a name twice");
        }
        let live = members.values().filter(|m| !m.gone).count();
        assert_eq!(t.len(dir), Some(live as u32));
        let listing = Listing {
            id: t.id(dir),
            members,
            last: history.last(),
            floor: history.floor(),
        };
        all.insert(path, Ok(listing));
    }
    all
}

fn no_entry() -> Refused {
    Refused::NoSuchEntry {
        consumed: 0,
        in_to: false,
    }
}

/// Whether a tree that was read, `read`, has what the tree that wrote it has,
/// `wrote`: the same directories, entries and last positions. It may have
/// more tombstones, which the other lost to entries of other directories, and
/// then a lower floor. What can't be used in `wrote` says nothing of the
/// store.
///
/// It has fewer only if a directory of `wrote` can't be used. The store may
/// then have an entry that `wrote` hasn't, which took a tombstone's row. The
/// floor is above that tombstone, so that readers are told.
pub fn agrees(wrote: &Dump, read: &Dump) -> Result<(), String> {
    let split = |l: &Listing| {
        let all = l.members.clone();
        all.into_iter()
            .partition::<BTreeMap<_, _>, _>(|m| !m.1.gone)
    };
    let all_usable = wrote.values().all(Result::is_ok);
    for (path, w) in wrote {
        let Ok(w) = w else { continue };
        let r = match read.get(path) {
            Some(Ok(r)) => r,
            other => return Err(format!("{path:?} is {other:?}")),
        };
        let ((live, gone), (live_read, gone_read)) = (split(w), split(r));
        if (w.id, w.last, &live) != (r.id, r.last, &live_read) {
            return Err(format!("{path:?}:\n{w:?}\n{r:?}"));
        }
        let lost = gone.iter().filter(|(k, m)| gone_read.get(*k) != Some(m));
        let mut lost = lost.map(|(_, m)| m.position).peekable();
        let fair = !all_usable && lost.clone().all(|p| p <= r.floor);
        if !fair && (w.floor < r.floor || lost.peek().is_some()) {
            return Err(format!("{path:?} lost a tombstone:\n{w:?}\n{r:?}"));
        }
    }
    if all_usable && read.len() != wrote.len() {
        return Err(format!("{} directories of {}", read.len(), wrote.len()));
    }
    Ok(())
}

/// Reads what a store has committed into a new tree.
pub fn read_again<const E: usize, const D: usize, const L: usize, const S: usize>(
    m: &Memory,
    count: u64,
) -> Box<Tree<E, D, L, S>> {
    let mut m = m.clone();
    m.restart();
    let mut t = Box::new(Tree::VACANT);
    t.start_stored(&mut m, count, &node(), &directory(0));
    t
}

// ---- Scripts ----------------------------------------------------------------

/// The tree that scripts run on: 24 rows, 6 directories, 4 links and 16
/// slots, so that a short input reaches every bound.
pub type Little = Tree<24, 6, 4, 16>;

/// One with room for all that a script has.
type Roomy = Tree<128, 128, 128, 16>;

/// The names that changes use.
pub const NAMES: [&[u8]; 6] = [b"a", b"b", b"c", b"dd", b"x.y", &[b'n'; 255]];

/// The kinds that a script reaches: what was read, and what became of
/// changes.
pub const KINDS: [&str; 22] = [
    "usable",
    "damaged",
    "object",
    "collection",
    "symbolic-link",
    "variant-link",
    "gone",
    "forgotten",
    "made",
    "no-such-entry",
    "entry-exists",
    "not-empty",
    "is-a-directory",
    "not-a-directory",
    "directory-full",
    "inside-itself",
    "limit-reached",
    "not-storable",
    "storage-failed",
    "not-ready",
    "started-again",
    "too-large",
];

/// A refusal's kind.
fn kind_of(r: Refused) -> &'static str {
    match r {
        Refused::NoSuchEntry { .. } => "no-such-entry",
        Refused::NotADirectory { .. } => "not-a-directory",
        Refused::EntryExists => "entry-exists",
        Refused::NotEmpty => "not-empty",
        Refused::IsADirectory => "is-a-directory",
        Refused::Full => "directory-full",
        Refused::InsideItself => "inside-itself",
        Refused::Limit { .. } => "limit-reached",
        Refused::NotStorable => "not-storable",
        Refused::Damaged => "damaged",
        Refused::StorageFailed => "storage-failed",
        Refused::NotReady => "not-ready",
        Refused::Gone | Refused::InvalidPath | Refused::UnknownVariable | Refused::Fixed => {
            panic!("no script does that: {r:?}")
        }
    }
}

/// A store's objects and changes to them (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Script {
    /// 1 to 4 objects of up to 6 pages.
    pub objects: Vec<Vec<Page>>,
    /// Each is what to do, where, the name, and one thing more. The low three
    /// bits of the first say what: 0 and 1 link an object, 2 and 3 a symbolic
    /// and a variant link, 4 a directory, 5 an unlink, 6 a rename, and 7 a
    /// link to the node's own `0xf000`. With bit 4 the store fails at a call,
    /// which the last octet picks. The second octet picks one of the
    /// directories there are, and the third a name, and with bit 4 the
    /// directory to rename to.
    ///
    /// With bit 5 or 6 of the first, the tree starts again before that. With
    /// bit 6 one bit of the store is another by then: in the object that the
    /// second octet picks, in the page that the low four bits of the third
    /// pick, in the slot that its high four do, at the last octet modulo 128.
    pub changes: Vec<[u8; 4]>,
}

/// The most changes that a script makes.
const MAX_CHANGES: usize = 16;

/// Compares each page that was read with the page that a tree would write
/// for it, and panics where they differ. True if a tombstone was left out: its slot is written free,
/// and only its.
pub fn same(t: &Little, m: &Memory) -> bool {
    let mut forgotten = false;
    let mut left = vec![DirId::ROOT];
    while let Some(d) = left.pop() {
        let Some((rows, history)) = t.feed(d) else {
            continue;
        };
        let of = |r: &[u8]| match t.walk(d, r).map(|w| w.found) {
            Ok(Found::Directory(d)) => Some(d),
            _ => None,
        };
        left.extend(rows.filter(|r| !r.gone).filter_map(|r| of(r.key)));
        let read = m.get(&t.id(d).expect("an ID")).expect("an object");
        let mut now = [0; PAGE];
        for (n, page) in read.iter().enumerate() {
            assert!(t.page(d, n as u32, &mut now), "page {n} of {d:?}");
            let slots = page.as_chunks::<SLOT>().0.iter();
            for (i, (was, is)) in slots.zip(now.as_chunks::<SLOT>().0).enumerate() {
                if was == is {
                    continue;
                }
                let mut p = *page;
                if n == 0 {
                    // A purge while it was read raises the floor.
                    let end = 2 + usize::from(u16::from_be_bytes([p[0], p[1]]));
                    let floor = &mut p[end - 8..end];
                    assert!(*floor <= history.floor().to_be_bytes()[..]);
                    floor.copy_from_slice(&history.floor().to_be_bytes());
                    assert_eq!(p, now, "the header of {d:?}");
                } else {
                    assert!(is.iter().all(|o| *o == 0), "slot {i} of {n} in {d:?}");
                    // It was no more than a tombstone, and those who watch
                    // are told by the floor.
                    let e = get(was, types::Entry::decode).expect("an entry");
                    assert!(e.gone && e.position <= history.floor());
                }
                forgotten = true;
            }
        }
        assert!(!t.page(d, read.len() as u32, &mut now));
    }
    forgotten
}

/// Whether a tree that was just read finds the same directories damaged as one
/// with room for all, but for those that don't fit. Panics if not, and
/// returns the other one.
fn judged_alike(t: &Little, m: &Memory) -> Box<Roomy> {
    let roomy: Box<Roomy> = read_again(m, Script::COUNT);
    assert!(!roomy.is_too_large());
    let (all, mut without_room) = (dump(&roomy), false);
    for (path, d) in dump(t) {
        let sound = all[&path].is_ok();
        assert!(sound || d.is_err(), "{path:?} is damaged, and can be used");
        without_room |= sound && d.is_err();
    }
    assert_eq!(t.is_too_large(), without_room);
    roomy
}

impl Script {
    pub fn read(script: &[u8]) -> Script {
        let mut rest = script;
        let mut take = |n: usize| {
            let (now, later) = rest.split_at(n.min(rest.len()));
            rest = later;
            let mut v = now.to_vec();
            v.resize(n, 0);
            (v, now.len() == n)
        };
        let count = usize::from(take(1).0[0] & 3) + 1;
        let mut objects: Vec<Vec<Page>> = Vec::new();
        for pages in take(count).0 {
            objects.push(vec![[0; PAGE]; usize::from(pages % 7)]);
        }
        loop {
            let (at, whole) = take(1);
            if at[0] & 0x80 != 0 || !whole {
                break;
            }
            let (h, _) = take(5);
            let u16_at = |i: usize| usize::from(u16::from_be_bytes([h[i], h[i + 1]]));
            let (place, len) = (u16_at(1) % PAGE, u16_at(3) % (SLOT + 1));
            let (octets, _) = take(len);
            let object = &mut objects[usize::from(at[0]) % count];
            if object.is_empty() {
                continue;
            }
            let n = object.len();
            let page = &mut object[usize::from(h[0]) % n][place..];
            let len = len.min(page.len());
            page[..len].copy_from_slice(&octets[..len]);
        }
        let mut changes = Vec::new();
        while changes.len() < MAX_CHANGES {
            let (c, whole) = take(4);
            if !whole {
                break;
            }
            changes.push([c[0], c[1], c[2], c[3]]);
        }
        Script { objects, changes }
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = vec![self.objects.len() as u8 - 1];
        out.extend(self.objects.iter().map(|o| o.len() as u8));
        for (i, object) in self.objects.iter().enumerate() {
            for (n, page) in object.iter().enumerate() {
                for (s, slot) in page.as_chunks::<SLOT>().0.iter().enumerate() {
                    let Some(last) = slot.iter().rposition(|o| *o != 0) else {
                        continue;
                    };
                    out.extend([i as u8, n as u8]);
                    out.extend(((s * SLOT) as u16).to_be_bytes());
                    out.extend((last as u16 + 1).to_be_bytes());
                    out.extend(&slot[..=last]);
                }
            }
        }
        out.push(0x80);
        out.extend(self.changes.iter().flatten());
        out
    }

    pub fn memory(&self) -> Memory {
        let mut m = Memory::new();
        for (i, pages) in self.objects.iter().enumerate() {
            m.set(directory(i as u64), pages.clone());
        }
        m
    }

    /// Reads the store, and then makes the changes. It panics where a tree
    /// isn't what it should be:
    ///
    /// - A start reads each directory at most once, a page at a time.
    /// - A directory is damaged exactly if it is in a tree with room for all,
    ///   and one that only doesn't fit makes the store too large.
    /// - A directory is written back as it was read, but for the tombstones
    ///   that the tables or the floor leave out ([`same`]).
    /// - After each change the store has what the tree has, and after each
    ///   refusal both have what they had.
    /// - A store that wasn't too large isn't at the next start either, neither
    ///   by the tree's own changes nor by damage, which harms one directory.
    ///
    /// The kinds that it reached come back.
    pub fn check(&self) -> Vec<&'static str> {
        let mut m = self.memory();
        let mut t: Box<Little> = Box::new(Tree::VACANT);
        t.start_stored(&mut m, Script::COUNT, &node(), &directory(0));
        assert!(m.faults.reads.get() <= 6 * 5, "more reads than pages");
        assert_eq!(m.faults.commits.get(), 0);
        let mut kinds = BTreeSet::new();
        let first = dump(&t);
        for d in first.values() {
            let Ok(d) = d else {
                kinds.insert("damaged");
                continue;
            };
            kinds.insert("usable");
            for r in d.members.values() {
                kinds.insert(match r.kind {
                    _ if r.gone => "gone",
                    1 => "object",
                    2 => "collection",
                    3 => "symbolic-link",
                    _ => "variant-link",
                });
            }
        }
        if same(&t, &m) {
            kinds.insert("forgotten");
        }
        judged_alike(&t, &m);
        let again: Box<Little> = read_again(&m, Script::COUNT);
        assert!(*again == *t, "the same pages were read another way");

        for c in &self.changes {
            if c[0] & 0x60 != 0 {
                kinds.insert("started-again");
                Script::start_again(&mut t, &mut m, c);
            }
            if t.is_too_large() {
                kinds.insert("too-large");
            }
            let before = dump(&t);
            let r = Script::change(&mut t, &mut m, c);
            let after = dump(&t);
            let stored: Box<Little> = read_again(&m, Script::COUNT);
            match r {
                Ok(_) => {
                    kinds.insert("made");
                    assert_ne!(before, after, "{c:?} did nothing");
                }
                Err(e) => {
                    kinds.insert(kind_of(e));
                    let failed = Err(Refused::StorageFailed);
                    let broken = after.values().any(|d| *d == failed);
                    for (path, d) in &before {
                        // Nobody sees what is below one that has failed.
                        let now = after.get(path);
                        let same = now == Some(d);
                        assert!(same || (broken && now.is_none_or(|n| *n == failed)));
                    }
                }
            }
            for id in m.uncommitted() {
                let d = t.find(&id).map(|d| t.check(d));
                assert!(d.is_none_or(|r| r == Err(Refused::StorageFailed)));
            }
            if let Err(e) = agrees(&after, &dump(&stored)) {
                panic!("after {c:?}, {r:?}: {e}");
            }
        }
        kinds.into_iter().collect()
    }

    const COUNT: u64 = 40;

    /// Starts a tree again, once the store is damaged if the change says so.
    fn start_again(t: &mut Little, m: &mut Memory, c: &[u8; 4]) {
        let start = |t: &mut Little, m: &mut Memory| {
            m.start_again();
            t.start_stored(m, Script::COUNT, &node(), &directory(0));
            same(t, m);
            judged_alike(t, m)
        };
        let was = t.is_too_large();
        start(t, m);
        assert!(was || !t.is_too_large(), "{c:?}: its own changes don't fit");
        let [what, object, place, octet] = c.map(usize::from);
        if what & 0x40 == 0 {
            return;
        }
        let (was, mut before) = (t.is_too_large(), dump(t));
        let octet = (place >> 4) % IN_PAGE * SLOT + octet % 128;
        let Some(id) = m.damage(object, place & 0xf, octet) else {
            return;
        };
        let roomy = start(t, m);
        // Another record may be as good, and have more. And what was damaged
        // may be whole again.
        let harmed = roomy.find(&id).map(|d| roomy.check(d)) == Some(Err(Refused::Damaged));
        if was || !harmed {
            return;
        }
        assert!(!t.is_too_large(), "{c:?}: a damaged directory takes rows");
        let is = |d: &Result<Listing, Refused>| d.as_ref().is_ok_and(|d| d.id == Some(id));
        if let Some(at) = before.iter().find(|(_, d)| is(d)).map(|(p, _)| p.clone()) {
            let below = |p: &[u8]| match p.strip_prefix(&at[..]) {
                Some(rest) => at.is_empty() || rest.is_empty() || rest[0] == b'/',
                None => false,
            };
            before.retain(|p, _| !below(p));
            before.insert(at, Err(Refused::Damaged));
        }
        if let Err(e) = agrees(&before, &dump(t)) {
            panic!("{c:?} harmed another directory: {e}");
        }
    }

    fn change(t: &mut Little, m: &mut Memory, c: &[u8; 4]) -> Result<Changed, Refused> {
        let [what, place, name, with] = *c;
        m.faults.end();
        if what & 0x10 != 0 {
            let fault = match with >> 4 & 7 {
                1 => Fault::NoSpace,
                2 => Fault::Stops { made: false },
                3 => Fault::Stops { made: true },
                4 => Fault::Unknown { made: false },
                5 => Fault::Unknown { made: true },
                6 => Fault::Busy,
                _ => Fault::Fails,
            };
            let after = u64::from(with & 0xf);
            match with >> 4 & 7 {
                // So the store has no time for the revert either.
                7 => m.faults.from(after, Fault::Busy),
                _ => m.faults.after(after, fault),
            }
        }
        let mut dirs = vec![DirId::ROOT];
        let mut at = 0;
        while let Some(d) = dirs.get(at).copied() {
            let below = t.feed(d).into_iter().flat_map(|(rows, _)| rows);
            let below = below.filter(|r| !r.gone && r.kind == MemberKind::COLLECTION);
            let below = below.filter_map(|r| match t.walk(d, r.key).ok()?.found {
                Found::Directory(d) => Some(d),
                _ => None,
            });
            dirs.extend(below.collect::<Vec<_>>());
            at += 1;
        }
        let of = |n: u8| dirs[usize::from(n) % dirs.len()];
        let named = |n: u8| NAMES[usize::from(n) % NAMES.len()];
        let (dir, n) = (of(place), named(name));
        let object = minted(Class(1), with.into());
        let mut with_store = t.with(m);
        match what & 7 {
            0 | 1 => with_store.link(dir, n, &object),
            2 => with_store.link_symbolic(dir, n, b"../t"),
            3 => with_store.link_variant(dir, n, b"$(ARCH)/t"),
            4 => with_store.make_directory(dir, n),
            5 => with_store.unlink(dir, n, with & 1 != 0),
            6 => {
                let to = named(with);
                let to = match name & 0x10 {
                    0 => to.to_vec(),
                    // Into a directory of this one.
                    _ => [named(name >> 5), b"/", to].concat(),
                };
                with_store.rename(dir, n, &to)
            }
            _ => {
                let own = well_known::node_object(node()).expect("a node").octets();
                with_store.link(dir, n, &own)
            }
        }
    }
}
