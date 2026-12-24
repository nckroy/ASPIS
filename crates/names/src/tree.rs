// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The directories of one node, in memory, and what a store keeps of them
//! (ADR 0078, rules 5, 7 and 11).
//!
//! **Tables of a fixed size.** All directories share the rows: 512 entries,
//! 64 directories with the two that are always there, and the texts of 64
//! links. A name is found by one pass over the rows, which compares a hash
//! and then, where that is the same, the name. So names that were chosen to
//! have one hash cost no more than the pass.
//!
//! **A tombstone is its entry, kept.** An entry that goes keeps its row, so
//! that those who watch its directory are told (ADR 0079, rule 4).
//!
//! - When a change needs a row and none is free, the oldest tombstone of any
//!   directory goes, whatever its age. That directory's floor rises, so a
//!   reader who hadn't seen it starts again. Only a table full of live
//!   entries is full.
//! - A name that is made again takes its own tombstone's row, and no floor
//!   rises: the reader gets the new entry.
//! - A directory that is removed takes its tombstones along. Its streams
//!   end, and nobody can ask for it again.
//!
//! **A directory's number** ([`DirId`]) is its row and how often the row was
//! used. So a session of a directory that was removed never reaches the one
//! that has its row later.
//!
//! **A change is worked out whole, then stored, then written.** Nothing can
//! fail between the first write and the last, and a change that is refused
//! leaves everything as it was: it purges no tombstone, and takes no position.
//!
//! **Positions** go up over the whole tree, so that the oldest tombstone is
//! known. A change's is above every one given before it, and above its own
//! directory's last. The second matters only where a store has a position far
//! above all others, which no manager gave. That directory then takes few
//! changes more, or none ([`Refused::Full`]), and the others go on.
//!
//! **Volatile or stored.** All of a tree is one or the other, but for `//`,
//! which is always volatile, and empty. [`Tree::start`] makes a volatile one.
//! [`Tree::start_stored`] reads a stored one whole, so that a walk never waits
//! for a disk nor fails half way. Its changes go through [`Tree::with`], to a
//! [`Backing`]. `keep` has the rules.
//!
//! - Each directory has an ID then ([`Tree::id`]), which every answer about
//!   it gives.
//! - One whose pages are wrong is damaged, and answers [`Refused::Damaged`]
//!   to everything. Its entry stays where it is.
//! - One whose last change may or may not be stored answers
//!   [`Refused::StorageFailed`] to everything, until the tree starts again.
//! - No other directory suffers in either case, now or at the next start. So
//!   the rows of what may be stored, and isn't known here, are given to
//!   nothing else (`keep`, "What isn't known"), and a damaged one takes none.
//!
//! **A tree is large,** about 200 KiB, and most of a thread's stack. So it
//! is built where it stays: a `static` that starts as [`Tree::VACANT`], which
//! [`Tree::start`] makes a tree. No function returns one.

mod keep;

use aspis_manager::feed::{History, MemberKind, Position, Row};
use aspis_object_id::{Class, ObjectId, Uuid, well_known};

use crate::{
    name::{
        BadTarget, MAX_NAME, MAX_TARGET, check_variant_target, components, is_entry_name,
        is_symbolic_target, is_walk_path,
    },
    stored::{
        Backing, IN_PAGE, OWN_PAGES, POSITIONS, SHARED_PAGES, SLOTS, Volatile, is_own_well_known,
    },
};
pub(crate) use keep::store_root;
use keep::{Keeping, Kept, Mark, Reading, Rows};
pub use keep::{Read, make_root};

/// Rows for entries, tombstones among them.
pub const ENTRIES: usize = 512;
/// Rows for directories, the two roots among them.
pub const DIRECTORIES: usize = 64;
/// Rows for the targets of links.
pub const LINKS: usize = 64;

/// A directory's number. It never means another directory, even when that
/// one has the same row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DirId(u64);

impl DirId {
    /// The node's root directory, `/`. It is always there.
    pub const ROOT: DirId = DirId::new(0, 1);
    /// The network root, `//`. It is always there. It is empty and takes no
    /// change: until the node has a realm, there is no domain to show.
    pub const NETWORK: DirId = DirId::new(1, 1);

    /// No directory: a used row counts from 1.
    pub(crate) const NONE: DirId = DirId(0);

    const fn new(row: u32, generation: u32) -> DirId {
        DirId((generation as u64) << 32 | row as u64)
    }

    /// The number as a session keeps it. Any other number is no directory.
    pub const fn from_raw(raw: u64) -> DirId {
        DirId(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    fn row(self) -> usize {
        (self.0 & 0xffff_ffff) as usize
    }

    fn generation(self) -> u32 {
        (self.0 >> 32) as u32
    }
}

/// Why something was refused. Nothing changed.
///
/// `consumed` counts octets of the path, as `aspis.directory` does: up to
/// the end of the last name that was found, without the `/` after it.
/// `in_to` says that the path is the second one of a rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The directory that was asked isn't there any more.
    Gone,
    NoSuchEntry {
        consumed: usize,
        in_to: bool,
    },
    NotADirectory {
        consumed: usize,
        in_to: bool,
    },
    InvalidPath,
    EntryExists,
    NotEmpty,
    IsADirectory,
    /// Every row has a live entry, or may be needed for one at the next
    /// start, or every slot of a stored directory has one, or the store has
    /// no room, or it has more than the tables hold ([`Tree::is_too_large`]),
    /// or the directory has had its last position. The last two can meet a
    /// removal too, and the store keeps room for one. A stored directory that can't grow is full once its own
    /// pages are ([`SHARED_PAGES`]).
    Full,
    InsideItself,
    UnknownVariable,
    /// The directory takes no change, or not this one: a rename from a stored
    /// directory to a volatile one, or back.
    Fixed,
    /// The ID is one of the node's own well-known ones, which a stored
    /// directory never keeps.
    NotStorable,
    /// What is stored of the directory is damaged.
    Damaged,
    /// The store failed. If a change was under way, nobody may know whether
    /// it was made, and its directories say this from now on.
    StorageFailed,
    /// The stored directories aren't read yet, or the store had no time.
    /// Nothing was done, and it may work later.
    NotReady,
    /// There are this many directories, or links, or there may be at the next
    /// start, and no room for more.
    Limit {
        maximum: usize,
    },
}

impl Refused {
    fn no_entry(consumed: usize) -> Refused {
        let in_to = false;
        Refused::NoSuchEntry { consumed, in_to }
    }

    fn no_directory(consumed: usize) -> Refused {
        let in_to = false;
        Refused::NotADirectory { consumed, in_to }
    }

    /// The same, for the second path of a rename.
    fn of_to(self) -> Refused {
        let in_to = true;
        match self {
            Refused::NoSuchEntry { consumed, .. } => Refused::NoSuchEntry { consumed, in_to },
            Refused::NotADirectory { consumed, .. } => Refused::NotADirectory { consumed, in_to },
            other => other,
        }
    }
}

/// What a path leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found<'t> {
    Directory(DirId),
    Object(&'t [u8; 32]),
    /// A link, at the end of the path or on the way.
    Link {
        kind: MemberKind,
        target: &'t [u8],
    },
}

/// Where a walk ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Walked<'t> {
    pub found: Found<'t>,
    /// The octets of the path up to there.
    pub consumed: usize,
}

/// The directories that a change touched, one for each change of an entry,
/// and one that was removed. Whoever watches them is woken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changed([Option<DirId>; 2]);

impl Changed {
    pub fn iter(&self) -> impl Iterator<Item = DirId> {
        self.0.iter().flatten().copied()
    }
}

/// What a row holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    Live,
    /// A tombstone.
    Gone,
}

/// What an entry leads to. A tombstone keeps its target's kind, and an
/// object's ID. Its row for a directory or a text may be another's now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Object([u8; 32]),
    Directory(DirId),
    /// The stored directory of this ID, which a tombstone names: it has gone
    /// or moved.
    Past([u8; 32]),
    Symbolic(u16),
    Variant(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    parent: DirId,
    /// Of the parent and the name.
    hash: u64,
    /// The position of its last change.
    position: u64,
    target: Target,
    state: State,
    /// Its slot in a stored directory.
    slot: u8,
    len: u8,
    name: [u8; MAX_NAME],
}

impl Entry {
    const VACANT: Entry = Entry {
        parent: DirId::NONE,
        hash: 0,
        position: 0,
        target: Target::Object([0; 32]),
        state: State::Free,
        slot: 0,
        len: 0,
        name: [0; MAX_NAME],
    };

    fn name(&self) -> &[u8] {
        self.name.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// A new entry in this slot, which isn't gone.
    fn live(k: &Key<'_>, position: u64, target: Target, slot: u8) -> Entry {
        let mut e = Entry {
            parent: k.parent,
            hash: k.hash,
            position,
            target,
            state: State::Live,
            slot,
            len: k.name.len() as u8,
            name: [0; MAX_NAME],
        };
        for (to, from) in e.name.iter_mut().zip(k.name) {
            *to = *from;
        }
        e
    }

    fn is(&self, k: &Key<'_>) -> bool {
        self.state != State::Free
            && self.hash == k.hash
            && self.parent == k.parent
            && self.name() == k.name
    }
}

/// A name in a directory.
#[derive(Clone, Copy)]
struct Key<'k> {
    parent: DirId,
    name: &'k [u8],
    hash: u64,
}

impl<'k> Key<'k> {
    fn new(parent: DirId, name: &'k [u8]) -> Self {
        // FNV-1a, with 64 bits.
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for o in parent.0.to_ne_bytes().iter().chain(name) {
            hash = (hash ^ u64::from(*o)).wrapping_mul(0x0100_0000_01b3);
        }
        Key { parent, name, hash }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dir {
    /// [`DirId::NONE`] for a root. An `Option` here would give a free row of
    /// the table a tag that isn't 0 ([`Tree::VACANT`]).
    parent: DirId,
    /// How many live entries it has.
    live: u32,
    history: History,
}

/// A link's target. An empty one is a free row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Text {
    len: u16,
    octets: [u8; MAX_TARGET],
}

impl Text {
    const VACANT: Text = Text {
        len: 0,
        octets: [0; MAX_TARGET],
    };

    fn target(&self) -> &[u8] {
        self.octets.get(..usize::from(self.len)).unwrap_or(&[])
    }

    fn set(&mut self, target: &[u8]) {
        self.len = target.len() as u16;
        self.octets.fill(0);
        for (to, from) in self.octets.iter_mut().zip(target) {
            *to = *from;
        }
    }
}

/// A row for a new entry, found but not yet taken.
struct Room {
    at: usize,
    /// Its slot, in a stored directory.
    slot: u8,
    /// The tombstone that goes for it, by its directory and position.
    purges: Option<(DirId, u64)>,
}

/// A new entry: one that is made, or the new place of one that moves.
struct Put<'c> {
    room: Room,
    key: Key<'c>,
    target: Target,
    position: u64,
    /// The row and the target of a new link.
    text: Option<(u16, &'c [u8])>,
}

/// A change, worked out and not yet made.
struct Change<'c> {
    put: Option<Put<'c>>,
    /// The entry that becomes its own tombstone: its row, its directory and
    /// the position.
    bury: Option<(usize, DirId, u64)>,
    /// The directory that is new, with its ID where it is stored.
    makes: Option<(DirId, Option<[u8; 32]>)>,
    /// The directory that moves, and its new parent.
    moves: Option<(DirId, DirId)>,
    removes: Option<DirId>,
    /// The row of a link's target that is free again.
    frees: Option<u16>,
    changed: Changed,
}

impl Change<'_> {
    const NONE: Change<'static> = Change {
        put: None,
        bury: None,
        makes: None,
        moves: None,
        removes: None,
        frees: None,
        changed: Changed([None; 2]),
    };
}

/// What a new entry is to lead to.
enum New<'n> {
    Object(&'n [u8; 32]),
    Symbolic(&'n [u8]),
    Variant(&'n [u8]),
    Directory,
}

/// A node's directories (module docs). `E` rows for entries, `D` for
/// directories and `L` for links, and `S` slots in a stored directory. Two of
/// the directories are the roots.
#[derive(Debug, PartialEq, Eq)]
pub struct Tree<
    const E: usize = ENTRIES,
    const D: usize = DIRECTORIES,
    const L: usize = LINKS,
    const S: usize = SLOTS,
> {
    /// None until it starts.
    position: Option<Position>,
    entries: [Entry; E],
    dirs: [Option<Dir>; D],
    /// How often each row of `dirs` was used.
    generations: [u32; D],
    /// What is stored of each row of `dirs`.
    kept: [Kept; D],
    /// The rows that nothing new may take, in a stored tree.
    unknown: Rows,
    /// The node's authority, in a stored tree.
    node: [u8; 16],
    /// How far the stored directories are read, while they are.
    reading: Reading,
    /// The entries of the directory that is read just now, by their slots.
    marks: [Mark; SLOTS],
    /// A commit ended without anybody knowing whether it was made.
    unsure: bool,
    texts: [Text; L],
}

impl<const E: usize, const D: usize, const L: usize, const S: usize> Tree<E, D, L, S> {
    const FITS: () = assert!(
        D >= 2
            && D <= u32::MAX as usize
            && L < u16::MAX as usize
            && S >= 1
            && S <= SLOTS
            && S.is_multiple_of(IN_PAGE),
        "two roots, rows that their numbers can name, and slots of whole pages"
    );

    /// A tree before it starts, for the initial value of a `static`. It has
    /// no directory, so it refuses everything. Every octet of it is 0, so
    /// that a program's file doesn't hold 200 KiB of it.
    pub const VACANT: Self = {
        let () = Self::FITS;
        Tree {
            position: None,
            entries: [Entry::VACANT; E],
            dirs: [None; D],
            generations: [0; D],
            kept: [Kept::VACANT; D],
            unknown: Rows::NONE,
            node: [0; 16],
            reading: Reading::NONE,
            marks: [Mark::NONE; SLOTS],
            unsure: false,
            texts: [Text::VACANT; L],
        }
    };

    /// Makes it a tree of two empty roots, whatever it was. `count` is the
    /// node's virtual count, above which every position lies, so that they
    /// are above those of the service's last run ([`Position::starting_at`]).
    pub fn start(&mut self, count: u64) {
        let position = Position::starting_at(count);
        self.entries.fill(Entry::VACANT);
        self.dirs.fill(None);
        self.generations.fill(0);
        self.kept.fill(Kept::VACANT);
        self.unknown = Rows::NONE;
        self.node = [0; 16];
        self.reading = Reading::NONE;
        self.unsure = false;
        self.texts.fill(Text::VACANT);
        for root in [DirId::ROOT, DirId::NETWORK] {
            let row = root.row();
            if let (Some(d), Some(g)) = (self.dirs.get_mut(row), self.generations.get_mut(row)) {
                *d = Some(Dir {
                    parent: DirId::NONE,
                    live: 0,
                    history: History::new(position.current()),
                });
                *g = root.generation();
            }
        }
        self.position = Some(position);
    }

    /// The directory, whether or not it can be used.
    fn there(&self, id: DirId) -> Result<&Dir, Refused> {
        let row = id.row();
        if self.generations.get(row) != Some(&id.generation()) {
            return Err(Refused::Gone);
        }
        self.dirs
            .get(row)
            .and_then(Option::as_ref)
            .ok_or(Refused::Gone)
    }

    fn there_mut(&mut self, id: DirId) -> Option<&mut Dir> {
        self.there(id).ok()?;
        self.dirs.get_mut(id.row())?.as_mut()
    }

    /// What is stored of a directory that is there.
    fn kept(&self, id: DirId) -> Option<&Kept> {
        self.there(id).ok()?;
        self.kept.get(id.row())
    }

    fn dir(&self, id: DirId) -> Result<&Dir, Refused> {
        let d = self.there(id)?;
        if !self.is_ready() && id != DirId::NETWORK {
            return Err(match self.reading.given_up {
                true => Refused::Damaged,
                false => Refused::NotReady,
            });
        }
        self.kept(id).map_or(Ok(()), |k| k.how.usable())?;
        Ok(d)
    }

    /// Why a directory can't be used, if it can't: it isn't there, or it is
    /// damaged, or its storage failed.
    pub fn check(&self, id: DirId) -> Result<(), Refused> {
        self.dir(id).map(|_| ())
    }

    /// The ID of a directory that is stored, whether or not it can be used.
    /// None for a volatile one, or for one that isn't there.
    pub fn id(&self, id: DirId) -> Option<[u8; 32]> {
        let k = self.kept(id)?;
        (k.how != Keeping::Volatile).then_some(k.id)
    }

    /// The stored directory of this ID. The node's own well-known ID of its
    /// root directory names `/`, for as long as the node has that authority.
    pub fn find(&self, object: &[u8; 32]) -> Option<DirId> {
        self.id(DirId::ROOT)?;
        let root = well_known::root_directory(Uuid::from_octets(self.node));
        if root.is_some_and(|r| r.octets() == *object) {
            return Some(DirId::ROOT);
        }
        // Where a damaged directory names this one as its own, the one that
        // can be used is meant.
        let is = |id: &DirId| self.id(*id).as_ref() == Some(object);
        let mut all = self.all().filter(is);
        let first = all.next()?;
        let sound = |id: &DirId| self.dir(*id).is_ok();
        Some(
            core::iter::once(first)
                .chain(all)
                .find(sound)
                .unwrap_or(first),
        )
    }

    /// Every directory there is.
    fn all(&self) -> impl Iterator<Item = DirId> {
        let rows = self.dirs.iter().zip(&self.generations).enumerate();
        rows.filter(|(_, (d, _))| d.is_some())
            .map(|(row, (_, g))| DirId::new(row as u32, *g))
    }

    /// The directories that can't be used, and why.
    pub fn unusable(&self) -> impl Iterator<Item = (DirId, Refused)> {
        self.all().filter_map(|id| Some((id, self.dir(id).err()?)))
    }

    fn is_stored(&self, id: DirId) -> bool {
        self.id(id).is_some()
    }

    /// Whether every stored directory was read. Until then all but `//` is
    /// [`Refused::NotReady`]. A volatile tree is ready from its start.
    pub fn is_ready(&self) -> bool {
        !self.reading.on
    }

    /// Whether the stored directories will never be read in this run, since
    /// nobody can say which object is the root's. All but `//` is
    /// [`Refused::Damaged`] then.
    pub fn has_given_up(&self) -> bool {
        self.reading.given_up
    }

    /// Whether a commit ended without anybody knowing if it was made. Its
    /// directories are of no use until a tree is read again, so the program
    /// then ends, once its client is answered ([`Refused::StorageFailed`]).
    pub fn is_unsure(&self) -> bool {
        self.unsure
    }

    pub(crate) fn now_unsure(&mut self) {
        self.unsure = true;
    }

    /// How many directories are stored, `/` among them, whether or not they
    /// can be used.
    pub fn stored(&self) -> usize {
        self.all().filter(|d| self.is_stored(*d)).count()
    }

    /// How many objects of the store the entries lead to, the root's among
    /// them. An entry whose object isn't there leads to none, and two damaged
    /// ones may lead to the same.
    pub fn objects(&self) -> usize {
        let there = |k: &&Kept| k.how != Keeping::Volatile && k.pages > 0;
        let all = self.kept.iter().enumerate();
        all.filter(|(row, k)| {
            let mut before = self.kept.iter().take(*row).filter(there);
            there(k) && before.all(|b| b.id != k.id)
        })
        .count()
    }

    /// The pages of all stored directories above those that each may always
    /// have ([`SHARED_PAGES`]). One whose size the store couldn't say counts
    /// as the largest.
    pub fn shared_pages(&self) -> u32 {
        let pages = |d| self.kept(d).map_or(0, |k| u32::from(k.pages));
        let own = |d| pages(d).saturating_sub(OWN_PAGES);
        self.all().map(own).sum()
    }

    /// Whether the store had more than the tables hold when it was read. A
    /// directory without room says that it is damaged, and its record is right.
    /// The tree then takes removals alone, and not all of them (`keep`).
    pub fn is_too_large(&self) -> bool {
        let is = |k: &Kept| matches!(k.how, Keeping::TooLarge(_));
        self.kept.iter().any(is)
    }

    /// Whether entries may be removed from a directory.
    fn removable(&self, id: DirId) -> Result<(), Refused> {
        self.check(id)?;
        if id == DirId::NETWORK {
            return Err(Refused::Fixed);
        }
        Ok(())
    }

    /// Whether a directory takes every kind of change.
    fn changeable(&self, id: DirId) -> Result<(), Refused> {
        self.removable(id)?;
        if self.is_too_large() {
            return Err(Refused::Full);
        }
        Ok(())
    }

    /// How many entries a directory has. None when it isn't there, or can't be
    /// used.
    pub fn len(&self, id: DirId) -> Option<u32> {
        self.dir(id).ok().map(|d| d.live)
    }

    /// The directories above this one, its parent first and a root last. None
    /// for a root, or for one that isn't there. Above one whose last move may
    /// or may not be stored, they are those from before it.
    pub fn ancestors(&self, id: DirId) -> impl Iterator<Item = DirId> {
        let above = |id: &DirId| {
            let parent = self.there(*id).ok()?.parent;
            (parent != DirId::NONE).then_some(parent)
        };
        // A directory is never below itself, so there are fewer than all.
        core::iter::successors(above(&id), above).take(D)
    }

    /// A directory's rows, tombstones too, and its history: what its changes
    /// feed needs. None when it isn't there, or can't be used.
    pub fn feed(&self, id: DirId) -> Option<(impl Iterator<Item = Row<'_>>, &History)> {
        let history = self.history(id)?;
        let of = move |e: &&Entry| e.state != State::Free && e.parent == id;
        let rows = self.entries.iter().filter(of).map(|e| Row {
            key: e.name(),
            object: match e.target {
                Target::Object(id) | Target::Past(id) => Some(id),
                Target::Directory(d) => self.id(d),
                _ => None,
            },
            kind: match e.target {
                Target::Object(_) => MemberKind::OBJECT,
                Target::Directory(_) | Target::Past(_) => MemberKind::COLLECTION,
                Target::Symbolic(_) => MemberKind::SYMBOLIC_LINK,
                Target::Variant(_) => MemberKind::VARIANT_LINK,
            },
            position: e.position,
            gone: e.state == State::Gone,
        });
        Some((rows, history))
    }

    /// A directory's last change, and how far back its readers may go on
    /// from. None when it isn't there, or can't be used.
    pub fn history(&self, id: DirId) -> Option<&History> {
        self.dir(id).ok().map(|d| &d.history)
    }

    /// The row of a live entry, and what it leads to.
    fn live(&self, k: &Key<'_>) -> Option<(usize, Target)> {
        let mut rows = self.entries.iter().enumerate();
        let (at, e) = rows.find(|(_, e)| e.is(k))?;
        (e.state == State::Live).then_some((at, e.target))
    }

    /// Goes down a path from a directory, as far as this tree can.
    ///
    /// An entry that is an object ends a path. When there is more of the
    /// path, that is an error: only a shared mount leads on to another
    /// manager, and there are none until C39.
    pub fn walk(&self, from: DirId, path: &[u8]) -> Result<Walked<'_>, Refused> {
        self.dir(from)?;
        if !is_walk_path(path) {
            return Err(Refused::InvalidPath);
        }
        let (mut at, mut consumed) = (from, 0);
        for (name, end) in components(path) {
            let (row, target) = self
                .live(&Key::new(at, name))
                .ok_or(Refused::no_entry(consumed))?;
            consumed = end;
            let link = |kind, text: u16| Found::Link {
                kind,
                target: self
                    .texts
                    .get(usize::from(text))
                    .map_or(&[][..], Text::target),
            };
            let found = match target {
                Target::Directory(d) => {
                    self.dir(d)?;
                    at = d;
                    continue;
                }
                Target::Object(_) if end != path.len() => {
                    return Err(Refused::no_directory(consumed));
                }
                Target::Object(_) => match self.entries.get(row).map(|e| &e.target) {
                    Some(Target::Object(id)) => Found::Object(id),
                    _ => return Err(Refused::Gone),
                },
                // Only a tombstone's.
                Target::Past(_) => return Err(Refused::Gone),
                Target::Symbolic(t) => link(MemberKind::SYMBOLIC_LINK, t),
                Target::Variant(t) => link(MemberKind::VARIANT_LINK, t),
            };
            return Ok(Walked { found, consumed });
        }
        Ok(Walked {
            found: Found::Directory(at),
            consumed,
        })
    }

    /// The directory of a path's last name, and that name. No link is
    /// followed.
    fn parent_of<'p>(&self, from: DirId, path: &'p [u8]) -> Result<(DirId, &'p [u8]), Refused> {
        let Some(cut) = path.iter().rposition(|c| *c == b'/') else {
            return Ok((from, path));
        };
        let (above, name) = path.split_at_checked(cut).unwrap_or((path, &[]));
        let w = self.walk(from, above)?;
        match w.found {
            Found::Directory(d) => Ok((d, name.strip_prefix(b"/").unwrap_or(name))),
            _ => Err(Refused::no_directory(w.consumed)),
        }
    }

    /// Finds a row for a new entry, and a slot where its directory is stored.
    /// It changes nothing.
    ///
    /// A stored directory whose slots are all taken purges a tombstone of its
    /// own, though there may be free rows. So does one whose pages are full
    /// and that can't have another ([`SHARED_PAGES`]).
    fn room(&self, k: &Key<'_>) -> Result<Room, Refused> {
        let stored = self.is_stored(k.parent);
        let (mut own, mut free) = (None, None);
        let mut oldest: Option<(usize, &Entry)> = None;
        let mut oldest_here: Option<(usize, &Entry)> = None;
        let mut slots = [false; SLOTS];
        for (at, e) in self.entries.iter().enumerate() {
            let here = stored && e.state != State::Free && e.parent == k.parent;
            if here && let Some(s) = slots.get_mut(usize::from(e.slot)) {
                *s = true;
            }
            match e.state {
                State::Live if e.is(k) => return Err(Refused::EntryExists),
                State::Live => {}
                State::Free => free = free.or(Some(at)),
                State::Gone if e.is(k) => own = Some((at, e.slot)),
                State::Gone => {
                    let older = |o: &(usize, &Entry)| e.position < o.1.position;
                    if oldest.as_ref().is_none_or(older) {
                        oldest = Some((at, e));
                    }
                    if here && oldest_here.as_ref().is_none_or(older) {
                        oldest_here = Some((at, e));
                    }
                }
            }
        }
        if let Some((at, slot)) = own {
            let purges = None;
            return Ok(Room { at, slot, purges });
        }
        let purged = |(at, e): (usize, &Entry), slot| Room {
            at,
            slot,
            purges: Some((e.parent, e.position)),
        };
        let free_slot = slots.iter().take(S).position(|s| !s);
        let fits = |slot: &usize| {
            let page = u32::from(keep::page_of(*slot as u8));
            let has = self.kept(k.parent).map_or(0, |k| u32::from(k.pages));
            page < has.max(OWN_PAGES) || self.shared_pages() < SHARED_PAGES
        };
        let slot = match free_slot.filter(|s| !stored || fits(s)) {
            _ if !stored => 0,
            Some(slot) => slot as u8,
            None => {
                let (at, e) = oldest_here.ok_or(Refused::Full)?;
                return Ok(purged((at, e), e.slot));
            }
        };
        if let Some(at) = free {
            let purges = None;
            return Ok(Room { at, slot, purges });
        }
        Ok(purged(oldest.ok_or(Refused::Full)?, slot))
    }

    /// The last position that was given to any change.
    fn given(&self) -> Result<u64, Refused> {
        let now = self.position.as_ref().map(Position::current);
        now.ok_or(Refused::Full)
    }

    /// The position of a change in this directory, if there is one left:
    /// above `given`, and above the directory's own last (module docs).
    fn position_in(&self, dir: DirId, given: u64) -> Result<u64, Refused> {
        let last = self.dir(dir)?.history.last();
        let next = given.max(last).checked_add(1);
        next.filter(|p| *p < POSITIONS).ok_or(Refused::Full)
    }

    // ---- Working a change out. Nothing here changes anything. ----

    fn work_out_make<'c>(
        &self,
        dir: DirId,
        name: &'c [u8],
        new: New<'c>,
    ) -> Result<Change<'c>, Refused> {
        self.changeable(dir)?;
        if !is_entry_name(name) {
            return Err(Refused::InvalidPath);
        }
        let key = Key::new(dir, name);
        // That the name is taken is said before that a table is full.
        let room = self.room(&key);
        if room.as_ref().is_err_and(|e| *e == Refused::EntryExists) {
            return Err(Refused::EntryExists);
        }
        let row = || {
            let row = self.texts.iter().position(|t| t.len == 0);
            let row = row.filter(|_| self.free_texts() > self.unknown.texts);
            let row = row.ok_or(Refused::Limit { maximum: L })?;
            Ok::<_, Refused>(row as u16)
        };
        let (target, text) = match new {
            New::Object(id) => (Target::Object(*id), None),
            New::Symbolic(t) => {
                let row = row()?;
                (Target::Symbolic(row), Some((row, t)))
            }
            New::Variant(t) => {
                let row = row()?;
                (Target::Variant(row), Some((row, t)))
            }
            New::Directory if self.free_dirs() <= self.unknown.dirs => {
                return Err(Refused::Limit { maximum: D });
            }
            New::Directory => (Target::Directory(self.vacant_dir()?), None),
        };
        let room = room?;
        // A tombstone's row is as good as a free one, here and when the store
        // is read.
        if self.not_live() <= self.unknown.entries {
            return Err(Refused::Full);
        }
        let position = self.position_in(dir, self.given()?)?;
        Ok(Change {
            put: Some(Put {
                room,
                key,
                target,
                position,
                text,
            }),
            makes: match target {
                Target::Directory(d) => Some((d, None)),
                _ => None,
            },
            changed: Changed([Some(dir), None]),
            ..Change::NONE
        })
    }

    /// The rows without a live entry.
    fn not_live(&self) -> u32 {
        let rows = self.entries.iter();
        rows.filter(|e| e.state != State::Live).count() as u32
    }

    fn free_dirs(&self) -> u32 {
        self.dirs.iter().filter(|d| d.is_none()).count() as u32
    }

    fn free_texts(&self) -> u32 {
        self.texts.iter().filter(|t| t.len == 0).count() as u32
    }

    /// The number that the next directory gets. A row that was used 2^32 - 1
    /// times is used no more.
    fn vacant_dir(&self) -> Result<DirId, Refused> {
        let rows = self.dirs.iter().zip(&self.generations).enumerate();
        let mut free = rows.filter(|(_, (d, _))| d.is_none());
        free.find_map(|(row, (_, g))| Some(DirId::new(row as u32, g.checked_add(1)?)))
            .ok_or(Refused::Limit { maximum: D })
    }

    fn work_out_unlink(
        &self,
        dir: DirId,
        name: &[u8],
        directory: bool,
    ) -> Result<Change<'static>, Refused> {
        self.removable(dir)?;
        if !is_entry_name(name) {
            return Err(Refused::InvalidPath);
        }
        let k = Key::new(dir, name);
        let (at, target) = self.live(&k).ok_or(Refused::no_entry(0))?;
        let removes = match (target, directory) {
            (Target::Directory(d), true) if self.dir(d)?.live != 0 => {
                return Err(Refused::NotEmpty);
            }
            (Target::Directory(d), true) => Some(d),
            (Target::Directory(_), false) => return Err(Refused::IsADirectory),
            (_, true) => {
                return Err(Refused::no_directory(name.len()));
            }
            (_, false) => None,
        };
        if self.is_too_large() && !self.fits_without(at) {
            return Err(Refused::Full);
        }
        Ok(Change {
            bury: Some((at, dir, self.position_in(dir, self.given()?)?)),
            removes,
            frees: match target {
                Target::Symbolic(t) | Target::Variant(t) => Some(t),
                _ => None,
            },
            changed: Changed([Some(dir), removes]),
            ..Change::NONE
        })
    }

    /// Whether a stored directory has another entry for the object of `d`: a
    /// damaged one, since the object names one parent. With both, the
    /// directory itself would be damaged at the next start.
    fn has_another(&self, dir: DirId, d: DirId) -> bool {
        let object = self.id(d);
        object.is_some()
            && self.entries.iter().any(|e| {
                let to = match e.target {
                    Target::Directory(to) if e.state == State::Live && e.parent == dir => to,
                    _ => return false,
                };
                to != d && self.id(to) == object
            })
    }

    fn work_out_rename<'c>(
        &self,
        dir: DirId,
        from: &[u8],
        to: &'c [u8],
    ) -> Result<Change<'c>, Refused> {
        self.changeable(dir)?;
        if [from, to].iter().any(|p| p.is_empty() || !is_walk_path(p)) {
            return Err(Refused::InvalidPath);
        }
        let (old, name) = self.parent_of(dir, from)?;
        let (at, target) = self.live(&Key::new(old, name)).ok_or(Refused::no_entry(
            (from.len() - name.len()).saturating_sub(1),
        ))?;
        let moved = match target {
            Target::Directory(d) => {
                self.dir(d)?;
                Some(d)
            }
            _ => None,
        };
        let (new, name) = self.parent_of(dir, to).map_err(Refused::of_to)?;
        if self.is_stored(old) != self.is_stored(new) {
            return Err(Refused::Fixed);
        }
        if let Some(d) = moved
            && (new == d || self.ancestors(new).any(|a| a == d))
        {
            return Err(Refused::InsideItself);
        }
        if let Some(d) = moved
            && self.has_another(new, d)
        {
            return Err(Refused::Damaged);
        }
        let key = Key::new(new, name);
        let room = self.room(&key)?;
        let given = self.given()?;
        let position = self.position_in(new, given)?;
        // The second of the two. A position far ahead stays the one
        // directory's.
        let given = if new == old { position } else { given + 1 };
        let left = self.position_in(old, given)?;
        Ok(Change {
            put: Some(Put {
                room,
                key,
                target,
                position,
                text: None,
            }),
            bury: Some((at, old, left)),
            moves: moved.map(|d| (d, new)),
            changed: Changed([Some(old), Some(new)]),
            ..Change::NONE
        })
    }

    // ---- Writing. Nothing below here fails. ----

    /// Makes a change that was worked out, and that is stored if it has to
    /// be.
    fn write(&mut self, c: Change<'_>) -> Changed {
        if let Some(p) = &c.put {
            self.put(p);
        }
        if let Some((id, object)) = c.makes
            && let Some(p) = &c.put
        {
            self.begin(id, p.key.parent, p.position, object);
        }
        if let Some((at, dir, position)) = c.bury {
            self.bury(at, dir, position);
        }
        if let Some(t) = c.frees
            && let Some(t) = self.texts.get_mut(usize::from(t))
        {
            *t = Text::VACANT;
        }
        if let Some(d) = c.removes {
            // It has no live entry, so these are its tombstones.
            for e in self.entries.iter_mut().filter(|e| e.parent == d) {
                *e = Entry::VACANT;
            }
            if let (Some(k), Some(d)) = (self.kept.get_mut(d.row()), self.dirs.get_mut(d.row())) {
                *k = Kept::VACANT;
                *d = None;
            }
        }
        if let Some((d, parent)) = c.moves
            && let Some(d) = self.there_mut(d)
        {
            d.parent = parent;
        }
        c.changed
    }

    /// Takes the position that a change was given when it was worked out. It
    /// is the next one, but for a directory that is far ahead.
    fn spend(&mut self, position: u64) {
        let p = self.position.as_mut().and_then(Position::next);
        debug_assert!(p.is_some_and(|p| p <= position), "given twice");
    }

    fn put(&mut self, p: &Put<'_>) {
        if let Some((of, position)) = p.room.purges
            && let Some(d) = self.there_mut(of)
        {
            d.history.purge(position);
        }
        self.spend(p.position);
        if let Some(e) = self.entries.get_mut(p.room.at) {
            *e = Entry::live(&p.key, p.position, p.target, p.room.slot);
        }
        if let Some((row, from)) = p.text
            && let Some(t) = self.texts.get_mut(usize::from(row))
        {
            t.set(from);
        }
        if let Some(k) = self.kept.get_mut(p.key.parent.row())
            && k.how == Keeping::Stored
        {
            k.pages = k.pages.max(keep::page_of(p.room.slot) + 1);
        }
        if let Some(d) = self.there_mut(p.key.parent) {
            d.live += 1;
            d.history.changed(p.position);
        }
    }

    /// Puts a new directory in its row.
    fn begin(&mut self, id: DirId, parent: DirId, position: u64, object: Option<[u8; 32]>) {
        let row = id.row();
        if let (Some(d), Some(g), Some(k)) = (
            self.dirs.get_mut(row),
            self.generations.get_mut(row),
            self.kept.get_mut(row),
        ) {
            *g = id.generation();
            *k = object.map_or(Kept::VACANT, Kept::new);
            *d = Some(Dir {
                parent,
                live: 0,
                // Its readers start at its making: an older position is from
                // before a restart, or was never given.
                history: History::new(position),
            });
        }
    }

    /// Makes a live entry its own tombstone.
    fn bury(&mut self, at: usize, parent: DirId, position: u64) {
        self.spend(position);
        let target = self.entries.get(at).map(|e| e.target);
        let past = match target {
            Some(Target::Directory(d)) => self.id(d).map(Target::Past),
            _ => None,
        };
        if let Some(e) = self.entries.get_mut(at) {
            (e.state, e.position) = (State::Gone, position);
            e.target = past.unwrap_or(e.target);
        }
        if let Some(d) = self.there_mut(parent) {
            d.live -= 1;
            d.history.changed(position);
        }
    }

    // ---- The changes ----

    /// The changes, each kept in this store before anything here changes. A
    /// tree that isn't stored asks it for nothing.
    pub fn with<'t, B: Backing>(&'t mut self, backing: &'t mut B) -> Changes<'t, B, E, D, L, S> {
        Changes {
            tree: self,
            backing,
        }
    }

    fn volatile<'t>(&'t mut self, v: &'t mut Volatile) -> Changes<'t, Volatile, E, D, L, S> {
        self.with(v)
    }

    /// [`Changes::link`] in a volatile tree, as are those that follow.
    pub fn link(&mut self, dir: DirId, name: &[u8], id: &[u8; 32]) -> Result<Changed, Refused> {
        self.volatile(&mut Volatile).link(dir, name, id)
    }

    pub fn link_symbolic(
        &mut self,
        dir: DirId,
        name: &[u8],
        target: &[u8],
    ) -> Result<Changed, Refused> {
        self.volatile(&mut Volatile)
            .link_symbolic(dir, name, target)
    }

    pub fn link_variant(
        &mut self,
        dir: DirId,
        name: &[u8],
        target: &[u8],
    ) -> Result<Changed, Refused> {
        self.volatile(&mut Volatile).link_variant(dir, name, target)
    }

    pub fn make_directory(&mut self, dir: DirId, name: &[u8]) -> Result<Changed, Refused> {
        self.volatile(&mut Volatile).make_directory(dir, name)
    }

    pub fn unlink(&mut self, dir: DirId, name: &[u8], directory: bool) -> Result<Changed, Refused> {
        self.volatile(&mut Volatile).unlink(dir, name, directory)
    }

    pub fn rename(&mut self, dir: DirId, from: &[u8], to: &[u8]) -> Result<Changed, Refused> {
        self.volatile(&mut Volatile).rename(dir, from, to)
    }
}

/// A tree and the store that its changes go to first ([`Tree::with`]).
#[derive(Debug)]
pub struct Changes<
    't,
    B,
    const E: usize = ENTRIES,
    const D: usize = DIRECTORIES,
    const L: usize = LINKS,
    const S: usize = SLOTS,
> {
    tree: &'t mut Tree<E, D, L, S>,
    backing: &'t mut B,
}

impl<B: Backing, const E: usize, const D: usize, const L: usize, const S: usize>
    Changes<'_, B, E, D, L, S>
{
    /// Stores a change, and only then makes it.
    fn make(&mut self, c: Change<'_>) -> Result<Changed, Refused> {
        if self.tree.is_stored_change(&c) {
            self.begin(&c)?;
        }
        self.make_begun(c)
    }

    /// The store begins with a change that was worked out. What it lost in
    /// that may be a directory of the change.
    fn begin(&mut self, c: &Change<'_>) -> Result<(), Refused> {
        let begun = self.tree.begin_with(self.backing);
        self.tree.still_usable(c)?;
        begun.map_err(keep::refused)
    }

    fn make_begun(&mut self, c: Change<'_>) -> Result<Changed, Refused> {
        self.tree.store(self.backing, &c)?;
        Ok(self.tree.write(c))
    }

    fn put(&mut self, dir: DirId, name: &[u8], new: New<'_>) -> Result<Changed, Refused> {
        let c = self.tree.work_out_make(dir, name, new)?;
        self.make(c)
    }

    /// Makes an entry for an object. A directory's ID is refused: it has one
    /// parent (ADR 0078, rule 7). In a stored directory, so is one of the
    /// node's own well-known IDs.
    pub fn link(&mut self, dir: DirId, name: &[u8], id: &[u8; 32]) -> Result<Changed, Refused> {
        self.tree.changeable(dir)?;
        if self.tree.is_stored(dir) && is_own_well_known(&self.tree.node, id) {
            return Err(Refused::NotStorable);
        }
        if ObjectId::from_octets(*id).class() == Class::DIRECTORY {
            return Err(Refused::IsADirectory);
        }
        self.put(dir, name, New::Object(id))
    }

    pub fn link_symbolic(
        &mut self,
        dir: DirId,
        name: &[u8],
        target: &[u8],
    ) -> Result<Changed, Refused> {
        self.tree.changeable(dir)?;
        if !is_symbolic_target(target) {
            return Err(Refused::InvalidPath);
        }
        self.put(dir, name, New::Symbolic(target))
    }

    pub fn link_variant(
        &mut self,
        dir: DirId,
        name: &[u8],
        target: &[u8],
    ) -> Result<Changed, Refused> {
        self.tree.changeable(dir)?;
        check_variant_target(target).map_err(|e| match e {
            BadTarget::Form => Refused::InvalidPath,
            BadTarget::Variable => Refused::UnknownVariable,
        })?;
        self.put(dir, name, New::Variant(target))
    }

    /// Makes an empty directory, stored if the one it is in is.
    pub fn make_directory(&mut self, dir: DirId, name: &[u8]) -> Result<Changed, Refused> {
        let mut c = self.tree.work_out_make(dir, name, New::Directory)?;
        if self.tree.is_stored(dir) && c.makes.is_some() {
            self.begin(&c)?;
            let id = self.backing.fresh().map_err(keep::refused)?;
            if !self.tree.may_be_new(&id) {
                return Err(Refused::StorageFailed);
            }
            if let Some((_, object)) = &mut c.makes {
                *object = Some(id);
            }
            return self.make_begun(c);
        }
        self.make(c)
    }

    /// Removes an entry: an empty directory with `directory`, and anything
    /// else without.
    pub fn unlink(&mut self, dir: DirId, name: &[u8], directory: bool) -> Result<Changed, Refused> {
        let c = self.tree.work_out_unlink(dir, name, directory)?;
        self.make(c)
    }

    /// Moves an entry. Both paths start at `dir` and go down from there, so
    /// neither end is outside it. Nothing is replaced.
    ///
    /// The new place gets the lower position of the two, so that whoever
    /// reads both in order never finds the entry in neither.
    pub fn rename(&mut self, dir: DirId, from: &[u8], to: &[u8]) -> Result<Changed, Refused> {
        let c = self.tree.work_out_rename(dir, from, to)?;
        self.make(c)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "a test may stop")]
mod tests {
    use super::*;

    /// A hash that is the same says nothing yet: the directory and the name
    /// have to be too. No two names with one hash are at hand, so this forges
    /// it.
    #[test]
    fn names_with_one_hash_are_told_apart() {
        let k = Key::new(DirId::ROOT, b"name");
        let mut e = Entry {
            parent: k.parent,
            hash: k.hash,
            state: State::Live,
            len: 4,
            ..Entry::VACANT
        };
        e.name[..4].copy_from_slice(b"name");
        assert!(e.is(&k));
        for (parent, name) in [
            (DirId::ROOT, &b"nama"[..]),
            (DirId::ROOT, b"nam"),
            (DirId::ROOT, b"name\0"),
            (DirId::NETWORK, b"name"),
        ] {
            let hash = k.hash;
            assert!(!e.is(&Key { parent, name, hash }));
            assert_ne!(Key::new(parent, name).hash, hash);
        }
    }

    #[test]
    fn rows_are_as_large_as_planned() {
        assert!(size_of::<Entry>() <= 336, "{}", size_of::<Entry>());
        assert!(size_of::<Tree>() <= 200 << 10, "{}", size_of::<Tree>());
    }
}
