// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The directories of one node, in memory (ADR 0078, rules 5, 7 and 11).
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
//! **A change is worked out whole, then written.** Nothing can fail between
//! the first write and the last, and a change that is refused leaves
//! everything as it was: it purges no tombstone, and takes no position.
//!
//! **A tree is large,** about 200 KiB, and most of a thread's stack. So it
//! is built where it stays: a `static` that starts as [`Tree::VACANT`], which
//! [`Tree::start`] makes a tree. No function returns one.

use aspis_manager::feed::{History, MemberKind, Position, Row};
use aspis_object_id::{Class, ObjectId};

use crate::name::{
    BadTarget, MAX_NAME, MAX_TARGET, check_variant_target, components, is_entry_name,
    is_symbolic_target, is_walk_path,
};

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
    const NONE: DirId = DirId(0);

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
    /// Every row has a live entry.
    Full,
    InsideItself,
    UnknownVariable,
    /// The directory takes no change.
    Fixed,
    /// There are this many directories, or links, and no room for more.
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
        len: 0,
        name: [0; MAX_NAME],
    };

    fn name(&self) -> &[u8] {
        self.name.get(..usize::from(self.len)).unwrap_or(&[])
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
}

/// A row for a new entry, found but not yet taken.
struct Room {
    at: usize,
    /// The tombstone that goes for it, by its directory and position.
    purges: Option<(DirId, u64)>,
}

/// What a new entry is to lead to.
enum New<'n> {
    Object(&'n [u8; 32]),
    Symbolic(&'n [u8]),
    Variant(&'n [u8]),
    Directory,
}

/// A node's directories (module docs). `E` rows for entries, `D` for
/// directories and `L` for links. Two of the directories are the roots.
#[derive(Debug, PartialEq, Eq)]
pub struct Tree<const E: usize = ENTRIES, const D: usize = DIRECTORIES, const L: usize = LINKS> {
    /// None until it starts.
    position: Option<Position>,
    entries: [Entry; E],
    dirs: [Option<Dir>; D],
    /// How often each row of `dirs` was used.
    generations: [u32; D],
    texts: [Text; L],
}

impl<const E: usize, const D: usize, const L: usize> Tree<E, D, L> {
    const FITS: () = assert!(
        D >= 2 && D <= u32::MAX as usize && L <= u16::MAX as usize,
        "two roots, and rows that their numbers can name"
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

    fn dir(&self, id: DirId) -> Result<&Dir, Refused> {
        let row = id.row();
        if self.generations.get(row) != Some(&id.generation()) {
            return Err(Refused::Gone);
        }
        self.dirs
            .get(row)
            .and_then(Option::as_ref)
            .ok_or(Refused::Gone)
    }

    fn dir_mut(&mut self, id: DirId) -> Option<&mut Dir> {
        self.dir(id).ok()?;
        self.dirs.get_mut(id.row())?.as_mut()
    }

    /// The directory, if it takes changes.
    fn changeable(&self, id: DirId) -> Result<&Dir, Refused> {
        let d = self.dir(id)?;
        if id == DirId::NETWORK {
            return Err(Refused::Fixed);
        }
        Ok(d)
    }

    /// How many entries a directory has. None when it isn't there.
    pub fn len(&self, id: DirId) -> Option<u32> {
        self.dir(id).ok().map(|d| d.live)
    }

    /// The directories above this one, its parent first and a root last. None
    /// for a root, or for one that isn't there.
    pub fn ancestors(&self, id: DirId) -> impl Iterator<Item = DirId> {
        let above = |id: &DirId| {
            let parent = self.dir(*id).ok()?.parent;
            (parent != DirId::NONE).then_some(parent)
        };
        // A directory is never below itself, so there are fewer than all.
        core::iter::successors(above(&id), above).take(D)
    }

    /// A directory's rows, tombstones too, and its history: what its changes
    /// feed needs. None when it isn't there.
    pub fn feed(&self, id: DirId) -> Option<(impl Iterator<Item = Row<'_>>, &History)> {
        let history = self.history(id)?;
        let of = move |e: &&Entry| e.state != State::Free && e.parent == id;
        let rows = self.entries.iter().filter(of).map(|e| Row {
            key: e.name(),
            object: match e.target {
                Target::Object(id) => Some(id),
                _ => None,
            },
            kind: match e.target {
                Target::Object(_) => MemberKind::OBJECT,
                Target::Directory(_) => MemberKind::COLLECTION,
                Target::Symbolic(_) => MemberKind::SYMBOLIC_LINK,
                Target::Variant(_) => MemberKind::VARIANT_LINK,
            },
            position: e.position,
            gone: e.state == State::Gone,
        });
        Some((rows, history))
    }

    /// A directory's last change, and how far back its readers may go on
    /// from. None when it isn't there.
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

    /// Finds a row for a new entry, and changes nothing.
    fn room(&self, k: &Key<'_>) -> Result<Room, Refused> {
        let (mut own, mut free) = (None, None);
        let mut oldest: Option<(usize, &Entry)> = None;
        for (at, e) in self.entries.iter().enumerate() {
            match e.state {
                State::Live if e.is(k) => return Err(Refused::EntryExists),
                State::Live => {}
                State::Free => free = free.or(Some(at)),
                State::Gone if e.is(k) => own = Some(at),
                State::Gone => {
                    if oldest.is_none_or(|(_, o)| e.position < o.position) {
                        oldest = Some((at, e));
                    }
                }
            }
        }
        if let Some(at) = own.or(free) {
            return Ok(Room { at, purges: None });
        }
        let (at, e) = oldest.ok_or(Refused::Full)?;
        Ok(Room {
            at,
            purges: Some((e.parent, e.position)),
        })
    }

    /// Whether there are positions for a change, which takes two at most.
    fn positions_left(&self) -> Result<(), Refused> {
        let now = self.position.as_ref().map(Position::current);
        match now.and_then(|p| p.checked_add(2)) {
            Some(_) => Ok(()),
            None => Err(Refused::Full),
        }
    }

    // ---- Writing. Nothing below here fails, once a change has begun. ----

    fn next_position(&mut self) -> u64 {
        let p = self.position.as_mut().and_then(Position::next);
        debug_assert!(p.is_some(), "`positions_left` was asked");
        p.unwrap_or(u64::MAX)
    }

    fn put(&mut self, room: Room, k: &Key<'_>, target: Target) -> u64 {
        if let Some((of, position)) = room.purges
            && let Some(d) = self.dir_mut(of)
        {
            d.history.purge(position);
        }
        let position = self.next_position();
        if let Some(e) = self.entries.get_mut(room.at) {
            *e = Entry {
                parent: k.parent,
                hash: k.hash,
                position,
                target,
                state: State::Live,
                len: k.name.len() as u8,
                name: [0; MAX_NAME],
            };
            for (to, from) in e.name.iter_mut().zip(k.name) {
                *to = *from;
            }
        }
        if let Some(d) = self.dir_mut(k.parent) {
            d.live += 1;
            d.history.changed(position);
        }
        position
    }

    /// Makes a live entry its own tombstone.
    fn bury(&mut self, at: usize, parent: DirId) {
        let position = self.next_position();
        if let Some(e) = self.entries.get_mut(at) {
            (e.state, e.position) = (State::Gone, position);
        }
        if let Some(d) = self.dir_mut(parent) {
            d.live -= 1;
            d.history.changed(position);
        }
    }

    // ---- The changes ----

    fn make(&mut self, dir: DirId, name: &[u8], new: New<'_>) -> Result<Changed, Refused> {
        self.changeable(dir)?;
        if !is_entry_name(name) {
            return Err(Refused::InvalidPath);
        }
        let k = Key::new(dir, name);
        // That the name is taken is said before that a table is full.
        let room = self.room(&k);
        if room.as_ref().is_err_and(|e| *e == Refused::EntryExists) {
            return Err(Refused::EntryExists);
        }
        let row = || {
            let row = self.texts.iter().position(|t| t.len == 0);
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
            New::Directory => (Target::Directory(self.vacant_dir()?), None),
        };
        let room = room?;
        self.positions_left()?;

        let position = self.put(room, &k, target);
        if let Some((row, from)) = text
            && let Some(t) = self.texts.get_mut(usize::from(row))
        {
            t.len = from.len() as u16;
            t.octets.fill(0);
            for (to, from) in t.octets.iter_mut().zip(from) {
                *to = *from;
            }
        }
        if let Target::Directory(id) = target
            && let (Some(d), Some(g)) = (
                self.dirs.get_mut(id.row()),
                self.generations.get_mut(id.row()),
            )
        {
            *g = id.generation();
            *d = Some(Dir {
                parent: dir,
                live: 0,
                // Its readers start at its making: an older position is from
                // before a restart, or was never given.
                history: History::new(position),
            });
        }
        Ok(Changed([Some(dir), None]))
    }

    /// The number that the next directory gets. A row that was used 2^32 - 1
    /// times is used no more.
    fn vacant_dir(&self) -> Result<DirId, Refused> {
        let rows = self.dirs.iter().zip(&self.generations).enumerate();
        let mut free = rows.filter(|(_, (d, _))| d.is_none());
        free.find_map(|(row, (_, g))| Some(DirId::new(row as u32, g.checked_add(1)?)))
            .ok_or(Refused::Limit { maximum: D })
    }

    /// Makes an entry for an object. A directory's ID is refused: it has one
    /// parent (ADR 0078, rule 7).
    pub fn link(&mut self, dir: DirId, name: &[u8], id: &[u8; 32]) -> Result<Changed, Refused> {
        self.changeable(dir)?;
        if ObjectId::from_octets(*id).class() == Class::DIRECTORY {
            return Err(Refused::IsADirectory);
        }
        self.make(dir, name, New::Object(id))
    }

    pub fn link_symbolic(
        &mut self,
        dir: DirId,
        name: &[u8],
        target: &[u8],
    ) -> Result<Changed, Refused> {
        self.changeable(dir)?;
        if !is_symbolic_target(target) {
            return Err(Refused::InvalidPath);
        }
        self.make(dir, name, New::Symbolic(target))
    }

    pub fn link_variant(
        &mut self,
        dir: DirId,
        name: &[u8],
        target: &[u8],
    ) -> Result<Changed, Refused> {
        self.changeable(dir)?;
        check_variant_target(target).map_err(|e| match e {
            BadTarget::Form => Refused::InvalidPath,
            BadTarget::Variable => Refused::UnknownVariable,
        })?;
        self.make(dir, name, New::Variant(target))
    }

    pub fn make_directory(&mut self, dir: DirId, name: &[u8]) -> Result<Changed, Refused> {
        self.make(dir, name, New::Directory)
    }

    /// Removes an entry: an empty directory with `directory`, and anything
    /// else without.
    pub fn unlink(&mut self, dir: DirId, name: &[u8], directory: bool) -> Result<Changed, Refused> {
        self.changeable(dir)?;
        if !is_entry_name(name) {
            return Err(Refused::InvalidPath);
        }
        let k = Key::new(dir, name);
        let (at, target) = self.live(&k).ok_or(Refused::no_entry(0))?;
        let removed = match (target, directory) {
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
        self.positions_left()?;

        self.bury(at, dir);
        if let Target::Symbolic(t) | Target::Variant(t) = target
            && let Some(t) = self.texts.get_mut(usize::from(t))
        {
            *t = Text::VACANT;
        }
        if let Some(d) = removed {
            // It has no live entry, so these are its tombstones.
            for e in self.entries.iter_mut().filter(|e| e.parent == d) {
                *e = Entry::VACANT;
            }
            if let Some(d) = self.dirs.get_mut(d.row()) {
                *d = None;
            }
        }
        Ok(Changed([Some(dir), removed]))
    }

    /// Moves an entry. Both paths start at `dir` and go down from there, so
    /// neither end is outside it. Nothing is replaced.
    ///
    /// The new place gets the lower position of the two, so that whoever
    /// reads both in order never finds the entry in neither.
    pub fn rename(&mut self, dir: DirId, from: &[u8], to: &[u8]) -> Result<Changed, Refused> {
        self.changeable(dir)?;
        if [from, to].iter().any(|p| p.is_empty() || !is_walk_path(p)) {
            return Err(Refused::InvalidPath);
        }
        let (old, name) = self.parent_of(dir, from)?;
        let (at, target) = self.live(&Key::new(old, name)).ok_or(Refused::no_entry(
            (from.len() - name.len()).saturating_sub(1),
        ))?;
        let (new, name) = self.parent_of(dir, to).map_err(Refused::of_to)?;
        if let Target::Directory(d) = target
            && (new == d || self.ancestors(new).any(|a| a == d))
        {
            return Err(Refused::InsideItself);
        }
        let k = Key::new(new, name);
        let room = self.room(&k)?;
        self.positions_left()?;

        self.put(room, &k, target);
        self.bury(at, old);
        if let Target::Directory(d) = target
            && let Some(d) = self.dir_mut(d)
        {
            d.parent = new;
        }
        Ok(Changed([Some(old), Some(new)]))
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
