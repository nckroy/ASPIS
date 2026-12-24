// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a tree is stored, and read when it starts (ADR 0078, rule 11).
//!
//! **A change is one commit,** of 1 to 3 objects, and nothing in memory
//! changes before it. After a crash there is all of a change or none.
//!
//! | Change | Objects |
//! |---|---|
//! | A link, or an unlink of anything but a directory | the directory |
//! | A new directory | its parent, and its own |
//! | A rename | both parents, and the moved directory's |
//! | An unlink of a directory | its parent, and its own, which is deleted |
//!
//! - The pages are made of the rows in memory and the change. Every commit of
//!   a directory writes its header, with its last position and its floor.
//! - A change that surely wasn't made is reverted, and its directories go on.
//!   When nobody knows, or when the revert fails, they are as they are in
//!   memory no more: they fail ([`Refused::StorageFailed`]) until the tree
//!   starts again. A revert that only has to wait is the store's to make, and
//!   a directory whose revert fails then is lost then
//!   ([`Backing::lost`]).
//! - A store that has stopped has lost what wasn't committed, so there is
//!   nothing to revert, and the directories can still be read.
//!
//! **A tombstone in memory alone.** All directories share the rows. So one may
//! lose a tombstone to another's new entry, while the disk still has it, with
//! the floor of then. Those two agree. The slot is free in memory, and the
//! next commit writes the higher floor. A tombstone at or below its floor is
//! no entry when a directory is read.
//!
//! **At the start** each directory is reverted, so that what a manager that
//! crashed left behind is gone, and then read, a page at a time. What was
//! stored from these tables fits them again: the entries that are there do,
//! and the oldest tombstones go if they have to, as they do at any time.
//!
//! - Whether a directory is damaged depends on its record and its parent, and
//!   not on how much room there is. So its whole record is checked, also when
//!   the rows run out in the middle of it. One that is damaged takes no row,
//!   whatever it has, and others may have those that were its own.
//! - The order in which directories are read depends on their records alone
//!   too: a directory's children come in the order of their slots, after all
//!   those that were found before.
//! - One that is sound and doesn't fit is too large ([`Keeping::TooLarge`]).
//!   It is said to be damaged, so none is left out in silence.
//!
//! A program reads them one at a time ([`Tree::read_next`]), and answers calls
//! in between. Until the last is read, everything but `//` is
//! [`Refused::NotReady`], so nobody sees a tree that is half there. A
//! directory for which one piece has too little time goes on in the next one
//! where it stopped. So a store that is only slow keeps no directory away.
//!
//! **What isn't known.** That it fits again holds only while the store has no
//! more than the rows say. Where it may have more, whatever else took the
//! last rows would be acknowledged, and at the next start a sound directory
//! would find none left. So these rows stay free until the tree starts again:
//!
//! - Those of a new entry whose commit may or may not have been made, which
//!   isn't in the tables: one for the entry, and one for the directory or the
//!   text that comes with it. A rename needs none, and what may have been
//!   removed still has its own.
//! - All that were free at a start that couldn't read a directory, which may
//!   have as much. So nothing new is made but in the place of something that
//!   was removed since.
//!
//! **A store that is too large.** Another system wrote it, or a directory was
//! damaged, others took its rows, and now it can be read again. Which
//! directory finds no room depends on all those that are read before it, so a
//! change could make it another. The tree then makes and moves nothing. It
//! removes an entry if every directory that can be used now still has its
//! rows at the next start ([`fits_without`](Tree::fits_without)). So the
//! store gets smaller until all of it fits.

use aspis_manager::feed::{History, Position};
use aspis_object_id::{Class, ObjectId, Uuid};

use super::{Change, Dir, DirId, Entry, Key, Put, Refused, State, Target, Text, Tree};
use crate::stored::{
    Backing, Bad, FAR, Header, IN_PAGE, Names, NotDone, Outcome, PAGE, Record, SLOT, SLOTS, Unread,
    is_own_well_known, pages,
};

/// How a directory is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Keeping {
    /// In memory alone. It is the first, so that a tree before its start is
    /// all zeros.
    Volatile,
    Stored,
    /// Its pages can't be used.
    Damaged,
    /// Its record is right, and the tables have no room for what is in it,
    /// which is this much. Whoever asks is told that it is damaged.
    TooLarge(Rows),
    /// Nobody knows what its pages have.
    Failed,
}

impl Keeping {
    /// Why a directory that is kept like this can't be used, if it can't.
    pub(super) fn usable(self) -> Result<(), Refused> {
        match self {
            Keeping::Volatile | Keeping::Stored => Ok(()),
            Keeping::Damaged | Keeping::TooLarge(_) => Err(Refused::Damaged),
            Keeping::Failed => Err(Refused::StorageFailed),
        }
    }
}

/// What is stored of a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Kept {
    pub(super) how: Keeping,
    /// How many pages its object has.
    pub(super) pages: u8,
    pub(super) id: [u8; 32],
}

impl Kept {
    pub(super) const VACANT: Kept = Kept {
        how: Keeping::Volatile,
        pages: 0,
        id: [0; 32],
    };

    /// That of a new directory, which has a header.
    pub(super) fn new(id: [u8; 32]) -> Kept {
        Kept {
            how: Keeping::Stored,
            pages: 1,
            id,
        }
    }

    /// That of one that isn't read yet, in a tree of so many slots. It counts
    /// as the largest until the store says how many pages it has, whatever
    /// becomes of it: they are in the store.
    fn unread(id: [u8; 32], slots: usize) -> Kept {
        Kept {
            pages: pages(slots) as u8,
            ..Kept::new(id)
        }
    }
}

/// A number of rows of each table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Rows {
    pub(super) entries: u32,
    pub(super) dirs: u32,
    pub(super) texts: u32,
}

impl Rows {
    pub(super) const NONE: Rows = Rows {
        entries: 0,
        dirs: 0,
        texts: 0,
    };

    /// One entry more, and what comes with it.
    fn add(&mut self, directory: bool, link: bool) {
        self.entries += 1;
        self.dirs += u32::from(directory);
        self.texts += u32::from(link);
    }

    /// What is left of these. None if they are too few.
    fn without(self, o: Rows) -> Option<Rows> {
        Some(Rows {
            entries: self.entries.checked_sub(o.entries)?,
            dirs: self.dirs.checked_sub(o.dirs)?,
            texts: self.texts.checked_sub(o.texts)?,
        })
    }
}

/// What tells an entry that was read from the others of its directory, in
/// short: not all of them may have a row to compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Mark {
    /// 0 for a slot without an entry.
    position: u64,
    /// Half of the hash of its name.
    name: u32,
    /// That of the ID of the directory that it leads to, and 0 for others.
    child: u32,
}

impl Mark {
    pub(super) const NONE: Mark = Mark {
        position: 0,
        name: 0,
        child: 0,
    };

    fn of(dir: DirId, r: &Record<'_>) -> Mark {
        Mark {
            position: r.position,
            name: Key::new(dir, r.name).hash as u32,
            child: child(r).map_or(0, |id| Key::new(dir, id).hash as u32 | 1),
        }
    }
}

/// The directory that an entry leads to, if it isn't gone.
fn child<'i>(r: &'i Record<'_>) -> Option<&'i [u8; 32]> {
    match &r.names {
        Names::Directory(id) if !r.gone => Some(id),
        _ => None,
    }
}

/// Why a directory isn't read yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Halt {
    /// It can't be used, for this reason.
    Unusable(Keeping),
    /// The store had no time. What was read of it stays.
    Later,
}

/// The page that a slot is in.
pub(super) const fn page_of(slot: u8) -> u8 {
    1 + slot / IN_PAGE as u8
}

impl From<Keeping> for Halt {
    fn from(how: Keeping) -> Halt {
        Halt::Unusable(how)
    }
}

impl From<Unread> for Halt {
    fn from(e: Unread) -> Halt {
        match e {
            Unread::Failed => Halt::Unusable(Keeping::Failed),
            Unread::Damaged => Halt::Unusable(Keeping::Damaged),
            Unread::Busy => Halt::Later,
        }
    }
}

impl From<NotDone> for Halt {
    fn from(e: NotDone) -> Halt {
        match e {
            NotDone::Busy => Halt::Later,
            NotDone::Failed | NotDone::NoSpace | NotDone::Stopped => {
                Halt::Unusable(Keeping::Failed)
            }
        }
    }
}

impl From<Bad> for Halt {
    fn from(_: Bad) -> Halt {
        Halt::Unusable(Keeping::Damaged)
    }
}

/// Reverts a directory that is read next. A store that can't do it doesn't say
/// whether its device failed or what it has of the directory is damaged, but
/// it does when it is asked for a page. Damage stays, so nobody tries again.
fn take_back<B: Backing>(b: &mut B, id: &[u8; 32]) -> Result<(), Halt> {
    match b.revert(id) {
        Err(NotDone::Failed) if b.pages(id) == Err(Unread::Damaged) => Err(Keeping::Damaged.into()),
        r => Ok(r?),
    }
}

/// How far a tree is read. It has no `Option`, so that nothing of
/// [`Tree::VACANT`] is another octet than 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reading {
    /// The stored directories aren't read yet.
    pub(super) on: bool,
    /// Nobody will read them in this run ([`Tree::give_up`]).
    pub(super) given_up: bool,
    /// The root's object is known.
    root: bool,
    /// The row of the directory that is next.
    next: usize,
    /// The highest position so far.
    highest: u64,
    part: Part,
}

impl Reading {
    pub(super) const NONE: Reading = Reading {
        on: false,
        given_up: false,
        root: false,
        next: 0,
        highest: 0,
        part: Part::NONE,
    };
}

/// What is read of the directory that is next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Part {
    /// The page that comes next. 0 before anything is read.
    page: u32,
    /// How many there are.
    has: u32,
    /// The header's.
    highest: u64,
    floor: u64,
    /// What its entries need, and whether they found no room.
    need: Rows,
    short: bool,
}

impl Part {
    const NONE: Part = Part {
        page: 0,
        has: 0,
        highest: 0,
        floor: 0,
        need: Rows::NONE,
        short: false,
    };
}

/// What a piece of the start did ([`Tree::read_next`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// This directory was read, or can't be used, which [`Tree::check`] says
    /// once all are.
    One(DirId, Result<(), Refused>),
    /// The store failed at this one. The next call reads it again.
    Again(DirId),
    /// The store had no time for all of this one. The next call goes on where
    /// this one stopped, which is further than before if it `got` anything.
    Later { dir: DirId, got: bool },
    /// All are read, and the tree can be used.
    All,
}

/// Makes the object of a root directory, empty, for [`Tree::start_stored`],
/// with the mark by which a later start finds it ([`MARK`](crate::stored::MARK)).
/// Whoever sets a node up does it once. A root that is missing later is
/// damage, and never made anew.
///
/// After [`Refused::StorageFailed`] nobody may know whether it was made. The
/// caller then looks for it again, as at any start.
pub fn make_root<B: Backing>(b: &mut B, id: &[u8; 32]) -> Result<(), Refused> {
    match store_root(b, id) {
        Outcome::Done => Ok(()),
        Outcome::Unknown => Err(Refused::StorageFailed),
        Outcome::Not(e) => Err(refused(e)),
    }
}

/// The same, for a caller that has to tell what surely wasn't done.
pub(crate) fn store_root<B: Backing>(b: &mut B, id: &[u8; 32]) -> Outcome {
    let header = Header {
        parent: None,
        highest: 1,
        floor: 1,
    };
    let mut staged = || {
        b.create(id, 1)?;
        header.write(b.buffer()).ok_or(NotDone::Failed)?;
        b.write(id, 0)?;
        b.mark(id)
    };
    let outcome = match staged() {
        Ok(()) => b.commit(&[*id]),
        Err(e) => Outcome::Not(e),
    };
    if let Outcome::Not(_) = outcome {
        // If this fails too, the store drops the object when it starts, or
        // the next start does.
        let _ = b.revert(id);
    }
    outcome
}

pub(super) fn refused(e: NotDone) -> Refused {
    match e {
        NotDone::NoSpace => Refused::Full,
        NotDone::Busy => Refused::NotReady,
        NotDone::Failed | NotDone::Stopped => Refused::StorageFailed,
    }
}

impl<const E: usize, const D: usize, const L: usize, const S: usize> Tree<E, D, L, S> {
    // ---- A change ----

    /// Whether a directory made now may have this ID.
    pub(crate) fn may_be_new(&self, id: &[u8; 32]) -> bool {
        ObjectId::from_octets(*id).class() == Class::DIRECTORY
            && !is_own_well_known(&self.node, id)
            && self.kept.iter().all(|k| k.id != *id)
    }

    /// The directories whose objects a change is of, each once.
    fn set_of(c: &Change<'_>) -> [Option<DirId>; 3] {
        let put = c.put.as_ref().map(|p| p.key.parent);
        let bury = c.bury.map(|b| b.1).filter(|d| Some(*d) != put);
        let other = c.makes.map(|m| m.0).or(c.moves.map(|m| m.0));
        [put, bury, other.or(c.removes)]
    }

    /// The ID of a directory of a change, which may be about to be made.
    fn id_in(&self, c: &Change<'_>, dir: DirId) -> Option<[u8; 32]> {
        match c.makes {
            Some((d, object)) if d == dir => object,
            _ => self.id(dir),
        }
    }

    /// Whether a change is one of stored directories.
    pub(super) fn is_stored_change(&self, c: &Change<'_>) -> bool {
        let set = Self::set_of(c);
        set.iter().flatten().any(|d| self.is_stored(*d))
    }

    /// Makes a change of stored directories durable. Memory stays as it is,
    /// but that directories may fail.
    pub(super) fn store<B: Backing>(&mut self, b: &mut B, c: &Change<'_>) -> Result<(), Refused> {
        let set = Self::set_of(c);
        if !self.is_stored_change(c) {
            return Ok(());
        }
        let mut ids = [[0; 32]; 3];
        let mut count = 0;
        for (to, dir) in ids.iter_mut().zip(set.iter().flatten()) {
            *to = self.id_in(c, *dir).ok_or(Refused::StorageFailed)?;
            count += 1;
        }
        let ids = ids.get(..count).unwrap_or(&[]);
        let outcome = match self.stage(b, c, set) {
            Ok(()) => b.commit(ids),
            Err(e) => Outcome::Not(e),
        };
        match outcome {
            Outcome::Done => Ok(()),
            Outcome::Not(why) => {
                let mut e = refused(why);
                for (id, dir) in ids.iter().zip(set.iter().flatten()) {
                    // What a later commit might take along may not stay. A
                    // store that owes the revert sees to that itself.
                    let stays = |e| !matches!(e, NotDone::Stopped | NotDone::Busy);
                    let left = why != NotDone::Stopped && b.revert(id).is_err_and(stays);
                    // The client then has to know of the directory, and not
                    // of what came first.
                    if left && self.fail(*dir) {
                        e = Refused::StorageFailed;
                    }
                }
                Err(e)
            }
            Outcome::Unknown => {
                self.unsure = true;
                for dir in set.into_iter().flatten() {
                    self.fail(dir);
                }
                // The disk may have these positions, so no other change
                // gets them.
                let put = c.put.as_ref().map(|p| p.position);
                for p in [put, c.bury.map(|b| b.2)].into_iter().flatten() {
                    self.spend(p);
                }
                // A rename makes no entry more than there were, and what goes
                // keeps its rows here.
                if let (Some(p), None) = (&c.put, &c.bury) {
                    self.unknown.add(c.makes.is_some(), p.text.is_some());
                }
                Err(Refused::StorageFailed)
            }
        }
    }

    /// Nobody knows what is stored of a directory. False for one that is only
    /// about to be made: it isn't there.
    fn fail(&mut self, dir: DirId) -> bool {
        let there = self.there(dir).is_ok();
        if there && let Some(k) = self.kept.get_mut(dir.row()) {
            k.how = Keeping::Failed;
        }
        there
    }

    /// Writes the pages of a change, and commits nothing.
    fn stage<B: Backing>(
        &self,
        b: &mut B,
        c: &Change<'_>,
        set: [Option<DirId>; 3],
    ) -> Result<(), NotDone> {
        for dir in set.into_iter().flatten() {
            let id = self.id_in(c, dir).ok_or(NotDone::Failed)?;
            if c.removes == Some(dir) {
                b.delete(&id)?;
                continue;
            }
            let has = match c.makes {
                Some((d, _)) if d == dir => {
                    b.create(&id, 1)?;
                    1
                }
                _ => self.kept(dir).map_or(0, |k| k.pages),
            };
            let put = c.put.as_ref().filter(|p| p.key.parent == dir);
            let put = put.map(|p| page_of(p.room.slot));
            let buried = c.bury.filter(|b| b.1 == dir);
            let buried = buried.and_then(|b| self.entries.get(b.0));
            let buried = buried.map(|e| page_of(e.slot)).filter(|p| Some(*p) != put);
            if let Some(p) = put
                && p >= has
            {
                b.resize(&id, u32::from(p) + 1)?;
            }
            for page in [Some(0), put, buried].into_iter().flatten() {
                self.fill(c, dir, page, b.buffer()).ok_or(NotDone::Failed)?;
                b.write(&id, page.into())?;
            }
        }
        Ok(())
    }

    /// Writes into `out` what a page has once a change is made. None if the
    /// buffer isn't a page.
    fn fill(&self, c: &Change<'_>, dir: DirId, page: u8, out: &mut [u8]) -> Option<()> {
        let out = out.first_chunk_mut::<PAGE>()?;
        let Some(first) = page.checked_sub(1).map(|p| usize::from(p) * IN_PAGE) else {
            return self.header(c, dir)?.write(out);
        };
        let put = c.put.as_ref();
        let mut rows = [None; IN_PAGE];
        for (at, e) in self.entries.iter().enumerate() {
            let here = e.state != State::Free && e.parent == dir;
            // A tombstone whose row the change takes is purged.
            if here
                && put.is_none_or(|p| p.room.at != at)
                && let Some(i) = usize::from(e.slot).checked_sub(first)
                && let Some(row) = rows.get_mut(i)
            {
                *row = Some((at, e));
            }
        }
        for (i, (slot, row)) in out
            .as_chunks_mut::<SLOT>()
            .0
            .iter_mut()
            .zip(rows)
            .enumerate()
        {
            let is = |p: &&Put<'_>| p.key.parent == dir && usize::from(p.room.slot) == first + i;
            if let Some(p) = put.filter(is) {
                let text = p.text.map(|t| t.1);
                Record {
                    name: p.key.name,
                    position: p.position,
                    gone: false,
                    names: self.names(c, p.target, text, false)?,
                }
                .write(slot)?;
            } else if let Some((at, e)) = row {
                let buried = c.bury.filter(|b| b.0 == at);
                let gone = e.state == State::Gone || buried.is_some();
                Record {
                    name: e.name(),
                    position: buried.map_or(e.position, |b| b.2),
                    gone,
                    names: self.names(c, e.target, None, gone)?,
                }
                .write(slot)?;
            } else {
                slot.fill(0);
            }
        }
        Some(())
    }

    /// What an entry's slot says of its target. `text` is that of a link that
    /// is only about to be made.
    fn names<'r>(
        &'r self,
        c: &Change<'_>,
        target: Target,
        text: Option<&'r [u8]>,
        gone: bool,
    ) -> Option<Names<'r>> {
        let text = |row: u16| match text {
            _ if gone => Some(&[][..]),
            Some(t) => Some(t),
            None => self.texts.get(usize::from(row)).map(Text::target),
        };
        Some(match target {
            Target::Object(id) => Names::Object(id),
            Target::Past(id) => Names::Directory(id),
            Target::Directory(d) => Names::Directory(self.id_in(c, d)?),
            Target::Symbolic(t) => Names::Symbolic(text(t)?),
            Target::Variant(t) => Names::Variant(text(t)?),
        })
    }

    /// A directory's header once a change is made.
    fn header(&self, c: &Change<'_>, dir: DirId) -> Option<Header> {
        let put = c.put.as_ref();
        let (parent, history) = match (c.makes, c.moves) {
            (Some((d, _)), _) if d == dir => {
                let p = put?;
                (p.key.parent, History::new(p.position))
            }
            (_, Some((d, to))) if d == dir => (to, self.there(dir).ok()?.history),
            _ => {
                let d = self.there(dir).ok()?;
                (d.parent, d.history)
            }
        };
        let mut h = history;
        if let Some((_, at)) = put.and_then(|p| p.room.purges).filter(|p| p.0 == dir) {
            h.purge(at);
        }
        let put = put.filter(|p| p.key.parent == dir).map(|p| p.position);
        let buried = c.bury.filter(|b| b.1 == dir).map(|b| b.2);
        for p in [put, buried].into_iter().flatten() {
            h.changed(p);
        }
        Some(Header {
            parent: match parent {
                DirId::NONE => None,
                p => Some(self.id(p)?),
            },
            highest: h.last(),
            floor: h.floor(),
        })
    }

    /// What a page of a stored directory has now, for whoever compares it
    /// with the store's. False if it has no such page, or can't be used.
    pub fn page(&self, dir: DirId, page: u32, out: &mut [u8; PAGE]) -> bool {
        let there = self.dir(dir).is_ok()
            && self.is_stored(dir)
            && self.kept(dir).is_some_and(|k| page < k.pages.into());
        there && self.fill(&Change::NONE, dir, page as u8, out).is_some()
    }

    // ---- The start ----

    /// Makes it the tree that a store has, whatever it was: `/` is the
    /// directory of the ID `root`, with all that is below it, and `//` is
    /// empty, and volatile as ever.
    ///
    /// - `count` is as for [`start`](Tree::start). Every position to come is
    ///   above it, and above those of every directory that was read, but for
    ///   one of 2^62 or more. No honest record has one, unless another's led
    ///   it there. It counts for its own directory alone, so that no record
    ///   takes the positions of the others.
    /// - `node` is the node's authority now. None of its own well-known IDs
    ///   may be stored (KT-11).
    ///
    /// It never fails. [`unusable`](Tree::unusable) says which directories
    /// are damaged or couldn't be read, `/` among them.
    pub fn start_stored<B: Backing>(
        &mut self,
        b: &mut B,
        count: u64,
        node: &Uuid,
        root: &[u8; 32],
    ) {
        self.start_waiting(count);
        self.has_authority(node);
        self.has_root(root);
        // One for each directory, and one that says that there is no other.
        for _ in 0..=D {
            match self.read_next(b) {
                Read::All => break,
                Read::One(..) => {}
                Read::Again(_) | Read::Later { .. } => {
                    self.leave_next();
                }
            }
        }
        // Nobody can have watched `//` yet, so its history starts with the
        // others'.
        if let Some(p) = self.position.as_ref().map(Position::current)
            && let Some(d) = self.there_mut(DirId::NETWORK)
        {
            d.history = History::new(p);
        }
    }

    /// The same in pieces, so that others are served in between: the tree is
    /// one whose stored directories aren't read yet. All but `//` is
    /// [`Refused::NotReady`]. [`has_authority`](Tree::has_authority),
    /// [`has_root`](Tree::has_root) and [`read_next`](Tree::read_next) come
    /// then, in this order.
    pub fn start_waiting(&mut self, count: u64) {
        self.start(count);
        self.reading = Reading {
            on: true,
            highest: count,
            ..Reading::NONE
        };
    }

    /// The node's authority is known now, and with it the ID `0xf001` of its
    /// root directory.
    pub fn has_authority(&mut self, node: &Uuid) {
        self.node = node.octets();
    }

    /// The node's authority. None before it is known, and in a volatile tree.
    pub fn authority(&self) -> Option<Uuid> {
        (self.node != [0; 16]).then_some(Uuid::from_octets(self.node))
    }

    /// The object of this ID is the root directory's.
    pub fn has_root(&mut self, root: &[u8; 32]) {
        if let Some(k) = self.kept.first_mut()
            && self.reading.on
        {
            *k = Kept::unread(*root, S);
            (self.reading.root, self.reading.next) = (true, 0);
        }
    }

    /// Nobody knows which object is the root, and nobody will in this run. So
    /// the stored directories are never read, and `/` is
    /// [`Refused::Damaged`]: what is stored isn't what was written.
    pub(crate) fn give_up(&mut self) {
        self.reading.given_up = self.reading.on;
    }

    /// The directory that is read next, once the root is known. A directory's
    /// children get rows after its own, so one pass over the rows meets them
    /// all.
    fn next_dir(&self) -> Option<DirId> {
        let r = &self.reading;
        let rows = self.generations.iter().zip(&self.kept).enumerate();
        let mut left = rows
            .skip(r.next)
            .filter(|(_, (_, k))| r.on && r.root && k.how == Keeping::Stored);
        let (row, (generation, _)) = left.next()?;
        Some(DirId::new(row as u32, *generation))
    }

    /// Reads one directory, or as much of it as there is time for, or says
    /// that there is no more. One at which the store fails is next again,
    /// until it works or [`leave_next`](Tree::leave_next) passes it over.
    ///
    /// Before [`has_root`](Tree::has_root) it does nothing.
    pub fn read_next<B: Backing>(&mut self, b: &mut B) -> Read {
        let Some(dir) = self.next_dir() else {
            if self.reading.root {
                self.all_read();
            }
            return Read::All;
        };
        let was = self.reading.part.page;
        let read = match b.begin() {
            Ok(()) => self.load(b, dir),
            Err(e) => Err(e.into()),
        };
        match read {
            Ok(highest) => {
                if highest < FAR {
                    self.reading.highest = self.reading.highest.max(highest);
                }
                self.passed(dir);
                Read::One(dir, Ok(()))
            }
            Err(Halt::Later) => Read::Later {
                dir,
                got: self.reading.part.page > was,
            },
            Err(Halt::Unusable(Keeping::Failed)) => {
                self.forget(dir, Keeping::Stored);
                self.reading.part = Part::NONE;
                Read::Again(dir)
            }
            Err(Halt::Unusable(how)) => {
                self.forget(dir, how);
                self.passed(dir);
                Read::One(dir, how.usable())
            }
        }
    }

    /// Passes over the directory that is next, at which the store fails or
    /// has no time. It answers [`Refused::StorageFailed`] until the tree
    /// starts again. None if none is next.
    pub fn leave_next(&mut self) -> Option<DirId> {
        let dir = self.next_dir()?;
        self.forget(dir, Keeping::Failed);
        self.passed(dir);
        Some(dir)
    }

    /// The one after this directory is next.
    fn passed(&mut self, dir: DirId) {
        self.reading.next = dir.row() + 1;
        self.reading.part = Part::NONE;
    }

    /// Every directory is read, and the tree can be used.
    fn all_read(&mut self) {
        let highest = self.reading.highest;
        self.reading = Reading::NONE;
        if self.kept.iter().any(|k| k.how == Keeping::Failed) {
            self.unknown = self.unused();
        }
        self.position = Some(Position::starting_at(highest));
    }

    /// Reads a directory from where the last piece stopped, and gives those in
    /// it their rows. Its last position comes back.
    ///
    /// Nobody else changes its object or the tables between two pieces, so
    /// what was read stays true.
    fn load<B: Backing>(&mut self, b: &mut B, dir: DirId) -> Result<u64, Halt> {
        let id = self.id(dir).ok_or(Keeping::Damaged)?;
        if self.reading.part.page == 0 {
            self.load_header(b, dir, &id)?;
        }
        let mut part = self.reading.part;
        while part.page < part.has {
            b.read(&id, part.page)?;
            let slots = b.buffer().as_chunks::<SLOT>().0.iter().take(IN_PAGE);
            for (i, slot) in slots.enumerate() {
                let at = (part.page as usize - 1) * IN_PAGE + i;
                let r = Record::read(slot, &self.node, part.highest)?;
                // Such a tombstone is no entry.
                let Some(r) = r.filter(|r| !r.gone || r.position > part.floor) else {
                    continue;
                };
                if let Some(m) = self.marks.get_mut(at) {
                    *m = Mark::of(dir, &r);
                }
                if !r.gone {
                    let link = matches!(r.names, Names::Symbolic(_) | Names::Variant(_));
                    part.need.add(child(&r).is_some(), link);
                }
                // Once one has no row, the rest is only checked.
                part.short = part.short || !self.take(dir, at as u8, &r)?;
            }
            part.page += 1;
            self.reading.part = part;
        }
        self.each_once(b, dir, &self.marks)?;
        if part.short || part.need.dirs > self.free_dirs() {
            return Err(Keeping::TooLarge(part.need).into());
        }
        self.take_children(dir)?;
        Ok(part.highest)
    }

    /// Begins with a directory: how many pages it has, and its header.
    fn load_header<B: Backing>(
        &mut self,
        b: &mut B,
        dir: DirId,
        id: &[u8; 32],
    ) -> Result<(), Halt> {
        // Until then it may show what nobody committed.
        take_back(b, id)?;
        let has = b.pages(id)?;
        // Also of one that turns out to be damaged.
        if let Some(k) = self.kept.get_mut(dir.row()) {
            k.pages = has.min(u8::MAX.into()) as u8;
        }
        if !(1..=pages(S)).contains(&has) {
            return Err(Keeping::Damaged.into());
        }
        b.read(id, 0)?;
        let header = Header::read(b.buffer())?;
        let parent = self.there(dir).map_err(|_| Keeping::Damaged)?.parent;
        // The entry that led here is in this parent. A root's is none.
        if header.parent != self.id(parent) {
            return Err(Keeping::Damaged.into());
        }
        if let Some(d) = self.there_mut(dir) {
            d.history = History::stored(header.highest, header.floor);
        }
        self.marks.fill(Mark::NONE);
        self.reading.part = Part {
            page: 1,
            has,
            highest: header.highest,
            floor: header.floor,
            ..Part::NONE
        };
        Ok(())
    }

    /// Whether the next run would read a directory that the store failed at:
    /// true also if it turns out to be damaged. `Err` has the page to go on
    /// from, since the store had no time for more.
    ///
    /// Nothing of the tree changes. Its sessions know the directories by
    /// their rows, so only another run can read them anew.
    pub(crate) fn would_read<B: Backing>(
        &mut self,
        b: &mut B,
        dir: DirId,
        mut page: u32,
    ) -> Result<bool, u32> {
        let Some(id) = self.id(dir) else {
            return Ok(false);
        };
        let mut all = || {
            self.begin_with(b)?;
            take_back(b, &id)?;
            let has = b.pages(&id)?.min(pages(S));
            while page < has {
                b.read(&id, page)?;
                page += 1;
            }
            Ok(())
        };
        match all() {
            Ok(()) | Err(Halt::Unusable(Keeping::Damaged)) => Ok(true),
            Err(Halt::Unusable(_)) => Ok(false),
            Err(Halt::Later) => Err(page),
        }
    }

    /// A directory at which the store failed: the next one after `last`, and
    /// after the last of them the first again.
    pub(crate) fn next_failed(&self, last: Option<DirId>) -> Option<DirId> {
        let failed = |d: &DirId| self.kept(*d).is_some_and(|k| k.how == Keeping::Failed);
        let after = |d: &DirId| last.is_none_or(|l| d.row() > l.row());
        let all = || self.all().filter(failed);
        all().find(after).or_else(|| all().next())
    }

    /// The store begins with a change, or with something else once the tree
    /// is read. A directory whose object it can't take back is as in memory
    /// no more.
    pub(super) fn begin_with<B: Backing>(&mut self, b: &mut B) -> Result<(), NotDone> {
        let begun = b.begin();
        while let Some(id) = b.lost() {
            for k in self.kept.iter_mut() {
                if k.how == Keeping::Stored && k.id == id {
                    k.how = Keeping::Failed;
                }
            }
        }
        begun
    }

    /// Whether the directories of a change can still be used, but for one that
    /// it makes.
    pub(super) fn still_usable(&self, c: &Change<'_>) -> Result<(), Refused> {
        let mut set = Self::set_of(c).into_iter().flatten();
        set.try_for_each(|d| match self.check(d) {
            Err(Refused::Gone) => Ok(()),
            r => r,
        })
    }

    /// Whether the entries of a directory that was read have each a name, a
    /// position and a directory of their own.
    ///
    /// Two names in rows were compared there. Of others only the hash is
    /// known, so where two are the same, their pages are read again. That is
    /// rare, and never more than once for each two pages.
    fn each_once<B: Backing>(
        &self,
        b: &mut B,
        dir: DirId,
        marks: &[Mark; SLOTS],
    ) -> Result<(), Halt> {
        let id = self.id(dir).ok_or(Keeping::Damaged)?;
        let all = || marks.iter().enumerate().filter(|(_, m)| m.position != 0);
        let in_row = |slot: usize| {
            let mut rows = self.entries.iter();
            rows.any(|e| e.state != State::Free && e.parent == dir && usize::from(e.slot) == slot)
        };
        // For each page of slots, those whose entries may be the same as one
        // of its own.
        let mut alike = [0u64; SLOTS / IN_PAGE];
        for (i, a) in all() {
            for (j, o) in all().skip_while(|(j, _)| *j <= i) {
                if a.position == o.position {
                    return Err(Keeping::Damaged.into());
                }
                let names = a.name == o.name && !(in_row(i) && in_row(j));
                if (names || (a.child != 0 && a.child == o.child))
                    && let Some(with) = alike.get_mut(i / IN_PAGE)
                {
                    *with |= 1 << (j / IN_PAGE);
                }
            }
        }
        let there = |at: usize| marks.get(at).is_some_and(|m| m.position != 0);
        for (page, with) in alike.into_iter().enumerate() {
            if with == 0 {
                continue;
            }
            b.read(&id, page as u32 + 1)?;
            let first: [u8; PAGE] = *b.buffer().first_chunk().ok_or(Keeping::Damaged)?;
            for other in (page..SLOTS / IN_PAGE).filter(|o| with >> o & 1 != 0) {
                b.read(&id, other as u32 + 1)?;
                for (i, a) in first.as_chunks::<SLOT>().0.iter().enumerate() {
                    for (j, o) in b.buffer().as_chunks::<SLOT>().0.iter().enumerate() {
                        let (i, j) = (page * IN_PAGE + i, other * IN_PAGE + j);
                        if i >= j || !there(i) || !there(j) {
                            continue;
                        }
                        let read = |slot| Record::read(slot, &self.node, u64::MAX);
                        let (Some(a), Some(o)) = (read(a)?, read(o)?) else {
                            continue;
                        };
                        if a.name == o.name || (child(&a).is_some() && child(&a) == child(&o)) {
                            return Err(Keeping::Damaged.into());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Puts an entry that was read into a row. False if there is none for it,
    /// or none for a link's text.
    fn take(&mut self, dir: DirId, slot: u8, r: &Record<'_>) -> Result<bool, Keeping> {
        let d = self.there(dir).map_err(|_| Keeping::Damaged)?;
        // The floor goes up when a row is given to another.
        if r.gone && r.position <= d.history.floor() {
            return Ok(true);
        }
        let key = Key::new(dir, r.name);
        let (mut free, mut oldest) = (None, None);
        for (at, e) in self.entries.iter().enumerate() {
            match e.state {
                State::Free => {
                    free = free.or(Some(at));
                    continue;
                }
                State::Gone if oldest.is_none_or(|(_, _, p)| e.position < p) => {
                    oldest = Some((at, e.parent, e.position));
                }
                _ => {}
            }
            if e.is(&key) {
                return Err(Keeping::Damaged);
            }
        }
        let mut text = None;
        // A tombstone has no text, so no row either.
        if let (Names::Symbolic(_) | Names::Variant(_), false) = (&r.names, r.gone) {
            text = self.texts.iter().position(|t| t.len == 0);
            if text.is_none() {
                return Ok(false);
            }
        }
        let at = match (free, oldest) {
            (Some(at), _) => at,
            // It is the oldest of all itself.
            (None, oldest) if r.gone && oldest.is_none_or(|o| r.position < o.2) => {
                if let Some(d) = self.there_mut(dir) {
                    d.history.purge(r.position);
                }
                return Ok(true);
            }
            (None, Some((at, of, position))) => {
                if let Some(d) = self.there_mut(of) {
                    d.history.purge(position);
                }
                at
            }
            (None, None) => return Ok(false),
        };
        let mut set = |target: &[u8]| {
            if let Some(t) = text.and_then(|row| self.texts.get_mut(row)) {
                t.set(target);
            }
            text.map_or(u16::MAX, |row| row as u16)
        };
        let target = match r.names {
            Names::Object(id) => Target::Object(id),
            // Until `take_children`, for one that is there too.
            Names::Directory(id) => Target::Past(id),
            Names::Symbolic(t) => Target::Symbolic(set(t)),
            Names::Variant(t) => Target::Variant(set(t)),
        };
        if let Some(e) = self.entries.get_mut(at) {
            *e = Entry::live(&key, r.position, target, slot);
            if r.gone {
                e.state = State::Gone;
            }
        }
        if !r.gone
            && let Some(d) = self.there_mut(dir)
        {
            d.live += 1;
        }
        Ok(true)
    }

    /// Gives each directory in one that was read a row, in the order of their
    /// slots. It is read in its turn.
    fn take_children(&mut self, dir: DirId) -> Result<(), Keeping> {
        loop {
            // One that has its row is a `Target::Directory`.
            let rows = self.entries.iter().enumerate();
            let left = rows.filter_map(|(at, e)| match e.target {
                Target::Past(id) if e.state == State::Live && e.parent == dir => {
                    Some((e.slot, at, id))
                }
                _ => None,
            });
            let Some((_, at, id)) = left.min() else {
                return Ok(());
            };
            let d = self.vacant_dir().map_err(|_| Keeping::Damaged)?;
            // Its header has its history.
            self.begin(d, dir, 1, Some(id));
            if let Some(k) = self.kept.get_mut(d.row()) {
                *k = Kept::unread(id, S);
            }
            if let Some(e) = self.entries.get_mut(at) {
                e.target = Target::Directory(d);
            }
        }
    }

    /// Takes back what was read of a directory that can't be used. Nobody in
    /// it has a row yet.
    fn forget(&mut self, dir: DirId, how: Keeping) {
        for e in self.entries.iter_mut().filter(|e| e.parent == dir) {
            if e.state == State::Live
                && let Target::Symbolic(t) | Target::Variant(t) = e.target
                && let Some(t) = self.texts.get_mut(usize::from(t))
            {
                *t = Text::VACANT;
            }
            *e = Entry::VACANT;
        }
        if let Some(d) = self.there_mut(dir) {
            *d = Dir {
                live: 0,
                history: History::new(1),
                ..*d
            };
        }
        if let Some(k) = self.kept.get_mut(dir.row()) {
            k.how = how;
        }
    }

    // ---- A store that is too large ----

    /// The rows that nothing live has.
    fn unused(&self) -> Rows {
        Rows {
            entries: self.not_live(),
            dirs: self.free_dirs(),
            texts: self.free_texts(),
        }
    }

    /// The rows that a directory's live entries need, but for the one in the
    /// row `gone`.
    fn need(&self, dir: DirId, gone: usize) -> Rows {
        let mut need = Rows::NONE;
        for (at, e) in self.entries.iter().enumerate() {
            if e.state == State::Live && e.parent == dir && at != gone {
                let link = matches!(e.target, Target::Symbolic(_) | Target::Variant(_));
                need.add(matches!(e.target, Target::Directory(_)), link);
            }
        }
        need
    }

    /// Whether each directory that can be used now finds its rows at the next
    /// start of a store that is too large, once the entry in the row `gone` is
    /// removed.
    ///
    /// This does what the start will do. It can, since nothing was made or
    /// moved since the last one: the directories are in the order in which
    /// they are read.
    pub(super) fn fits_without(&self, gone: usize) -> bool {
        let all = Rows {
            entries: E as u32,
            // The roots have theirs.
            dirs: D as u32 - 2,
            texts: L as u32,
        };
        let mut left = all;
        // A directory finds room that had none, and nobody knows what is
        // below it, which is read before the rest.
        let mut unknown = false;
        for dir in self.all() {
            let how = self.kept(dir).map(|k| k.how);
            let need = match how {
                Some(Keeping::Stored) => self.need(dir, gone),
                Some(Keeping::TooLarge(need)) => need,
                // It may have more than is here, or less.
                Some(Keeping::Failed) => return false,
                // A damaged one takes none, and `//` has none.
                _ => continue,
            };
            let usable = how == Some(Keeping::Stored);
            match left.without(need) {
                Some(_) if usable && unknown && need != Rows::NONE => return false,
                Some(l) => {
                    left = l;
                    unknown |= !usable && need.dirs > 0;
                }
                None if usable => return false,
                None => {}
            }
        }
        true
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a test may stop"
)]
mod tests {
    extern crate std;

    use super::*;
    use aspis_interfaces::aspis::directory::record::v1::types;
    use std::vec::Vec;

    use crate::testing::stored::{Memory, directory, dump, entry, minted, node, written};

    /// No method makes a stored directory beside a volatile one, so this
    /// tree is made by hand. A commit can't have what isn't stored, so a
    /// rename from one to the other is refused, both ways, and nothing
    /// changes, on the disk neither.
    #[test]
    fn a_rename_stays_with_its_kind() {
        let root = directory(0);
        let mut m = Memory::new();
        make_root(&mut m, &root).unwrap();
        let mut t: Tree<16, 4, 4, 16> = Tree::VACANT;
        t.start_stored(&mut m, 9, &node(), &root);
        let mut c = t.with(&mut m);
        let object = minted(Class::FILE, 1);
        c.make_directory(DirId::ROOT, b"v").unwrap();
        c.make_directory(DirId::ROOT, b"s").unwrap();
        c.link(DirId::ROOT, b"x", &object).unwrap();
        let [v, sound] = [100, 101].map(|n| t.find(&directory(n)).unwrap());
        t.with(&mut m).link(sound, b"x", &object).unwrap();
        *t.kept.get_mut(v.row()).unwrap() = Kept::VACANT;
        t.with(&mut m).link(v, b"y", &object).unwrap();
        let (before, commits) = (dump(&t), m.faults.commits.get());
        for (from, to) in [("x", "v/x"), ("v/y", "y"), ("s", "v/s"), ("v/y", "s/y")] {
            let mut c = t.with(&mut m);
            let r = c.rename(DirId::ROOT, from.as_bytes(), to.as_bytes());
            assert_eq!(r, Err(Refused::Fixed), "{from} to {to}");
        }
        assert_eq!((dump(&t), m.faults.commits.get()), (before, commits));
        // Within one kind both work.
        let mut c = t.with(&mut m);
        c.rename(DirId::ROOT, b"v/y", b"v/z").unwrap();
        c.rename(DirId::ROOT, b"s/x", b"s/z").unwrap();
        assert_eq!(m.faults.commits.get(), commits + 1);
    }

    /// Two names with one hash are read again, and compared. No two are at
    /// hand, so this forges it.
    #[test]
    fn entries_with_one_hash_are_read_again() {
        let mut m = Memory::new();
        let object = types::Target::Object(minted(Class::FILE, 1));
        let names = ["a", "b", "c", "d", "e", "b"].into_iter();
        let rows: Vec<_> = names
            .zip(10..)
            .map(|(n, p)| entry(n, p, object.clone()))
            .collect();
        m.set(directory(0), written(None, 40, 5, &rows));
        let mut t: Tree<16, 4, 4, 16> = Tree::VACANT;
        t.start_stored(&mut m, 9, &node(), &directory(0));
        assert_eq!(t.kept[0].how, Keeping::Damaged);
        let mark = |position, name| Mark {
            position,
            name,
            child: 0,
        };
        for (slots, reads, sound) in [
            (&[0, 1, 2, 3, 4][..], 0, true),
            // One page, and then two.
            (&[0, 1, 0], 2, true),
            (&[0, 1, 2, 0], 2, true),
            (&[0, 1, 2, 3, 0], 2, true),
            (&[7, 7, 7, 7, 7], 3, true),
            (&[0, 7, 2, 3, 4, 7], 2, false),
        ] {
            let mut marks = [Mark::NONE; SLOTS];
            for ((to, hash), p) in marks.iter_mut().zip(slots).zip(10..) {
                *to = mark(p, *hash);
            }
            let from = m.faults.reads.get();
            let r = t.each_once(&mut m, DirId::ROOT, &marks);
            assert_eq!(r.is_ok(), sound, "{slots:?}");
            assert_eq!(m.faults.reads.get() - from, reads, "{slots:?}");
        }
    }
}
