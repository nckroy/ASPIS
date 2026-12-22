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
//!   starts again.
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
//! and the oldest tombstones go if they have to, as they do at any time. A
//! volume from elsewhere may hold more. A directory that doesn't fit is then
//! damaged, and none is left out in silence.

use aspis_manager::feed::{History, Position};
use aspis_object_id::{Class, ObjectId, Uuid};

use super::{Change, Dir, DirId, Entry, Key, Put, Refused, State, Target, Text, Tree};
use crate::stored::{
    Backing, Bad, FAR, Header, IN_PAGE, Names, NotDone, Outcome, PAGE, Record, SLOT, Unread,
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
    /// Nobody knows what its pages have.
    Failed,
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
}

/// The page that a slot is in.
pub(super) const fn page_of(slot: u8) -> u8 {
    1 + slot / IN_PAGE as u8
}

impl From<Unread> for Keeping {
    fn from(e: Unread) -> Keeping {
        match e {
            Unread::Failed => Keeping::Failed,
            Unread::Damaged => Keeping::Damaged,
        }
    }
}

impl From<Bad> for Keeping {
    fn from(_: Bad) -> Keeping {
        Keeping::Damaged
    }
}

/// Makes the object of a root directory, empty, for [`Tree::start_stored`].
/// Whoever sets a node up does it once. A root that is missing later is
/// damage, and never made anew.
pub fn make_root<B: Backing>(b: &mut B, id: &[u8; 32]) -> Result<(), Refused> {
    let header = Header {
        parent: None,
        highest: 1,
        floor: 1,
    };
    let mut staged = || {
        b.create(id, 1)?;
        header.write(b.buffer()).ok_or(NotDone::Failed)?;
        b.write(id, 0)
    };
    let outcome = match staged() {
        Ok(()) => b.commit(&[*id]),
        Err(e) => Outcome::Not(e),
    };
    match outcome {
        Outcome::Done => Ok(()),
        Outcome::Unknown => Err(Refused::StorageFailed),
        Outcome::Not(e) => {
            // If this fails too, the store drops the object when it starts.
            let _ = b.revert(id);
            Err(refused(e))
        }
    }
}

fn refused(e: NotDone) -> Refused {
    match e {
        NotDone::NoSpace => Refused::Full,
        NotDone::Failed | NotDone::Stopped => Refused::StorageFailed,
    }
}

impl<const E: usize, const D: usize, const L: usize, const S: usize> Tree<E, D, L, S> {
    // ---- A change ----

    /// Whether a directory made now may have this ID.
    pub(super) fn may_be_new(&self, id: &[u8; 32]) -> bool {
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

    /// Makes a change of stored directories durable. Memory stays as it is,
    /// but that directories may fail.
    pub(super) fn store<B: Backing>(&mut self, b: &mut B, c: &Change<'_>) -> Result<(), Refused> {
        let set = Self::set_of(c);
        if !set.iter().flatten().any(|d| self.is_stored(*d)) {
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
                    // What a later commit might take along may not stay.
                    let left = why != NotDone::Stopped
                        && b.revert(id).is_err_and(|e| e != NotDone::Stopped);
                    // The client then has to know of the directory, and not
                    // of what came first.
                    if left && self.fail(*dir) {
                        e = Refused::StorageFailed;
                    }
                }
                Err(e)
            }
            Outcome::Unknown => {
                for dir in set.into_iter().flatten() {
                    self.fail(dir);
                }
                // The disk may have these positions, so no other change
                // gets them.
                let put = c.put.as_ref().map(|p| p.position);
                for p in [put, c.bury.map(|b| b.2)].into_iter().flatten() {
                    self.spend(p);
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
        self.start(count);
        self.node = node.octets();
        if let Some(k) = self.kept.first_mut() {
            *k = Kept::new(*root);
        }
        let mut highest = count;
        // A directory's children get rows after its own, so one pass over the
        // rows meets them all.
        for row in 0..D {
            let Some(&generation) = self.generations.get(row) else {
                break;
            };
            let dir = DirId::new(row as u32, generation);
            if self.kept(dir).is_none_or(|k| k.how != Keeping::Stored) {
                continue;
            }
            match self.load(b, dir) {
                Ok(h) if h < FAR => highest = highest.max(h),
                Ok(_) => {}
                Err(how) => self.forget(dir, how),
            }
        }
        let position = Position::starting_at(highest);
        if let Some(d) = self.there_mut(DirId::NETWORK) {
            d.history = History::new(position.current());
        }
        self.position = Some(position);
    }

    /// Reads a directory, and gives those in it their rows. Its last position
    /// comes back.
    fn load<B: Backing>(&mut self, b: &mut B, dir: DirId) -> Result<u64, Keeping> {
        let id = self.id(dir).ok_or(Keeping::Damaged)?;
        // Until then it may show what nobody committed.
        b.revert(&id).map_err(|_| Keeping::Failed)?;
        let has = b.pages(&id)?;
        if !(1..=pages(S)).contains(&has) {
            return Err(Keeping::Damaged);
        }
        b.read(&id, 0)?;
        let header = Header::read(b.buffer())?;
        let parent = self.there(dir).map_err(|_| Keeping::Damaged)?.parent;
        // The entry that led here is in this parent. A root's is none.
        if header.parent != self.id(parent) {
            return Err(Keeping::Damaged);
        }
        if let Some(d) = self.there_mut(dir) {
            d.history = History::stored(header.highest, header.floor);
        }
        if let Some(k) = self.kept.get_mut(dir.row()) {
            k.pages = has as u8;
        }
        for page in 1..has {
            b.read(&id, page)?;
            let slots = b.buffer().as_chunks::<SLOT>().0.iter().take(IN_PAGE);
            for (i, slot) in slots.enumerate() {
                let at = (page as usize - 1) * IN_PAGE + i;
                if let Some(r) = Record::read(slot, &self.node, header.highest)? {
                    self.take(dir, at as u8, &r)?;
                }
            }
        }
        self.take_children(dir)?;
        Ok(header.highest)
    }

    /// Puts an entry that was read into a row.
    fn take(&mut self, dir: DirId, slot: u8, r: &Record<'_>) -> Result<(), Keeping> {
        let d = self.there(dir).map_err(|_| Keeping::Damaged)?;
        if r.gone && r.position <= d.history.floor() {
            return Ok(());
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
            if e.is(&key) || (e.parent == dir && e.position == r.position) {
                return Err(Keeping::Damaged);
            }
        }
        let at = match (free, oldest) {
            (Some(at), _) => at,
            // It is the oldest of all itself.
            (None, oldest) if r.gone && oldest.is_none_or(|o| r.position < o.2) => {
                if let Some(d) = self.there_mut(dir) {
                    d.history.purge(r.position);
                }
                return Ok(());
            }
            (None, Some((at, of, position))) => {
                if let Some(d) = self.there_mut(of) {
                    d.history.purge(position);
                }
                at
            }
            (None, None) => return Err(Keeping::Damaged),
        };
        let mut text = |t: &[u8]| {
            // A tombstone has no text, so no row either.
            if r.gone {
                return Ok::<_, Keeping>(u16::MAX);
            }
            let mut rows = self.texts.iter_mut().enumerate();
            let (row, to) = rows.find(|(_, t)| t.len == 0).ok_or(Keeping::Damaged)?;
            to.set(t);
            Ok(row as u16)
        };
        let target = match r.names {
            Names::Object(id) => Target::Object(id),
            // Until `take_children`, for one that is there too.
            Names::Directory(id) => Target::Past(id),
            Names::Symbolic(t) => Target::Symbolic(text(t)?),
            Names::Variant(t) => Target::Variant(text(t)?),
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
        Ok(())
    }

    /// Gives each directory in one that was read a row. It is read in its
    /// turn.
    fn take_children(&mut self, dir: DirId) -> Result<(), Keeping> {
        let child = |e: &Entry| match e.target {
            Target::Past(id) if e.state == State::Live && e.parent == dir => Some(id),
            _ => None,
        };
        let mut children = 0;
        for (at, e) in self.entries.iter().enumerate() {
            let Some(id) = child(e) else { continue };
            children += 1;
            // One directory, one name.
            if self
                .entries
                .iter()
                .skip(at + 1)
                .any(|e| child(e) == Some(id))
            {
                return Err(Keeping::Damaged);
            }
        }
        if children > self.dirs.iter().filter(|d| d.is_none()).count() {
            return Err(Keeping::Damaged);
        }
        for at in 0..E {
            let Some(id) = self.entries.get(at).and_then(child) else {
                continue;
            };
            let d = self.vacant_dir().map_err(|_| Keeping::Damaged)?;
            // Its header has its history.
            self.begin(d, dir, 1, Some(id));
            if let Some(e) = self.entries.get_mut(at) {
                e.target = Target::Directory(d);
            }
        }
        Ok(())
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test may stop")]
mod tests {
    use super::*;
    use crate::testing::stored::{Memory, directory, dump, minted, node};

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
}
