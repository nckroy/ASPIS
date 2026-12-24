// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The calls on one object (ADR 0077, rules 1, 3, 5 and 6).
//!
//! Except for a mistake in an argument, each says `NoSuchObject` of an
//! object that isn't there, or that was deleted, committed or not. A change
//! of an object whose last commit isn't promoted yet finishes that first.
//!
//! **Octets past an object's size** are never shown. A page's octets past
//! the size of its object may be on the disk, as the caller wrote them or
//! from before the object shrank. Reading makes them zero, and growth makes
//! them zero on the disk first.

use aspis_object_id::ObjectId;

use crate::{
    BLOCK_SIZE, Block, BlockDevice, Error, Source,
    format::{
        key::{FIRST_ATTRIBUTE, Key, LAST_ATTRIBUTE, MAX_SIZE, Part, is_object},
        pointer::Pointer,
        record::{COMMITTED, DELETED, MAX_ATTRIBUTE, NO_FLOOR, ObjectHeader, Value},
    },
    reserve::Reservation,
    store::{Record, Store, Versions, pages_of},
    tree::Tree,
};

/// What [`Store::stat`] says of an object.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stat {
    /// The size in octets, with every change so far.
    pub size: u64,
    /// The number of the manager that made the object.
    pub manager: u32,
    /// How many commits had a change of the object.
    pub commits: u64,
    /// Whether there are changes that nobody committed.
    pub changed: bool,
}

impl Stat {
    fn of(versions: &Versions) -> Option<Self> {
        let header = versions.live()?;
        let committed = u64::from(header.flags & COMMITTED != 0);
        Some(Self {
            size: header.size,
            manager: header.manager,
            commits: header.commits.saturating_add(committed),
            changed: versions.uncommitted().is_some(),
        })
    }
}

/// What a new version of a page is made of.
enum Contents<'a> {
    /// This.
    Block(&'a Block),
    /// The page that is there, with every octet from this one on zero.
    Cut(Pointer, usize),
}

fn check_attribute(attribute: u32) -> Result<(), Error> {
    if (FIRST_ATTRIBUTE..=LAST_ATTRIBUTE).contains(&attribute) {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

/// The octets of an object's last page, if its size ends within one.
fn tail(size: u64) -> Option<usize> {
    let octets = (size % BLOCK_SIZE as u64) as usize;
    (octets != 0).then_some(octets)
}

impl<D: BlockDevice, S: Source> Store<'_, D, S> {
    /// Makes an object of zeros, uncommitted. Its space is reserved now, and
    /// none of it is written.
    ///
    /// - `Invalid`: an ID that isn't of version 1 or whose authority is Nil
    ///   or Max, or a size past 2^48.
    /// - `Exists`: there is an object with this ID, whoever made it. One
    ///   whose deletion nobody committed is still there.
    /// - `NoSpace`: the volume can't reserve the space.
    pub fn create(&mut self, id: ObjectId, manager: u32, size: u64) -> Result<(), Error> {
        self.engine.tree.check_online()?;
        if !is_object(&id) || size > MAX_SIZE {
            return Err(Error::Invalid);
        }
        let mut versions = self.versions(id)?;
        if versions.promoting().is_some_and(|h| h.flags & DELETED != 0) {
            self.finish(id)?;
            versions = self.versions(id)?;
        }
        if versions.current().is_some() {
            return Err(Error::Exists);
        }
        let reserved = Reservation::object(pages_of(size));
        self.check_room(Reservation::NONE, reserved)?;
        let header = ObjectHeader {
            size,
            floor: NO_FLOOR,
            commits: 0,
            manager,
            flags: 0,
        };
        self.put_header(id, true, header)?;
        self.recharge(Reservation::NONE, reserved)
    }

    /// The object's size and state. `NoSuchObject` too if another manager
    /// made it.
    pub fn stat(&mut self, id: ObjectId, manager: u32) -> Result<Stat, Error> {
        let stat = Stat::of(&self.versions(id)?);
        stat.filter(|s| s.manager == manager)
            .ok_or(Error::NoSuchObject)
    }

    /// The number of the manager whose object this is, for a commit or a
    /// revert: both take an object whose deletion nobody committed, and
    /// [`stat`](Self::stat) says nothing of one. `None` if there is no such
    /// object, or if its deletion is committed.
    pub fn owner(&mut self, id: ObjectId) -> Result<Option<u32>, Error> {
        let versions = self.versions(id)?;
        let header = versions.uncommitted().or(versions.live());
        Ok(header.map(|h| h.manager))
    }

    /// The first object after `after`, or the first of all, in the order of
    /// their IDs, whoever made it. After a mount, that shows the server
    /// what there is.
    pub fn next_object(
        &mut self,
        after: Option<ObjectId>,
    ) -> Result<Option<(ObjectId, Stat)>, Error> {
        let mut from = after.map_or(Key::MIN, past);
        while let Some((key, _)) = self.engine.tree.at_or_after(&from)? {
            if let Some(stat) = Stat::of(&self.versions(key.object)?) {
                return Ok(Some((key.object, stat)));
            }
            from = past(key.object);
        }
        Ok(None)
    }

    /// Looks at one object: the first after `after`, or the first of all, in
    /// the order of their IDs. Says whose it is, as [`owner`](Self::owner)
    /// does. An object whose deletion is committed is nobody's, `None`, for as
    /// long as something of it is left in the tree.
    ///
    /// So a caller that searches for a manager's objects can stop after any of
    /// them, however many of the others there are.
    /// [`next_object`](Self::next_object) passes over every deleted one in the
    /// same call.
    pub fn next_owner(
        &mut self,
        after: Option<ObjectId>,
    ) -> Result<Option<(ObjectId, Option<u32>)>, Error> {
        let from = after.map_or(Key::MIN, past);
        let Some((key, _)) = self.engine.tree.at_or_after(&from)? else {
            return Ok(None);
        };
        let id = key.object;
        Ok(Some((id, self.owner(id)?)))
    }

    /// Makes the object longer, with zeros, or shorter, uncommitted.
    ///
    /// `NoSpace` if it grows and the volume can't reserve the space.
    /// `Invalid` for a size past 2^48.
    pub fn resize(&mut self, id: ObjectId, size: u64) -> Result<(), Error> {
        let (versions, header) = self.changing(id)?;
        if size > MAX_SIZE {
            return Err(Error::Invalid);
        }
        if size == header.size {
            return Ok(());
        }
        let mut new = ObjectHeader { size, ..header };
        let pages = pages_of(size);
        let after = Versions {
            working: Some(new),
            ..versions
        };
        let (old, reserved) = (versions.reserved(), after.reserved());
        if size > header.size {
            self.check_room(old, reserved)?;
            self.clear_tail(id, &versions, &header)?;
            self.put_header(id, true, new)?;
            return self.recharge(old, reserved);
        }
        if versions.committed.is_some_and(|c| pages < pages_of(c.size)) {
            // From here on, committed pages are gone, even if it grows
            // again.
            new.floor = new.floor.min(pages);
        }
        // The pages go before the size: no page is ever past its object's
        // end.
        let first = Key::new(id, Part::Page(pages), true);
        let mut begun = false;
        let done = self.drop_from(&first, true, u64::MAX, &mut begun);
        let done = done.and_then(|()| self.put_header(id, true, new));
        done.map_err(|e| self.end_early(begun, e))?;
        self.recharge(old, reserved)
    }

    /// Deletes the object, uncommitted. Its space is free some time after
    /// the commit, at the latest when something else needs it.
    pub fn delete(&mut self, id: ObjectId) -> Result<(), Error> {
        let (_, mut header) = self.changing(id)?;
        header.flags |= DELETED;
        self.put_header(id, true, header)
    }

    /// The value of an attribute, in `buffer`, or `None` if the object has
    /// no such attribute. `Invalid` for a number that no attribute has.
    pub fn attribute<'b>(
        &mut self,
        id: ObjectId,
        attribute: u32,
        buffer: &'b mut [u8; MAX_ATTRIBUTE],
    ) -> Result<Option<&'b [u8]>, Error> {
        check_attribute(attribute)?;
        let versions = self.versions(id)?;
        versions.live().ok_or(Error::NoSuchObject)?;
        let Record::Attribute { octets, len } = self.current_attribute(id, attribute)? else {
            return Ok(None);
        };
        *buffer = octets;
        Ok(buffer.get(..len))
    }

    /// Gives the object an attribute, or another value of it, uncommitted.
    ///
    /// `Invalid` for a number outside 0x100 to 0x7fff_ffff, or a value
    /// longer than 512 octets. `NoSpace` if the volume can't reserve the
    /// space.
    pub fn set_attribute(
        &mut self,
        id: ObjectId,
        attribute: u32,
        value: &[u8],
    ) -> Result<(), Error> {
        check_attribute(attribute)?;
        if value.len() > MAX_ATTRIBUTE {
            return Err(Error::Invalid);
        }
        let (versions, header) = self.changing(id)?;
        let key = Key::new(id, Part::Attribute(attribute), true);
        let value = Value::Attribute(value);
        let old = self.record_at(&key)?.reserved();
        let new = Reservation::attribute(&value);
        self.check_room(old, new)?;
        self.open_working(id, &versions, header)?;
        self.begin_step(1)?;
        self.engine.tree.insert_or_replace(&key, &value)?;
        self.recharge(old, new)
    }

    /// Takes an attribute from the object, uncommitted. False if it had
    /// none.
    pub fn remove_attribute(&mut self, id: ObjectId, attribute: u32) -> Result<bool, Error> {
        check_attribute(attribute)?;
        let (versions, header) = self.changing(id)?;
        if !matches!(
            self.current_attribute(id, attribute)?,
            Record::Attribute { .. }
        ) {
            return Ok(false);
        }
        let key = Key::new(id, Part::Attribute(attribute), true);
        let old = self.record_at(&key)?.reserved();
        let committed = self.record_at(&key.with_working(false))?;
        self.open_working(id, &versions, header)?;
        self.begin_step(1)?;
        let tree = &mut self.engine.tree;
        if matches!(committed, Record::Attribute { .. }) {
            tree.insert_or_replace(&key, &Value::Tombstone)?;
        } else {
            tree.remove(&key)?;
        }
        self.recharge(old, Reservation::NONE)?;
        Ok(true)
    }

    /// Drops every change of the object since its last commit, its
    /// deletion too. An object that was never committed is gone.
    pub fn revert(&mut self, id: ObjectId) -> Result<(), Error> {
        self.engine.tree.check_online()?;
        let versions = self.versions(id)?;
        if versions.uncommitted().is_some() {
            return self.drop_working(id, &versions);
        }
        versions.live().map(|_| ()).ok_or(Error::NoSuchObject)
    }

    /// Drops at most `most` of the changes that a [`revert`](Self::revert)
    /// of this object would drop, and says whether it dropped any. An object
    /// that has none, there or not, has none to drop.
    ///
    /// A revert takes as long as there are changed pages, so before a long
    /// one the server calls this, as often as it takes. **Once it has
    /// dropped any, only the revert may follow:** the object is neither as it
    /// was nor as it was committed. If the caller can't go on, it must commit
    /// nothing any more.
    pub fn revert_some(&mut self, id: ObjectId, most: u64) -> Result<bool, Error> {
        self.engine.tree.check_online()?;
        if self.versions(id)?.uncommitted().is_none() {
            return Ok(false);
        }
        let first = Key::new(id, Part::Page(0), true);
        let mut begun = false;
        let done = self.drop_from(&first, false, most, &mut begun);
        done.map_err(|e| self.end_early(begun, e))?;
        Ok(begun)
    }

    /// Reads a page, and checks it.
    ///
    /// - `PastEnd`: the object has no such page.
    /// - `Media`, `Checksum`: the page can't be read, or isn't the one that
    ///   was written. `into` is then all zeros.
    pub fn read_page(&mut self, id: ObjectId, page: u64, into: &mut Block) -> Result<(), Error> {
        let read = self.fetch(id, page, into);
        if read.is_err() {
            into.clear();
        }
        read
    }

    /// Whether [`read_page`](Self::read_page) would give the page now. The
    /// page is read and checked for it.
    pub fn check_page(&mut self, id: ObjectId, page: u64) -> Result<(), Error> {
        let (_, pointer) = self.locate(id, page)?;
        let Some(pointer) = pointer else {
            return Ok(());
        };
        let engine = &mut self.engine;
        load(&mut engine.tree, id, page, &pointer, &mut engine.work.io)
    }

    /// Writes a page, uncommitted. It never fails for lack of space.
    ///
    /// The page is copied from `from`, and sealed and written from the copy.
    /// Nobody else may change `from` meanwhile, so the server gives a copy of
    /// its own, not a page that a client has mapped to write.
    ///
    /// `PastEnd` if the object has no such page.
    pub fn write_page(&mut self, id: ObjectId, page: u64, from: &Block) -> Result<(), Error> {
        let (versions, header) = self.changing(id)?;
        if page >= pages_of(header.size) {
            return Err(Error::PastEnd);
        }
        self.open_working(id, &versions, header)?;
        self.put_page(id, page, Contents::Block(from))
    }

    /// An object that takes changes, with its current header.
    fn changing(&mut self, id: ObjectId) -> Result<(Versions, ObjectHeader), Error> {
        self.engine.tree.check_online()?;
        let mut versions = self.versions(id)?;
        let mut header = versions.live().ok_or(Error::NoSuchObject)?;
        if versions.promoting().is_some() {
            self.finish(id)?;
            versions = self.versions(id)?;
            header = versions.live().ok_or(Error::Corrupt)?;
        }
        Ok((versions, header))
    }

    /// Gives the object a working version, if it has none, that is like the
    /// committed one.
    fn open_working(
        &mut self,
        id: ObjectId,
        versions: &Versions,
        header: ObjectHeader,
    ) -> Result<(), Error> {
        if versions.working.is_some() {
            return Ok(());
        }
        self.put_header(id, true, header)
    }

    /// The attribute that calls see.
    fn current_attribute(&mut self, id: ObjectId, attribute: u32) -> Result<Record, Error> {
        let key = Key::new(id, Part::Attribute(attribute), true);
        match self.next_record(&key)? {
            Some((k, record)) if k == key => Ok(record),
            _ => self.record_at(&key.with_working(false)),
        }
    }

    /// The object's header, and where the page is: nowhere if it is zeros.
    fn locate(
        &mut self,
        id: ObjectId,
        page: u64,
    ) -> Result<(ObjectHeader, Option<Pointer>), Error> {
        let versions = self.versions(id)?;
        let header = versions.live().ok_or(Error::NoSuchObject)?;
        if page >= pages_of(header.size) {
            return Err(Error::PastEnd);
        }
        Ok((header, self.page_pointer(id, page, &versions)?))
    }

    fn page_pointer(
        &mut self,
        id: ObjectId,
        page: u64,
        versions: &Versions,
    ) -> Result<Option<Pointer>, Error> {
        let key = Key::new(id, Part::Page(page), true);
        let tree = &mut self.engine.tree;
        if let Some(working) = versions.working {
            if let Some(Value::Page(p)) = tree.get(&key)? {
                return Ok(Some(p));
            }
            if page >= working.floor {
                return Ok(None);
            }
        }
        match tree.get(&key.with_working(false))? {
            Some(Value::Page(p)) => Ok(Some(p)),
            _ => Ok(None),
        }
    }

    fn fetch(&mut self, id: ObjectId, page: u64, into: &mut Block) -> Result<(), Error> {
        let (header, pointer) = self.locate(id, page)?;
        match pointer {
            Some(p) => load(&mut self.engine.tree, id, page, &p, into)?,
            None => into.clear(),
        }
        if page + 1 == pages_of(header.size)
            && let Some(past) = tail(header.size).and_then(|t| into.0.get_mut(t..))
        {
            past.fill(0);
        }
        Ok(())
    }

    /// Makes the octets of the last page past the object's size zero on the
    /// disk, before it grows. That changes nothing that shows.
    fn clear_tail(
        &mut self,
        id: ObjectId,
        versions: &Versions,
        header: &ObjectHeader,
    ) -> Result<(), Error> {
        let Some(tail) = tail(header.size) else {
            return Ok(());
        };
        let page = pages_of(header.size) - 1;
        let Some(pointer) = self.page_pointer(id, page, versions)? else {
            return Ok(());
        };
        let engine = &mut self.engine;
        load(&mut engine.tree, id, page, &pointer, &mut engine.work.io)?;
        match engine.work.io.0.get(tail..) {
            Some(past) if past.iter().any(|&o| o != 0) => {}
            _ => return Ok(()),
        }
        self.open_working(id, versions, *header)?;
        self.put_page(id, page, Contents::Cut(pointer, tail))
    }

    /// Writes a page of the working version to a new block, in a step of
    /// its own.
    fn put_page(&mut self, id: ObjectId, page: u64, source: Contents<'_>) -> Result<(), Error> {
        self.begin_step(1)?;
        let key = Key::new(id, Part::Page(page), true);
        let old = self.record_at(&key)?;
        let tree = &mut self.engine.tree;
        let from = match source {
            Contents::Block(from) => from,
            Contents::Cut(pointer, tail) => {
                // Not before the step: a checkpoint uses the buffer too.
                let io = &mut self.engine.work.io;
                load(tree, id, page, &pointer, io)?;
                if let Some(past) = io.0.get_mut(tail..) {
                    past.fill(0);
                }
                io
            }
        };
        let address = tree.space.allocate().ok_or(Error::NoSpace)?;
        let pointer = match tree.write_page(&id, key.offset, address, from) {
            Ok(pointer) => pointer,
            Err(e) => return Err(self.abandon(e)),
        };
        if let Err(e) = tree.insert_or_replace(&key, &Value::Page(pointer)) {
            // The page is where it was, and the new block is nobody's.
            tree.space.release(address, true);
            return Err(e);
        }
        if let Record::Page(old) = old {
            self.release(&old, true)?;
        }
        Ok(())
    }
}

/// The key after every one of the object's.
pub(crate) const fn past(id: ObjectId) -> Key {
    Key {
        object: id,
        attribute: u32::MAX,
        offset: u64::MAX,
    }
}

/// Reads the page that `pointer` names, and opens it.
fn load<D: BlockDevice, S: Source>(
    tree: &mut Tree<'_, D, S>,
    id: ObjectId,
    page: u64,
    pointer: &Pointer,
    into: &mut Block,
) -> Result<(), Error> {
    tree.read_page(&id, page * BLOCK_SIZE as u64, pointer, into)
}
