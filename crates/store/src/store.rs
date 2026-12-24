// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A mounted volume and its objects (ADR 0077, rules 1, 3 and 6).
//!
//! **Two versions of an object.** A change of an object goes to its working
//! version: records beside the committed ones, which stay as they are. The
//! first change copies the header. A [`commit`](Store::commit) makes the
//! working version the committed one, and [`revert`](Store::revert) drops
//! it. So does a mount: an object comes back as it was last committed,
//! whatever checkpoints there were since.
//!
//! **Steps.** Every call is made of steps. Before each, the volume makes
//! sure of the blocks the step takes, with a checkpoint if it must, and
//! never within one. So whatever a step leaves may become durable, and
//! mount can go on from it.
//!
//! **Errors.** A call that fails has changed nothing, or the volume is
//! offline. An error in writing takes it offline, since nobody knows what
//! the disk holds, and so does an error in reading that ends a change of
//! several steps after its first: nobody shall commit half of a change.
//! The disk then has every object's last commit. Reads go on.
//!
//! The volume has one caller and no locks. A call returns when it is done.
//! What can wait, [`work`](Store::work) does in pieces, so the storage
//! server's one thread can serve faults between them.
//!
//! **Long calls.** These take a step for each record they go through, and
//! nothing else is done meanwhile. A server that has faults to serve makes
//! them short first:
//!
//! - A change of an object whose last commit isn't promoted finishes that:
//!   [`work_on`](Store::work_on) does it in pieces.
//! - A shrink drops the uncommitted pages past the new end: several smaller
//!   shrinks, one after the other, come to the same.
//! - A revert drops every working record: a shrink to nothing, in pieces,
//!   takes the pages first.
//! - A commit when 32 objects wait, and a creation, growth or attribute
//!   that finds no room, finish other objects: [`work`](Store::work) does.
//!
//! - Here: the volume, and what the other two share.
//! - `object`: the calls on one object.
//! - `commit`: commits, promotion, and what mount does with the versions
//!   it finds.
//! - `recover`: the rest of what mount does.
//! - `system`: the node's own records.

use aspis_object_id::{ObjectId, Uuid};

use crate::{
    BLOCK_SIZE, BlockDevice, Error, Source,
    engine::Engine,
    format::{
        key::{Key, Part},
        log::MAX_TRANSACTION_BLOCKS,
        pointer::Pointer,
        record::{COMMITTED, DELETED, MAX_ATTRIBUTE, ObjectHeader, Value},
    },
    reserve::{Reservation, slop},
};

/// The most objects whose promotion waits. A commit that needs more
/// finishes the oldest first.
pub const MAX_PROMOTING: usize = 32;

/// How many pages an object of so many octets has.
pub(crate) const fn pages_of(size: u64) -> u64 {
    size.div_ceil(BLOCK_SIZE as u64)
}

/// The objects whose working version is committed, and isn't yet the
/// committed one in the tree, in the order of their commits.
pub(crate) struct Promoting {
    ids: [Option<ObjectId>; MAX_PROMOTING],
    count: usize,
}

impl Promoting {
    const NONE: Self = Self {
        ids: [None; MAX_PROMOTING],
        count: 0,
    };

    pub(crate) const fn len(&self) -> usize {
        self.count
    }

    pub(crate) fn first(&self) -> Option<ObjectId> {
        self.ids.first().copied().flatten()
    }

    /// Adds an object at the end. A full list is a bug in the caller.
    pub(crate) fn add(&mut self, id: ObjectId) -> Result<(), Error> {
        *self.ids.get_mut(self.count).ok_or(Error::Corrupt)? = Some(id);
        self.count += 1;
        Ok(())
    }

    pub(crate) fn remove(&mut self, id: ObjectId) {
        if let Some(at) = self.ids.iter().position(|i| *i == Some(id)) {
            if let Some(slot) = self.ids.get_mut(at) {
                *slot = None;
            }
            if let Some(rest) = self.ids.get_mut(at..self.count) {
                rest.rotate_left(1);
            }
            self.count -= 1;
        }
    }

    /// Puts the first object last.
    pub(crate) fn postpone(&mut self) {
        if let Some(all) = self.ids.get_mut(..self.count).filter(|a| !a.is_empty()) {
            all.rotate_left(1);
        }
    }
}

/// The headers of an object's versions.
#[derive(Clone, Copy)]
pub(crate) struct Versions {
    pub(crate) committed: Option<ObjectHeader>,
    pub(crate) working: Option<ObjectHeader>,
}

impl Versions {
    /// The version that calls see: the working one, if there is one.
    pub(crate) fn current(&self) -> Option<ObjectHeader> {
        self.working.or(self.committed)
    }

    /// The same, but `None` if it is that the object is gone.
    pub(crate) fn live(&self) -> Option<ObjectHeader> {
        self.current().filter(|h| h.flags & DELETED == 0)
    }

    /// The working version's header, if it is committed.
    pub(crate) fn promoting(&self) -> Option<ObjectHeader> {
        self.working.filter(|h| h.flags & COMMITTED != 0)
    }

    /// The working version's header, if it isn't committed.
    pub(crate) fn uncommitted(&self) -> Option<ObjectHeader> {
        self.working.filter(|h| h.flags & COMMITTED == 0)
    }

    /// What the object reserves without its attributes.
    pub(crate) fn reserved(&self) -> Reservation {
        let pages = |h: Option<ObjectHeader>| h.map(|h| pages_of(h.size));
        match pages(self.committed).max(pages(self.working)) {
            Some(pages) => Reservation::object(pages),
            None => Reservation::NONE,
        }
    }
}

/// A record's value, copied out of the tree.
// There is no allocator to box the octets with, and one record at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy)]
pub(crate) enum Record {
    Header(ObjectHeader),
    Page(Pointer),
    Attribute {
        octets: [u8; MAX_ATTRIBUTE],
        len: usize,
    },
    Tombstone,
}

impl Record {
    pub(crate) fn of(value: &Value<'_>) -> Self {
        match value {
            Value::Header(h) => Self::Header(*h),
            Value::Page(p) => Self::Page(*p),
            Value::Attribute(from) => {
                let mut octets = [0; MAX_ATTRIBUTE];
                // The tree has no longer value.
                let len = from.len().min(MAX_ATTRIBUTE);
                for (to, from) in octets.iter_mut().zip(*from) {
                    *to = *from;
                }
                Self::Attribute { octets, len }
            }
            Value::Tombstone => Self::Tombstone,
        }
    }

    pub(crate) fn value(&self) -> Value<'_> {
        match self {
            Self::Header(h) => Value::Header(*h),
            Self::Page(p) => Value::Page(*p),
            Self::Attribute { octets, len } => Value::Attribute(octets.get(..*len).unwrap_or(&[])),
            Self::Tombstone => Value::Tombstone,
        }
    }

    /// What the record reserves beside its object.
    pub(crate) fn reserved(&self) -> Reservation {
        Reservation::attribute(&self.value())
    }
}

/// What [`Store::info`] says of a volume.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// The volume's UUID.
    pub uuid: Uuid,
    /// The volume's size in blocks.
    pub blocks: u64,
    /// How many more pages an object could grow by.
    pub available: u64,
    /// The blocks that are free now. A checkpoint may free more.
    pub free: u64,
    /// The generation of the last checkpoint.
    pub generation: u64,
    /// The blocks that the log has since then.
    pub log: u64,
    /// Committed objects whose promotion waits for [`Store::work`].
    pub promoting: usize,
    /// Whether an error stopped the volume from taking changes.
    pub offline: bool,
}

/// A mounted volume.
pub struct Store<'m, D, S: Source> {
    pub(crate) engine: Engine<'m, D, S>,
    /// What every object reserves, all together.
    pub(crate) reserved: Reservation,
    pub(crate) promoting: Promoting,
    /// The most nodes that the tree can have had since a checkpoint, by what
    /// was reserved, and that checkpoint's generation.
    most_nodes: (u64, u64),
    /// The free blocks when the last step began, the most it could take,
    /// and its generation.
    #[cfg(feature = "testing")]
    step: (u64, u64, u64),
}

impl<'m, D: BlockDevice, S: Source> Store<'m, D, S> {
    pub(crate) fn new(engine: Engine<'m, D, S>, reserved: Reservation) -> Self {
        Self {
            engine,
            reserved,
            promoting: Promoting::NONE,
            most_nodes: (0, 0),
            #[cfg(feature = "testing")]
            step: (0, 0, 0),
        }
    }

    /// The volume's size, its space and its state.
    pub fn info(&self) -> Info {
        let tree = &self.engine.tree;
        let volume = tree.volume();
        Info {
            uuid: volume.uuid,
            blocks: volume.blocks,
            available: self.reserved.available(volume.blocks),
            free: tree.space().free(),
            generation: self.engine.generation(),
            log: self.engine.log_len(),
            promoting: self.promoting.len(),
            offline: tree.is_offline(),
        }
    }

    /// Makes the tree durable, and frees what no root record needs any
    /// more. It commits no object: mount drops what nobody committed.
    pub fn checkpoint(&mut self) -> Result<(), Error> {
        self.engine.checkpoint()
    }

    /// Writes some of the tree's changed nodes, at most `most`, and says
    /// whether to go on: until half of the memory for nodes is free, or all
    /// of it if `all`. It makes nothing durable.
    ///
    /// Nobody has to call this. A change that finds too little memory writes
    /// every changed node, and so does a checkpoint, and with many of them
    /// that takes seconds on a slow disk. A server that has to answer
    /// meanwhile does it in pieces before.
    pub fn write_ahead(&mut self, most: usize, all: bool) -> Result<bool, Error> {
        let tree = &mut self.engine.tree;
        let keep = if all { 0 } else { tree.frames() / 2 };
        tree.write_some(most, keep)
    }

    /// Whether a checkpoint is due before the server's next periodic one,
    /// because many blocks wait for it to become free, or the log may have
    /// too few left for the next commit. A change that finds too few of
    /// either makes a checkpoint itself, so this only saves it the wait.
    pub fn wants_checkpoint(&self) -> bool {
        // After two checkpoints, all of the slop reserve is free.
        let tree = &self.engine.tree;
        let short = tree.space().free() < slop(tree.volume().blocks) / 2;
        !tree.is_offline() && (short || !self.engine.log_has_room(MAX_TRANSACTION_BLOCKS))
    }

    /// Whether the older root record doesn't have everything yet that the
    /// newer one has. If the newer one were lost now, that would be lost
    /// with it, and nothing would show it.
    ///
    /// The server makes one more checkpoint when it is so and the volume has
    /// been quiet for a while. After that checkpoint it is false, unless
    /// something changed between the two.
    pub fn wants_second(&self) -> bool {
        !self.engine.tree.is_offline() && self.engine.second
    }

    /// The device under the volume, to ask it about itself. **Nobody writes to
    /// it but the store.**
    pub fn device(&mut self) -> &mut D {
        &mut self.engine.tree.device
    }

    /// Unmounts the volume as it is, without a checkpoint, and gives the
    /// device back. Nothing that was committed needs one.
    pub fn into_device(self) -> D {
        self.engine.into_device()
    }

    /// The headers of an object's versions.
    pub(crate) fn versions(&mut self, id: ObjectId) -> Result<Versions, Error> {
        let mut header = |working| {
            let key = Key::new(id, Part::Header, working);
            match self.engine.tree.get(&key)? {
                Some(Value::Header(h)) => Ok::<_, Error>(Some(h)),
                _ => Ok(None),
            }
        };
        Ok(Versions {
            committed: header(false)?,
            working: header(true)?,
        })
    }

    /// The first record of an object from `key` on, of the same version as
    /// the key's.
    pub(crate) fn next_record(&mut self, key: &Key) -> Result<Option<(Key, Record)>, Error> {
        let next = self.engine.tree.at_or_after(key)?;
        Ok(next
            .filter(|(k, _)| k.object == key.object && k.is_working() == key.is_working())
            .map(|(k, value)| (k, Record::of(&value))))
    }

    /// The record at `key`. One that isn't there is a `Tombstone`.
    pub(crate) fn record_at(&mut self, key: &Key) -> Result<Record, Error> {
        let value = self.engine.tree.get(key)?;
        Ok(value.map_or(Record::Tombstone, |v| Record::of(&v)))
    }

    /// Makes sure of the blocks for a step of so many changes of the tree.
    pub(crate) fn begin_step(&mut self, changes: u64) -> Result<(), Error> {
        self.begin_step_with(changes, 0)
    }

    /// The same for a step that takes so many blocks beside those of its
    /// changes.
    pub(crate) fn begin_step_with(&mut self, changes: u64, blocks: u64) -> Result<(), Error> {
        #[cfg(feature = "testing")]
        self.check_step();
        let cost = self.engine.step_cost(changes) + blocks;
        self.engine.ensure(cost)?;
        #[cfg(feature = "testing")]
        {
            self.step = (self.info().free, cost, self.info().generation);
        }
        Ok(())
    }

    /// Checks that the last step took no more blocks than it said, if no
    /// checkpoint came since.
    #[cfg(feature = "testing")]
    fn check_step(&self) {
        let (before, cost, generation) = self.step;
        let took = before.saturating_sub(self.info().free);
        let same = self.info().generation == generation;
        assert!(!same || took <= cost, "a step took {took} blocks of {cost}");
    }

    /// A step, or a change of several, failed after a part of it was done.
    /// The volume goes offline, so that the part is never durable.
    pub(crate) fn abandon(&mut self, why: Error) -> Error {
        self.engine.tree.take_offline();
        why
    }

    /// Drops the working records from `first` on, at most `most` of them,
    /// each in a step of its own: the pages, or everything but the header.
    /// `begun` says whether any is gone, after an error too, for
    /// [`end_early`](Self::end_early).
    pub(crate) fn drop_from(
        &mut self,
        first: &Key,
        only_pages: bool,
        most: u64,
        begun: &mut bool,
    ) -> Result<(), Error> {
        for _ in 0..most {
            let Some((key, record)) = self.next_record(first)? else {
                break;
            };
            if only_pages && !matches!(record, Record::Page(_)) {
                break;
            }
            self.drop_record(&key, &record, true)?;
            *begun = true;
        }
        Ok(())
    }

    /// The error of a change. If a part of it was done, the volume goes
    /// offline.
    pub(crate) fn end_early(&mut self, begun: bool, why: Error) -> Error {
        if begun { self.abandon(why) } else { why }
    }

    /// Puts a header in the tree, in a step of its own.
    pub(crate) fn put_header(
        &mut self,
        id: ObjectId,
        working: bool,
        header: ObjectHeader,
    ) -> Result<(), Error> {
        self.begin_step(1)?;
        let key = Key::new(id, Part::Header, working);
        let tree = &mut self.engine.tree;
        tree.insert_or_replace(&key, &Value::Header(header))
    }

    /// Frees a page's block. `uncommitted` says that no commit had it: only
    /// such a page can be one that no durable block names.
    pub(crate) fn release(&mut self, page: &Pointer, uncommitted: bool) -> Result<(), Error> {
        let tree = &mut self.engine.tree;
        let unnamed = uncommitted && page.birth == tree.working();
        if tree.space.release(page.address, unnamed) {
            Ok(())
        } else {
            Err(self.abandon(Error::Corrupt))
        }
    }

    /// Removes a record that isn't a header, in a step of its own, with its
    /// block and what it reserved.
    pub(crate) fn drop_record(
        &mut self,
        key: &Key,
        record: &Record,
        uncommitted: bool,
    ) -> Result<(), Error> {
        self.begin_step(1)?;
        self.engine.tree.remove(key)?;
        if let Record::Page(page) = record {
            self.release(page, uncommitted)?;
        }
        self.recharge(record.reserved(), Reservation::NONE)
    }

    /// Whether `new` can be reserved in place of `old`: `NoSpace` if not.
    /// Committed objects may reserve more than they will once they are
    /// promoted, so if there is no room, that is done first.
    pub(crate) fn check_room(&mut self, old: Reservation, new: Reservation) -> Result<(), Error> {
        let blocks = self.engine.tree.volume().blocks;
        loop {
            // What there is always fits, so only what reserves more than
            // before can be refused.
            let after = self.reserved.replace(old, new);
            if after.ok_or(Error::Corrupt)?.fits(blocks) {
                return Ok(());
            }
            let Some(oldest) = self.promoting.first() else {
                return Err(Error::NoSpace);
            };
            self.finish(oldest)?;
        }
    }

    /// The most nodes that the tree can have had at any time since the last
    /// checkpoint, or had then: what was reserved covers every record.
    ///
    /// It is called before each change of what is reserved, and by a
    /// commit, so it sees all that was. A checkpoint comes before a change
    /// of the tree, never between it and this, so it sees what was reserved
    /// at each checkpoint too.
    pub(crate) fn most_nodes(&mut self) -> u64 {
        let generation = self.engine.generation();
        let now = self.reserved.most_nodes();
        let most = match self.most_nodes {
            (most, of) if of == generation => most.max(now),
            _ => now,
        };
        self.most_nodes = (most, generation);
        most
    }

    /// Reserves `new` in place of `old`, once the tree has it so.
    pub(crate) fn recharge(&mut self, old: Reservation, new: Reservation) -> Result<(), Error> {
        self.most_nodes();
        match self.reserved.replace(old, new) {
            Some(after) => {
                self.reserved = after;
                Ok(())
            }
            None => Err(self.abandon(Error::Corrupt)),
        }
    }
}
