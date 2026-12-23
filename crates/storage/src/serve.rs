// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What clients can do with objects (ADR 0077, rules 1, 3 and 6), and what
//! the server does between their calls.
//!
//! **Whose object it is comes first.** Each method on [`Storage`] gets the
//! number of the manager that asks, and an object of another's is
//! [`Refused::NoSuchObject`], as one that isn't there. A commit and a revert
//! take an object whose deletion isn't committed too, so they ask
//! `Store::owner`, and before anything is written.
//!
//! **What is refused changed nothing.** [`Refused::Failed`] is the one
//! answer after which a change may have been made in part, and then the
//! volume has mostly stopped.
//!
//! **The server's loop** ([`Server`]) is the program's:
//!
//! 1. [`Server::step`] says what to do: receive and until when, report that
//!    the volume has stopped, or do a piece of background work.
//! 2. After a message, [`Server::message`]. After none, [`Server::nothing`].
//! 3. A piece is done by [`Server::work`], which may give an answer for the
//!    memory server.
//!
//! **Its end** ([`Storage::finish`]) makes nothing durable that no manager
//! committed (ADR 0077, rule 3). A server that is ended without it loses
//! nothing either, but the seed for the next start stays the one that this
//! start used.

use core::cell::{RefCell, RefMut};

use aspis_object_id::{ObjectId, Uuid};
use aspis_pager::{
    clock::{Ms, Wanted},
    registry::{Done, Key, Registry},
};
use aspis_store::{BLOCK_SIZE, Error, format::log::MAX_SET, format::record::MAX_ATTRIBUTE};

use crate::{
    clock::{Clock, Next, Piece, WORK, Wants},
    open::{Open, ROWS},
    pager::{Cached, Machine, PAGE, Pager, Storage, Undone},
    start::{Process, Seed, rewrite_seed},
    wire::Managers,
};

/// The most octets of an object, and of its memory. It bounds the search for
/// dirty pages.
pub const LARGEST: u64 = 1 << 30;

/// Why a client's call isn't done, or not in full. Each but
/// [`Refused::System`] is an error of `aspis.store/1`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// There is an object with this ID, or its deletion isn't committed.
    Exists,
    /// The manager has no object with this ID.
    NoSuchObject,
    /// No object can have this ID.
    InvalidObject,
    /// More than [`LARGEST`].
    TooLarge,
    /// The volume can't reserve the space. It has so many octets more.
    NoSpace(u64),
    /// More than the open object's memory was made for: so many octets.
    OverMaximum(u64),
    /// No object, too many, or one of them twice.
    InvalidSet,
    /// The object has no such attribute.
    NoSuchAttribute,
    /// No attribute that a manager can set.
    InvalidAttribute,
    /// Every row is taken, or the manager has its share.
    TooManyOpen,
    /// The time was over before everything was written back.
    Unfinished,
    /// The volume had stopped before.
    Offline,
    /// The disk failed, or what it holds is damaged.
    Failed,
    /// The kernel refused something. Nothing changed.
    System,
}

impl From<Undone> for Refused {
    fn from(u: Undone) -> Self {
        match u {
            Undone::Unfinished => Self::Unfinished,
            Undone::Failed => Self::Failed,
        }
    }
}

/// Why a process that was asked to finish hasn't, or not in full. Nothing
/// that a manager committed is lost by any of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unfinished {
    /// The volume had stopped before, so nothing was written.
    Stopped,
    /// The entropy service gave no new seed. The old one stays, and all else
    /// is done.
    Seed,
    /// The disk failed, and the volume has stopped.
    Failed,
}

/// An object that is open now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Opened {
    /// Its row.
    pub row: usize,
    /// Its size in octets.
    pub size: u64,
}

impl<M: Machine> Storage<'_, M> {
    /// The store's error in a call that the volume took. It is offline from
    /// then on, or it failed in reading and nothing changed.
    fn refused(&self, e: Error) -> Refused {
        match e {
            Error::Exists => Refused::Exists,
            Error::NoSuchObject => Refused::NoSuchObject,
            Error::NoSpace => {
                let blocks = self.store.info().available;
                Refused::NoSpace(blocks.saturating_mul(PAGE))
            }
            _ => Refused::Failed,
        }
    }

    fn size_of(&mut self, id: ObjectId, manager: u32) -> Result<u64, Refused> {
        let stat = self.store.stat(id, manager);
        stat.map(|s| s.size).map_err(|e| self.refused(e))
    }

    fn online(&self) -> Result<(), Refused> {
        let online = self.takes_changes();
        online.then_some(()).ok_or(Refused::Offline)
    }

    /// Opens an object that isn't open, in this row.
    fn put(&mut self, row: usize, id: ObjectId, manager: u32, maximum: u64) -> Result<(), Refused> {
        let open = Open {
            id,
            manager,
            maximum,
            // No memory object is empty.
            pages: maximum.div_ceil(PAGE).max(1),
            reach: 0,
            read_only: false,
        };
        let (badge, slots) = self.table.take(row, open).ok_or(Refused::System)?;
        if self.memory.make(&slots, open.pages, badge) {
            return Ok(());
        }
        self.table.free(row);
        Err(Refused::System)
    }

    /// Makes an object of zeros and opens it, to grow to `maximum` octets.
    pub fn create(
        &mut self,
        id: ObjectId,
        manager: u32,
        size: u64,
        maximum: u64,
    ) -> Result<Opened, Refused> {
        let maximum = maximum.max(size);
        if maximum > LARGEST {
            return Err(Refused::TooLarge);
        }
        self.online()?;
        let row = self.table.room(manager).ok_or(Refused::TooManyOpen)?;
        let created = self.changing().create(id, manager, size);
        created.map_err(|e| match e {
            Error::Invalid => Refused::InvalidObject,
            e => self.refused(e),
        })?;
        if let Err(e) = self.put(row, id, manager, maximum) {
            // It was never committed, so this ends it.
            return Err(self.changing().revert(id).map_or(Refused::Failed, |()| e));
        }
        Ok(Opened { row, size })
    }

    /// Opens an object to write it, and to grow to `maximum` octets. A
    /// volume that has stopped would keep none of it, so it refuses.
    pub fn open(&mut self, id: ObjectId, manager: u32, maximum: u64) -> Result<Opened, Refused> {
        if maximum > LARGEST {
            return Err(Refused::TooLarge);
        }
        let size = self.size_of(id, manager)?;
        self.online()?;
        let row = self.opened(id, manager, size, maximum)?;
        Ok(Opened { row, size })
    }

    /// Opens an object only to read it.
    pub fn open_read_only(&mut self, id: ObjectId, manager: u32) -> Result<Opened, Refused> {
        let size = self.size_of(id, manager)?;
        let row = self.opened(id, manager, size, 0)?;
        let (open, slots) = self.table.get(row).ok_or(Refused::System)?;
        if !open.read_only {
            let made = self.memory.make_read_only(slots);
            let open = self.table.get_mut(row).filter(|_| made);
            open.ok_or(Refused::System)?.read_only = true;
        }
        Ok(Opened { row, size })
    }

    /// The row of an object, which is opened if it isn't.
    fn opened(
        &mut self,
        id: ObjectId,
        manager: u32,
        size: u64,
        maximum: u64,
    ) -> Result<usize, Refused> {
        if let Some(row) = self.table.find(&id) {
            let made_for = self.table.get(row).map_or(0, |(o, _)| o.maximum);
            return if maximum > made_for {
                Err(Refused::OverMaximum(made_for))
            } else {
                Ok(row)
            };
        }
        let maximum = maximum.max(size);
        // No call makes an object so long, so another server did.
        if maximum > LARGEST {
            return Err(Refused::System);
        }
        let row = self.table.room(manager).ok_or(Refused::TooManyOpen)?;
        self.put(row, id, manager, maximum)?;
        Ok(row)
    }

    /// Makes an object so many octets long.
    pub fn resize(&mut self, id: ObjectId, manager: u32, size: u64) -> Result<(), Refused> {
        let old = self.size_of(id, manager)?;
        if size > LARGEST {
            return Err(Refused::TooLarge);
        }
        let row = self.table.find(&id);
        let made_for = row.and_then(|r| self.table.get(r)).map(|(o, _)| o.maximum);
        if let Some(maximum) = made_for.filter(|&m| size > m) {
            return Err(Refused::OverMaximum(maximum));
        }
        self.online()?;
        if let Some(row) = row
            && size > old
        {
            // Octets past the size are nobody's, so nothing shows if the
            // store then refuses.
            self.clear_growth(row, old, size).ok_or(Refused::System)?;
        }
        let resized = self.changing().resize(id, size);
        resized.map_err(|e| self.refused(e))?;
        if let Some(row) = row
            && size < old
        {
            self.drop_tail(row, size);
        }
        Ok(())
    }

    /// Whether this is the manager's object, a deletion that isn't committed
    /// included.
    fn owns(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        let owner = self.store.owner(id).map_err(|e| self.refused(e))?;
        let owns = owner == Some(manager);
        owns.then_some(()).ok_or(Refused::NoSuchObject)
    }

    /// Makes every change of these objects durable, or none.
    pub fn commit(&mut self, ids: &[ObjectId], manager: u32) -> Result<(), Refused> {
        let twice = |(i, id): (usize, &ObjectId)| ids.iter().skip(i + 1).any(|other| other == id);
        if ids.is_empty() || ids.len() > MAX_SET || ids.iter().enumerate().any(twice) {
            return Err(Refused::InvalidSet);
        }
        for &id in ids {
            self.owns(id, manager)?;
        }
        self.online()?;
        for id in ids {
            if let Some(row) = self.table.find(id) {
                self.write_back(row)?;
            }
        }
        // The answer is true from here on, and not before.
        let committed = self.changing().commit(ids);
        committed.map_err(|e| self.refused(e))
    }

    /// Deletes an object, and closes it.
    pub fn delete(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        self.size_of(id, manager)?;
        self.online()?;
        let deleted = self.changing().delete(id);
        deleted.map_err(|e| self.refused(e))?;
        self.end(&id);
        Ok(())
    }

    /// Closes an object, with its changes kept in the store.
    pub fn close(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        self.size_of(id, manager)?;
        let Some(row) = self.table.find(&id) else {
            return Ok(());
        };
        self.online()?;
        self.write_back(row)?;
        self.destroy(row);
        Ok(())
    }

    /// Drops every change of an object since its last commit, and closes it.
    pub fn revert(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        self.owns(id, manager)?;
        self.online()?;
        let reverted = self.changing().revert(id);
        reverted.map_err(|e| self.refused(e))?;
        self.end(&id);
        Ok(())
    }

    /// Ends the memory of an object, if it is open.
    fn end(&mut self, id: &ObjectId) {
        if let Some(row) = self.table.find(id) {
            self.destroy(row);
        }
    }

    fn attribute_refused(&self, e: Error) -> Refused {
        match e {
            Error::Invalid => Refused::InvalidAttribute,
            e => self.refused(e),
        }
    }

    /// The value of an attribute.
    pub fn attribute<'b>(
        &mut self,
        id: ObjectId,
        manager: u32,
        attribute: u32,
        buffer: &'b mut [u8; MAX_ATTRIBUTE],
    ) -> Result<&'b [u8], Refused> {
        self.size_of(id, manager)?;
        let found = self.store.attribute(id, attribute, buffer);
        let found = found.map_err(|e| self.attribute_refused(e))?;
        found.ok_or(Refused::NoSuchAttribute)
    }

    /// Gives an object an attribute.
    pub fn set_attribute(
        &mut self,
        id: ObjectId,
        manager: u32,
        attribute: u32,
        value: &[u8],
    ) -> Result<(), Refused> {
        self.size_of(id, manager)?;
        self.online()?;
        let set = self.changing().set_attribute(id, attribute, value);
        set.map_err(|e| self.attribute_refused(e))
    }

    /// Takes an attribute from an object.
    pub fn remove_attribute(
        &mut self,
        id: ObjectId,
        manager: u32,
        attribute: u32,
    ) -> Result<(), Refused> {
        self.size_of(id, manager)?;
        self.online()?;
        let had = self.changing().remove_attribute(id, attribute);
        let had = had.map_err(|e| self.attribute_refused(e))?;
        had.then_some(()).ok_or(Refused::NoSuchAttribute)
    }

    /// Takes the next numbers of an authority. They are on the disk as taken
    /// once it returns. A volume that has stopped gives none.
    pub fn reserve(&mut self, authority: &Uuid, count: u32) -> Result<(u64, u64), Error> {
        if !self.takes_changes() {
            return Err(Error::Offline);
        }
        self.changing().reserve_block(authority, count)
    }

    /// Finishes, so that the process can be ended: it keeps a new seed for
    /// the next start, and brings both root records up to date. What no
    /// manager committed stays out of it: the next mount drops it.
    ///
    /// From here on the volume takes no change, since nothing would be left
    /// to make it durable. It still gives its pages. Asked again, it does
    /// what is left to do.
    pub fn finish(&mut self) -> Result<(), Unfinished> {
        if self.finished {
            return Ok(());
        }
        if self.has_failed() {
            return Err(Unfinished::Stopped);
        }
        self.finishing = true;
        let failed = |_| Unfinished::Failed;
        let seed = rewrite_seed(&mut self.store, &mut self.random, &mut self.process);
        let seed = seed.map_err(failed)?;
        self.store.checkpoint().map_err(failed)?;
        if self.store.wants_second() {
            self.store.checkpoint().map_err(failed)?;
        }
        if seed != Seed::New {
            return Err(Unfinished::Seed);
        }
        self.finished = true;
        let generation = self.store.info().generation;
        let said = format_args!("the volume is finished, generation {generation}");
        self.process.log(said);
        Ok(())
    }
}

/// What the program does next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// Receives one message, and waits until this time at the latest, in the
    /// process's milliseconds. None: for as long as it takes. A time that is
    /// past means that only a message that waits already is taken.
    Receive {
        /// The time.
        until: Option<u64>,
    },
    /// Reports to the root server that the server has failed: its volume
    /// takes no more changes. It comes once.
    Report,
    /// Does this piece ([`Server::work`]).
    Do(Piece),
}

/// The storage server's state between two messages (module docs). The interfaces
/// that it serves are in [`wire`](crate::wire).
pub struct Server<'c, 'm, M: Machine> {
    storage: &'c RefCell<Storage<'m, M>>,
    pub(crate) managers: Managers,
    registry: Registry<Cached<'c, 'm, M>, 1, ROWS>,
    key: Key,
    clock: Clock,
    /// The volume's generation after the last turn.
    generation: u64,
    reported: bool,
    /// How long the longest turn took, in milliseconds.
    longest: Ms,
    /// Counts of the node's virtual timer in a second.
    hz: u64,
}

impl<'c, 'm, M: Machine> Server<'c, 'm, M> {
    /// Over a volume that was mounted now. `hz` is the frequency of the
    /// node's virtual timer. `Process::now_ms` must be its count, in
    /// milliseconds, since a request to evict says its deadline as a count.
    /// None: `storage` is borrowed.
    pub fn new(storage: &'c RefCell<Storage<'m, M>>, hz: u64) -> Option<Self> {
        let mut registry = Registry::new();
        let key = registry.reserve()?;
        for row in 0..ROWS {
            let cached = Cached::new(storage, row);
            registry.objects(key)?.add(cached).ok()?;
        }
        let mut s = storage.try_borrow_mut().ok()?;
        Some(Self {
            clock: Clock::new(s.process.now_ms(), 1_000),
            generation: s.store.info().generation,
            storage,
            managers: Managers::default(),
            registry,
            key,
            reported: false,
            longest: 0,
            hz,
        })
    }

    /// The place of the cache job's registration with the memory server. Its
    /// value goes into the badge of the endpoint that is registered.
    pub fn key(&self) -> Key {
        self.key
    }

    /// The memory server registered the endpoint with that key, under this
    /// number.
    pub fn registered(&mut self, number: u32) {
        self.registry.registered(self.key, number);
    }

    /// The storage behind the server, for as long as nothing else has it.
    pub fn storage(&self) -> Option<RefMut<'c, Storage<'m, M>>> {
        let storage = self.storage.try_borrow_mut();
        debug_assert!(storage.is_ok(), "the storage is borrowed");
        storage.ok()
    }

    /// The same, for a message that is handled now: its turn begins.
    pub fn turn(&self) -> Option<RefMut<'c, Storage<'m, M>>> {
        let mut storage = self.storage()?;
        storage.begin();
        Some(storage)
    }

    /// The kernel asks for the page at this offset of an object, with this
    /// value on the badge.
    pub fn fault(&self, badge: u64, offset: u64) {
        if let Some(mut storage) = self.turn() {
            storage.supply(badge, offset);
        }
    }

    /// The memory server asks for pages, with this key on the badge. The
    /// request only begins here, and the pieces of background work do it. A
    /// registration that is over waits for no answer, so its request is
    /// dropped.
    pub fn evict(&mut self, key: Key, ask: u64, wanted: Wanted) {
        self.registry.begin(key, ask, wanted);
    }

    /// A count of the node's virtual timer as the process's milliseconds.
    pub(crate) fn ms(&self, count: u64) -> Ms {
        let ms = u128::from(count) * 1_000 / u128::from(self.hz.max(1));
        Ms::try_from(ms).unwrap_or(Ms::MAX)
    }

    /// What to do now.
    pub fn step(&mut self) -> Step {
        let Some(mut s) = self.storage() else {
            return Step::Receive { until: None };
        };
        let info = s.store.info();
        // One that was asked to finish hasn't failed.
        if s.has_failed() && !self.reported {
            self.reported = true;
            return Step::Report;
        }
        let wants = Wants {
            evict: self.registry.has_work(),
            checkpoint: s.store.wants_checkpoint(),
            second: s.store.wants_second(),
            work: info.promoting > 0,
            offline: !s.takes_changes(),
        };
        match self.clock.next(s.process.now_ms(), &wants) {
            Next::Receive { until } => Step::Receive { until },
            Next::Do(piece) => Step::Do(piece),
        }
    }

    /// A message was handled.
    pub fn message(&mut self) {
        self.settle();
        self.clock.message();
    }

    /// A receive ended with no message.
    pub fn nothing(&mut self) {
        self.clock.nothing();
    }

    /// Does a piece of background work. If it was the last of what the
    /// memory server asked for, this gives the answer for it.
    pub fn work(&mut self, piece: Piece) -> Option<Done> {
        let mut s = self.turn()?;
        let done = match piece {
            Piece::Evict => {
                drop(s);
                let storage = self.storage;
                let now = || {
                    let s = storage.try_borrow_mut();
                    s.map_or(Ms::MAX, |mut s| s.process.now_ms())
                };
                let done = self.registry.step(now);
                self.clock.did();
                self.settle();
                return done.map(|(_, done)| done);
            }
            // Once it is made there is nothing to write until the next
            // change, so it is none itself.
            Piece::Checkpoint => s.store.checkpoint().is_ok(),
            Piece::Work => s.changing().work(WORK).is_ok(),
        };
        let now = s.process.now_ms();
        drop(s);
        match done {
            true => self.clock.did(),
            false => self.clock.failed(piece, now),
        }
        self.settle();
        None
    }

    /// How long the longest turn so far took, in milliseconds. While it runs,
    /// every client waits, and each fault on an object.
    pub fn longest(&self) -> Ms {
        self.longest
    }

    /// Tells the clock what the turn did to the volume.
    fn settle(&mut self) {
        let Some(mut s) = self.storage() else {
            return;
        };
        let now = s.process.now_ms();
        self.longest = self.longest.max(s.took(now));
        let generation = s.store.info().generation;
        if generation != self.generation {
            self.generation = generation;
            self.clock.checkpointed(now);
        }
        // The store makes checkpoints of its own in the middle of a change,
        // so what came with one may be after it.
        if core::mem::take(&mut s.changed) {
            self.clock.changed(now);
        }
    }
}

const _: () = assert!(BLOCK_SIZE as u64 == PAGE);
