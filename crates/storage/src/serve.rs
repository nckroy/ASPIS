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
//!    After the bell, [`Server::rung`].
//! 3. A piece is done by [`Server::work`].
//!
//! **The memory server is heard all the time** ([`Lender`],
//! [`crate::ear`]). It gives a pager 5 s, and a commit of all that the cache
//! holds takes several times as long. So a commit is cut into parts, and
//! between two of them the server looks whether pages are asked for, and
//! evicts some ([`HEAR_MS`]). The same goes for a close, and before and after
//! every other change. Whoever asked gets the answer at once, and the pages
//! are free before that. What isn't cut is the store's own commit, one
//! object's shrink, and a step of an eviction. What the last commit left over
//! can be more than any of these, so it is done in pieces before them. So is
//! the writing of the store's tree, which a change would do all at once when
//! its memory is full.
//!
//! **What a commit promises is as if it were one piece.** The answer is
//! given after the store's own commit has returned, which is after its
//! flush, and nothing is committed before. A page that an eviction writes
//! in between is a write beside the commit: of an object of the set it is in
//! it, as the page would have been, and of any other object nothing is
//! committed. If such a write fails, the volume has stopped, and the commit
//! says that it failed.
//!
//! **Its end** ([`Storage::finish`]) makes nothing durable that no manager
//! committed (ADR 0077, rule 3). A server that is ended without it loses
//! nothing either, but the seed for the next start stays the one that this
//! start used.

use core::cell::{RefCell, RefMut};
use core::fmt;

use aspis_object_id::{ObjectId, Uuid};
use aspis_pager::{
    clock::{Ms, Wanted},
    registry::{Done, Key, Registry},
};
use aspis_store::{
    BLOCK_SIZE, Error, MAX_PROMOTING, format::log::MAX_SET, format::record::MAX_ATTRIBUTE,
};

use crate::{
    clock::{Clock, Next, Piece, WORK, Wants},
    ear::Asked,
    open::{Open, ROWS},
    pager::{Cached, Machine, PAGE, Pager, Storage, Undone},
    start::{Process, Seed, rewrite_seed},
    wire::Managers,
};

/// How many nodes of its tree the store writes between two looks for the
/// memory server.
const NODES: usize = 16;
/// The most of such pieces in a row. The program keeps 192 nodes.
const MOST_AHEAD: u32 = 16;

/// The most octets of an object, and of its memory. It bounds the search for
/// dirty pages.
pub const LARGEST: u64 = 1 << 30;

/// How long the server evicts between two parts of its work, at the most, but
/// for the step under way. A step that writes pages back is the last one
/// too. So a commit goes on whatever the memory server asks.
pub const HEAR_MS: Ms = 250;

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

/// The memory server, if it lends to the cache job.
pub trait Lender {
    /// What it asked last, if the server hasn't seen that yet. This waits for
    /// nothing.
    fn asked(&mut self) -> Option<Asked>;

    /// Tells it that a request is done.
    fn done(&mut self, done: Done);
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
    pub(crate) fn create(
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
    pub(crate) fn open(
        &mut self,
        id: ObjectId,
        manager: u32,
        maximum: u64,
    ) -> Result<Opened, Refused> {
        if maximum > LARGEST {
            return Err(Refused::TooLarge);
        }
        let size = self.size_of(id, manager)?;
        self.online()?;
        let row = self.opened(id, manager, size, maximum)?;
        Ok(Opened { row, size })
    }

    /// Opens an object only to read it.
    pub(crate) fn open_read_only(&mut self, id: ObjectId, manager: u32) -> Result<Opened, Refused> {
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
    pub(crate) fn resize(&mut self, id: ObjectId, manager: u32, size: u64) -> Result<(), Refused> {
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

    /// Whether the manager can commit these objects now.
    fn can_commit(&mut self, ids: &[ObjectId], manager: u32) -> Result<(), Refused> {
        let twice = |(i, id): (usize, &ObjectId)| ids.iter().skip(i + 1).any(|other| other == id);
        if ids.is_empty() || ids.len() > MAX_SET || ids.iter().enumerate().any(twice) {
            return Err(Refused::InvalidSet);
        }
        for &id in ids {
            self.owns(id, manager)?;
        }
        self.online()
    }

    /// Makes the changes of these objects durable whose pages are written
    /// back.
    fn commit(&mut self, ids: &[ObjectId]) -> Result<(), Refused> {
        self.kept()?;
        // The answer is true from here on, and not before.
        let committed = self.changing().commit(ids);
        committed.map_err(|e| self.refused(e))
    }

    /// Does a piece of what an earlier commit of this object left over, which
    /// its next change or commit would have to finish first. False: there is
    /// no more, or no time.
    fn promote(&mut self, id: ObjectId) -> Result<bool, Refused> {
        if !self.takes_changes() || self.is_late() {
            return Ok(false);
        }
        let more = self.changing().work_on(id, WORK);
        more.map_err(|e| self.refused(e))
    }

    /// The same for whichever object is the oldest, if a commit of `count`
    /// objects would find too many that wait.
    fn make_way(&mut self, count: usize) -> Result<bool, Refused> {
        let is_full = self.store.info().promoting + count > MAX_PROMOTING;
        if !is_full || !self.takes_changes() || self.is_late() {
            return Ok(false);
        }
        let more = self.changing().work(WORK);
        more.map_err(|e| self.refused(e))
    }

    /// Writes some of what the store changed in its tree, so that no later
    /// change has to write all of it. True: there is more to write. If it
    /// fails, the volume has stopped, and whoever is next finds that.
    fn write_ahead(&mut self, all: bool) -> bool {
        self.takes_changes() && self.store.write_ahead(NODES, all).unwrap_or(false)
    }

    /// Whether every change of a page is safe that was to be written back
    /// since the call began. An eviction in between may have lost one, of any
    /// object, and then the volume has stopped.
    fn kept(&self) -> Result<(), Refused> {
        let online = self.takes_changes();
        online.then_some(()).ok_or(Refused::Failed)
    }

    /// Deletes an object, and closes it.
    pub(crate) fn delete(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        self.size_of(id, manager)?;
        self.online()?;
        let deleted = self.changing().delete(id);
        deleted.map_err(|e| self.refused(e))?;
        self.end(&id);
        Ok(())
    }

    /// Whether the manager can close this object now. False: it isn't open.
    fn can_close(&mut self, id: ObjectId, manager: u32) -> Result<bool, Refused> {
        self.size_of(id, manager)?;
        if self.table.find(&id).is_none() {
            return Ok(false);
        }
        self.online()?;
        Ok(true)
    }

    /// Closes an object whose pages are written back.
    fn close(&mut self, id: ObjectId) -> Result<(), Refused> {
        self.kept()?;
        self.end(&id);
        Ok(())
    }

    /// Drops every change of an object since its last commit, and closes it.
    pub(crate) fn revert(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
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
    pub(crate) fn attribute<'b>(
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
    pub(crate) fn set_attribute(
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
    pub(crate) fn remove_attribute(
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
    pub(crate) fn reserve(&mut self, authority: &Uuid, count: u32) -> Result<(u64, u64), Error> {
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
    lender: Option<&'c mut (dyn Lender + 'c)>,
    /// When the memory server asked last.
    came: Ms,
    /// When the server looked last whether it had.
    looked: Ms,
    /// The longest time between two looks, but for the time that it waited
    /// for messages.
    deaf: Ms,
    /// What went back since the commit under way began.
    back: Option<Back>,
}

/// The pages that the memory server got back during a commit.
#[derive(Clone, Copy, Debug, Default)]
struct Back {
    pages: u32,
    /// How long it waited for the first of them.
    first: Ms,
}

impl<'c, 'm, M: Machine> Server<'c, 'm, M> {
    /// Over a volume that was mounted now, with no memory server
    /// ([`Server::lends`]). None: `storage` is borrowed.
    pub fn new(storage: &'c RefCell<Storage<'m, M>>) -> Option<Self> {
        let mut registry = Registry::new();
        let key = registry.reserve()?;
        for row in 0..ROWS {
            let cached = Cached::new(storage, row);
            registry.objects(key)?.add(cached).ok()?;
        }
        let mut s = storage.try_borrow_mut().ok()?;
        let now = s.process.now_ms();
        Some(Self {
            clock: Clock::new(now, 1_000),
            generation: s.store.info().generation,
            storage,
            managers: Managers::default(),
            registry,
            key,
            reported: false,
            longest: 0,
            lender: None,
            came: 0,
            looked: now,
            deaf: 0,
            back: None,
        })
    }

    /// This lends to the cache job, and may ask for pages from now on.
    pub fn lends(&mut self, lender: &'c mut (dyn Lender + 'c)) {
        self.lender = Some(lender);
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
    pub fn turn(&mut self) -> Option<RefMut<'c, Storage<'m, M>>> {
        let mut storage = self.storage()?;
        storage.begin();
        self.looked = storage.process.now_ms();
        Some(storage)
    }

    /// Does this with the storage, in the turn under way.
    pub(crate) fn with<R>(
        &self,
        f: impl FnOnce(&mut Storage<'m, M>) -> Result<R, Refused>,
    ) -> Result<R, Refused> {
        f(&mut *self.storage().ok_or(Refused::System)?)
    }

    fn now(&self) -> Ms {
        let storage = self.storage();
        storage.map_or(self.looked, |mut s| s.process.now_ms())
    }

    /// The kernel asks for the page at this offset of an object, with this
    /// value on the badge.
    pub fn fault(&mut self, badge: u64, offset: u64) {
        if let Some(mut storage) = self.turn() {
            storage.supply(badge, offset);
        }
    }

    /// The memory server asks for pages of the registration with this key.
    /// The request only begins here, and the pieces of background work do it,
    /// or the parts of a call. A registration that is over waits for no
    /// answer, so its request is dropped.
    pub fn evict(&mut self, key: Key, ask: u64, wanted: Wanted) {
        self.registry.begin(key, ask, wanted);
    }

    /// Looks whether the memory server has asked since the last look.
    fn listen(&mut self, now: Ms) {
        self.looked = now;
        let Some(a) = self.lender.as_mut().and_then(|l| l.asked()) else {
            return;
        };
        self.evict(a.key, a.ask, a.wanted);
        self.came = a.came;
        if let Some(mut s) = self.storage() {
            s.let_go = None;
        }
    }

    /// One step of an open eviction. If it is over, whoever asked gets the
    /// answer here, and nowhere else.
    fn sweep(&mut self) -> Option<Done> {
        let before = self.registry.evicted(self.key).unwrap_or(0);
        let storage = self.storage;
        let now = || {
            let s = storage.try_borrow_mut();
            s.map_or(Ms::MAX, |mut s| s.process.now_ms())
        };
        let done = self.registry.step(now).map(|(_, done)| done);
        let after = done.map(|d| d.evicted);
        let after = after.or_else(|| self.registry.evicted(self.key));
        if let Some(back) = &mut self.back {
            let went = after.unwrap_or(before).saturating_sub(before);
            if back.pages == 0 && went > 0 {
                let first = storage.try_borrow().ok().and_then(|s| s.let_go);
                back.first = first.unwrap_or(self.came).saturating_sub(self.came);
            }
            back.pages = back.pages.saturating_add(went);
        }
        if let (Some(done), Some(lender)) = (done, &mut self.lender) {
            lender.done(done);
        }
        done
    }

    /// Looks for the memory server in the middle of a turn.
    fn look(&mut self) {
        let now = self.now();
        self.deaf = self.deaf.max(now.saturating_sub(self.looked));
        self.listen(now);
    }

    /// Writes what the store changed in its tree, in pieces, and looks for
    /// the memory server after each.
    fn write_ahead(&mut self, all: bool) {
        // Another change can come in between, so the number is bounded.
        for _ in 0..MOST_AHEAD {
            if self.with(|s| Ok(s.write_ahead(all))) != Ok(true) {
                return;
            }
            self.look();
        }
    }

    /// Between two parts of a call: does what the memory server asks for, for
    /// at most [`HEAR_MS`]. Nothing is borrowed, and nothing half done.
    fn hear(&mut self) {
        self.look();
        self.write_ahead(false);
        let from = self.now();
        let writes = |s: &Self| s.storage().map_or(0, |s| s.writes);
        let before = writes(self);
        while self.registry.has_work() {
            self.sweep();
            if writes(self) != before || self.now().saturating_sub(from) >= HEAR_MS {
                return;
            }
        }
    }

    /// Has what earlier commits of this object left over done in pieces, and
    /// hears the memory server after each. A large commit leaves more work
    /// than fits between two looks.
    fn promote(&mut self, id: ObjectId) -> Result<(), Refused> {
        self.hear();
        while self.with(|s| s.promote(id))? {
            self.hear();
        }
        Ok(())
    }

    /// Changes this object with `f`, and hears the memory server before and
    /// after that.
    fn change<R>(
        &mut self,
        id: ObjectId,
        f: impl FnOnce(&mut Storage<'m, M>) -> Result<R, Refused>,
    ) -> Result<R, Refused> {
        // If this fails, `f` says why: it checks whose the object is, and
        // has to do the same work.
        let _ = self.promote(id);
        let r = self.with(f);
        self.hear();
        r
    }

    /// Writes back every dirty page of an object, if it is open, in parts,
    /// and hears the memory server after each.
    fn write_back(&mut self, id: &ObjectId) -> Result<(), Refused> {
        let back = self.with(|s| match s.table.find(id) {
            Some(row) => Ok(s.write_back(row)?),
            None => Ok(None),
        })?;
        let Some(mut back) = back else {
            return Ok(());
        };
        loop {
            let last = self.with(|s| Ok(s.write_part(&mut back)?))?;
            self.hear();
            if last {
                return Ok(());
            }
        }
    }

    /// All of a commit that comes before the store's own, in parts.
    fn write_back_all(&mut self, ids: &[ObjectId]) -> Result<(), Refused> {
        for id in ids {
            self.promote(*id)?;
            self.write_back(id)?;
        }
        while self.with(|s| s.make_way(ids.len()))? {
            self.hear();
        }
        // The store may make a checkpoint first.
        if self.with(|s| Ok(s.store.wants_checkpoint()))? {
            self.write_ahead(true);
        }
        Ok(())
    }

    /// Makes an object of zeros and opens it, to grow to `maximum` octets.
    pub fn create(
        &mut self,
        id: ObjectId,
        manager: u32,
        size: u64,
        maximum: u64,
    ) -> Result<Opened, Refused> {
        self.with(|s| s.create(id, manager, size, maximum))
    }

    /// Opens an object, to grow to `maximum` octets.
    pub fn open(&mut self, id: ObjectId, manager: u32, maximum: u64) -> Result<Opened, Refused> {
        self.with(|s| s.open(id, manager, maximum))
    }

    /// Opens an object for a client that only reads.
    pub fn open_read_only(&mut self, id: ObjectId, manager: u32) -> Result<Opened, Refused> {
        self.with(|s| s.open_read_only(id, manager))
    }

    /// The value of an attribute.
    pub fn attribute<'b>(
        &mut self,
        id: ObjectId,
        manager: u32,
        attribute: u32,
        buffer: &'b mut [u8; MAX_ATTRIBUTE],
    ) -> Result<&'b [u8], Refused> {
        self.with(|s| s.attribute(id, manager, attribute, buffer))
    }

    /// Takes the next numbers of an authority. They are on the disk as taken
    /// once it returns. A volume that has stopped gives none.
    pub fn reserve(&mut self, authority: &Uuid, count: u32) -> Result<(u64, u64), Error> {
        let mut storage = self.storage().ok_or(Error::Offline)?;
        storage.reserve(authority, count)
    }

    /// Makes every change of these objects durable, or none (module docs).
    pub fn commit(&mut self, ids: &[ObjectId], manager: u32) -> Result<(), Refused> {
        self.with(|s| s.can_commit(ids, manager))?;
        self.back = Some(Back::default());
        let written = self.write_back_all(ids);
        if let Some(back) = self.back.take().filter(|b| b.pages > 0)
            && let Some(mut s) = self.storage()
        {
            s.process.log(format_args!("{back}"));
        }
        written?;
        self.with(|s| s.commit(ids))
    }

    /// Closes an object, with its changes kept in the store.
    pub fn close(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        if !self.with(|s| s.can_close(id, manager))? {
            return Ok(());
        }
        self.hear();
        self.write_back(&id)?;
        self.with(|s| s.close(id))
    }

    /// Makes an object so many octets long.
    pub fn resize(&mut self, id: ObjectId, manager: u32, size: u64) -> Result<(), Refused> {
        self.change(id, |s| s.resize(id, manager, size))
    }

    /// Deletes an object, and closes it.
    pub fn delete(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        self.change(id, |s| s.delete(id, manager))
    }

    /// Drops every change of an object since its last commit, and closes it.
    pub fn revert(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        self.change(id, |s| s.revert(id, manager))
    }

    /// Gives an object an attribute.
    pub fn set_attribute(
        &mut self,
        id: ObjectId,
        manager: u32,
        attribute: u32,
        value: &[u8],
    ) -> Result<(), Refused> {
        self.change(id, |s| s.set_attribute(id, manager, attribute, value))
    }

    /// Takes an attribute from an object.
    pub fn remove_attribute(
        &mut self,
        id: ObjectId,
        manager: u32,
        attribute: u32,
    ) -> Result<(), Refused> {
        self.change(id, |s| s.remove_attribute(id, manager, attribute))
    }

    /// What to do now.
    pub fn step(&mut self) -> Step {
        self.listen(self.now());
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

    /// A receive ended with the bell: the memory server has asked, and the
    /// next step looks for what, or a call that ran meanwhile has already.
    pub fn rung(&mut self) {
        self.clock.message();
    }

    /// Does a piece of background work. Gives the answer that the memory
    /// server got, if this was the last of what it asked for.
    pub fn work(&mut self, piece: Piece) -> Option<Done> {
        drop(self.turn()?);
        self.write_ahead(piece == Piece::Checkpoint);
        let mut s = self.storage()?;
        let done = match piece {
            Piece::Evict => {
                drop(s);
                let done = self.sweep();
                self.clock.did();
                self.settle();
                return done;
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

    /// The longest time so far in which the server didn't look whether the
    /// memory server asks for pages, in milliseconds. The time in which it
    /// waits for messages isn't one, since the bell ends that.
    pub fn deaf(&self) -> Ms {
        self.deaf
    }

    /// Tells the clock what the turn did to the volume.
    fn settle(&mut self) {
        let Some(mut s) = self.storage() else {
            return;
        };
        let now = s.process.now_ms();
        if let Some(took) = s.took(now) {
            self.longest = self.longest.max(took);
            self.deaf = self.deaf.max(now.saturating_sub(self.looked));
        }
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

impl fmt::Display for Back {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { pages, first } = self;
        write!(
            f,
            "{pages} pages went back during a commit, the first after {first} ms"
        )
    }
}

const _: () = assert!(BLOCK_SIZE as u64 == PAGE);
