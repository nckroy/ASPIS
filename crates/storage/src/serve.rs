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
//! are free before that. What isn't cut is the store's own commit and a step
//! of an eviction. All else that can be long is done in pieces before the
//! change that would do it at once:
//!
//! - what the last commit left over, of the object, or of all if the change
//!   needs their space;
//! - the pages that a shrink or a revert drops ([`DROPS`]);
//! - the writing of the store's tree, when its memory is full.
//!
//! A change that finds no time for the first of these is
//! [`Refused::Unfinished`], and the next try goes on. A shrink or a revert
//! that has begun goes on to its end, since nobody may see half of one.
//!
//! **While memory is short, a commit leaves nothing over** if it has the time.
//! Until that work is done, no page of the object that is written again can
//! leave the memory. So a commit does it before its answer if the memory
//! server has asked for anything since the last one.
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

use aspis_interfaces::aspis::store::v1 as store;
use aspis_object_id::{ObjectId, Uuid};
use aspis_pager::{
    clock::{Ms, Phase, Wanted},
    registry::{Done, Key, Registry},
};
use aspis_store::{
    BLOCK_SIZE, Error, MAX_PROMOTING, format::log::MAX_SET, format::record::MAX_ATTRIBUTE,
};

use crate::{
    clock::{Clock, Next, Piece, WORK, Wants},
    ear::Asked,
    open::{MANAGERS, Open, ROWS},
    pager::{Cached, Machine, PAGE, Pager, Storage, Undone},
    start::{Process, Seed, rewrite_seed},
    wire::Managers,
};

/// How many nodes of its tree the store writes between two looks for the
/// memory server.
const NODES: usize = 16;
/// The most of such pieces in a row. The program keeps 192 nodes.
const MOST_AHEAD: u32 = 16;

/// How many pages a shrink or a revert drops between two looks. In the tests'
/// model that takes 14 calls of the disk.
pub const DROPS: u64 = 256;
/// The pages that a change may need beside those that it adds, for a header or
/// an attribute.
const BESIDE: u64 = 16;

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
    /// Every row is taken or kept for others, or the manager has its share.
    TooManyOpen,
    /// The object is open, so its pages are in its memory object.
    ObjectIsOpen,
    /// The object has no such page.
    PastEnd,
    /// The page, or what of the store's tree leads to it, isn't what was
    /// written. Nothing changed.
    Damaged,
    /// The time was over before everything was written back, or before what an
    /// earlier commit left over was done. The next try goes on.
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

/// How many objects a search looks at in one call, whosever they are
/// ([`Server::objects`]).
pub const MOST_LOOKED_AT: usize = 256;
/// How long it goes on, at the most, but for the object under way.
pub const SEARCH_MS: Ms = 1_000;
/// The most IDs that it gives.
pub const MOST_LISTED: usize = store::consts::MAX_LISTED as usize;

/// What a part of a search found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Listed {
    ids: [ObjectId; MOST_LISTED],
    count: usize,
    /// The last object that it looked at, for the next part. It may be another
    /// manager's, so no client is told.
    last: Option<ObjectId>,
    /// Whether the search is over.
    pub done: bool,
    /// Whether it ends at a node of the store's tree that is damaged. What
    /// comes after that isn't known.
    pub missing: bool,
}

impl Listed {
    /// The manager's objects among those that it looked at.
    pub fn ids(&self) -> &[ObjectId] {
        self.ids.get(..self.count).unwrap_or(&[])
    }

    /// Where the next part goes on.
    pub fn last(&self) -> Option<ObjectId> {
        self.last
    }
}

/// What a search meets next.
enum Met {
    /// This object, and whether it is the manager's.
    Object(ObjectId, bool),
    /// There is no more.
    End,
    /// What leads to the next object isn't what was written.
    Damaged,
}

/// A page that was read for a client ([`Server::read_page`]). It is in the
/// storage's own buffer, so the storage is borrowed for as long as this is
/// there.
pub struct PageRead<'c, 'm, M: Machine> {
    storage: RefMut<'c, Storage<'m, M>>,
    /// The object's size in octets.
    pub size: u64,
}

impl<M: Machine> PageRead<'_, '_, M> {
    /// The page's octets, less the zeros at its end.
    pub fn data(&self) -> &[u8] {
        let page = &self.storage.page.0;
        let end = page.iter().rposition(|o| *o != 0).map_or(0, |at| at + 1);
        page.get(..end).unwrap_or(&[])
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
    /// its next change would have to finish first. False: there is no more.
    fn promote(&mut self, id: ObjectId) -> Result<bool, Refused> {
        if !self.takes_changes() {
            return Ok(false);
        }
        let late = self.is_late();
        let budget = if late { 0 } else { WORK };
        let more = self.changing().work_on(id, budget);
        let more = more.map_err(|e| self.refused(e))?;
        if more && late {
            return Err(Refused::Unfinished);
        }
        Ok(more)
    }

    /// The same for whichever object is the oldest, if something waits for
    /// that. False: it doesn't, or there is no more.
    fn make_way(&mut self, waits: bool) -> Result<bool, Refused> {
        if !waits || self.store.info().promoting == 0 || !self.takes_changes() {
            return Ok(false);
        }
        if self.is_late() {
            return Err(Refused::Unfinished);
        }
        let more = self.changing().work(WORK);
        more.map_err(|e| self.refused(e))
    }

    /// Whether a commit of so many objects would find too many that wait.
    fn is_crowded(&self, count: usize) -> bool {
        self.store.info().promoting + count > MAX_PROMOTING
    }

    /// Whether a change that adds so many pages would find no room. Committed
    /// objects may reserve more than they will once their work is done.
    fn is_narrow(&self, pages: u64) -> bool {
        self.store.info().available < pages.saturating_add(BESIDE)
    }

    /// Makes an object shorter by at most [`DROPS`] pages, on its way to
    /// `size`. False: the rest is no more than that. Only the first can come
    /// too late.
    fn shorten(
        &mut self,
        id: ObjectId,
        manager: u32,
        size: u64,
        is_first: bool,
    ) -> Result<bool, Refused> {
        let pages = self.size_of(id, manager)?.div_ceil(PAGE);
        let next = pages.saturating_sub(DROPS) * PAGE;
        if next <= size {
            return Ok(false);
        }
        self.online()?;
        if is_first && self.is_late() {
            return Err(Refused::Unfinished);
        }
        let shortened = self.changing().resize(id, next);
        shortened.map_err(|e| self.refused(e))?;
        Ok(true)
    }

    /// Takes what is past an object's end out of memory, after a shrink that
    /// went only part of the way.
    fn drop_past(&mut self, id: ObjectId, manager: u32) {
        if let Some(row) = self.table.find(&id)
            && let Ok(size) = self.size_of(id, manager)
        {
            self.drop_tail(row, size);
        }
    }

    /// Drops some of what a revert would drop, and says whether it dropped
    /// any. If it did, the revert has to follow.
    fn revert_some(&mut self, id: ObjectId) -> Result<bool, Refused> {
        self.online()?;
        let some = self.changing().revert_some(id, DROPS);
        some.map_err(|e| self.refused(e))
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

    fn page_refused(&self, e: Error) -> Refused {
        match e {
            Error::PastEnd => Refused::PastEnd,
            Error::Checksum | Error::Corrupt => Refused::Damaged,
            e => self.refused(e),
        }
    }

    /// The size of an object that isn't open and has this page. An open
    /// object's pages are in its memory object, and a second copy could be
    /// older or newer.
    fn closed_with(&mut self, id: ObjectId, manager: u32, page: u64) -> Result<u64, Refused> {
        let stat = self.store.stat(id, manager);
        let size = stat.map_err(|e| self.page_refused(e))?.size;
        if self.table.find(&id).is_some() {
            return Err(Refused::ObjectIsOpen);
        }
        let has = page < size.div_ceil(PAGE);
        has.then_some(size).ok_or(Refused::PastEnd)
    }

    /// Reads a page of an object that isn't open into the storage's buffer.
    /// Gives the object's size.
    fn read_page(&mut self, id: ObjectId, manager: u32, page: u64) -> Result<u64, Refused> {
        let size = self.closed_with(id, manager, page)?;
        let read = self.store.read_page(id, page, self.page);
        read.map_err(|e| self.page_refused(e))?;
        Ok(size)
    }

    /// Writes a page of such an object: these octets, and zeros after them.
    fn write_page(&mut self, id: ObjectId, page: u64, data: &[u8]) -> Result<(), Refused> {
        self.online()?;
        self.page.clear();
        let to = self.page.0.get_mut(..data.len()).ok_or(Refused::System)?;
        to.copy_from_slice(data);
        self.changed = true;
        let written = self.store.write_page(id, page, self.page);
        written.map_err(|e| match self.page_refused(e) {
            // Some of the change may be there.
            Refused::Damaged if self.has_failed() => Refused::Failed,
            r => r,
        })
    }

    /// Looks at one object, the first after `after`, and says whether it is
    /// the manager's, as [`Storage::owns`] does. Damage is no error here: a
    /// device that fails may work again, and what is damaged stays so.
    fn next_owned(&mut self, after: Option<ObjectId>, manager: u32) -> Result<Met, Refused> {
        match self.store.next_owner(after) {
            Ok(Some((id, owner))) => Ok(Met::Object(id, owner == Some(manager))),
            Ok(None) => Ok(Met::End),
            Err(Error::Checksum | Error::Corrupt) => Ok(Met::Damaged),
            Err(e) => Err(self.refused(e)),
        }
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
        self.clear_staging();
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
    /// What the memory server asked last, and what came of it.
    round: Round,
    /// Whether it asked since the last commit.
    pressed: bool,
    /// Whether the last message was one of the genesis slot's
    /// ([`Server::forget_staged`]).
    pub(crate) had_piece: bool,
}

/// A request to evict, over as many sweeps as it takes.
#[derive(Clone, Copy, Debug)]
struct Round {
    wanted: Wanted,
    /// The pages that the sweeps before this one evicted.
    evicted: u32,
    /// Whether this one passed over pages of an object whose commit left work
    /// ([`Storage::passed`]).
    passed: bool,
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
            round: Round {
                wanted: Wanted {
                    pages: 0,
                    phase: Phase::Clean,
                    until: 0,
                },
                evicted: 0,
                passed: false,
            },
            pressed: false,
            had_piece: false,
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

    /// The roles of the grants that there are now, which are the managers that
    /// may call. The program says so after each message, since the call runtime
    /// makes and ends grants without the server. See [`Table::room`].
    ///
    /// [`Table::room`]: crate::open::Table::room
    pub fn grants(&mut self, roles: &[Option<u32>; MANAGERS]) {
        if let Some(mut s) = self.storage() {
            s.table.managers(roles);
        }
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
        if self.registry.begin(key, ask, wanted) {
            self.pressed = true;
            self.round = Round {
                wanted,
                evicted: 0,
                passed: false,
            };
        }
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
    ///
    /// A sweep that passed over pages, since a commit left work, did some of
    /// that work. So another one follows until there are enough pages, or no
    /// more time.
    fn sweep(&mut self) -> Option<Done> {
        let before = self.registry.evicted(self.key).unwrap_or(0);
        let storage = self.storage;
        let now = || {
            let s = storage.try_borrow_mut();
            s.map_or(Ms::MAX, |mut s| s.process.now_ms())
        };
        self.storage()?.passed = false;
        let done = self.registry.step(now).map(|(_, done)| done);
        self.round.passed |= self.storage()?.passed;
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
        let done = done.and_then(|done| self.goes_on(done, now()));
        if let (Some(done), Some(lender)) = (done, &mut self.lender) {
            lender.done(done);
        }
        done
    }

    /// A sweep is over. Begins the next one if the request needs one, and
    /// gives the answer if it doesn't.
    fn goes_on(&mut self, done: Done, now: Ms) -> Option<Done> {
        let round = &mut self.round;
        round.evicted = round.evicted.saturating_add(done.evicted);
        let evicted = round.evicted;
        let pages = round.wanted.pages.saturating_sub(evicted);
        let passed = core::mem::take(&mut round.passed);
        if !passed || pages == 0 || now >= round.wanted.until {
            return Some(Done { evicted, ..done });
        }
        let rest = Wanted {
            pages,
            ..round.wanted
        };
        self.registry.begin(self.key, done.ask, rest);
        None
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

    /// Has the work that commits left over done in pieces, whosever it is,
    /// until a change can add so many pages, or there is no more.
    fn make_room(&mut self, pages: u64) -> Result<(), Refused> {
        while self.with(|s| s.make_way(s.is_narrow(pages)))? {
            self.hear();
        }
        Ok(())
    }

    /// Changes this object of the manager's with `f`, which adds at most so
    /// many pages, and hears the memory server before and after that.
    fn change<R>(
        &mut self,
        id: ObjectId,
        manager: u32,
        pages: u64,
        f: impl FnOnce(&mut Self) -> Result<R, Refused>,
    ) -> Result<R, Refused> {
        // Whose it is comes first, and only then how much it has to do.
        self.with(|s| s.size_of(id, manager))?;
        self.promote(id)?;
        self.make_room(pages)?;
        let r = f(self);
        self.hear();
        r
    }

    /// Writes back every dirty page of an object, if it is open, in parts,
    /// and hears the memory server between them. It doesn't after the last,
    /// so that a close can end the memory at once: what a client writes
    /// between the last part and that end is lost.
    fn write_back(&mut self, id: &ObjectId) -> Result<(), Refused> {
        let back = self.with(|s| match s.table.find(id) {
            Some(row) => Ok(s.write_back(row)?),
            None => Ok(None),
        })?;
        let Some(mut back) = back else {
            return Ok(());
        };
        while !self.with(|s| Ok(s.write_part(&mut back)?))? {
            self.hear();
        }
        Ok(())
    }

    /// All of a commit that comes before the store's own, in parts.
    fn write_back_all(&mut self, ids: &[ObjectId]) -> Result<(), Refused> {
        self.hear();
        for id in ids {
            self.write_back(id)?;
            self.hear();
        }
        while self.with(|s| s.make_way(s.is_crowded(ids.len())))? {
            self.hear();
        }
        // The store may make a checkpoint first.
        if self.with(|s| Ok(s.store.wants_checkpoint()))? {
            self.write_ahead(true);
        }
        Ok(())
    }

    /// The commit of these objects is done, whatever comes of this. If memory
    /// is short, does what it left over (module docs).
    fn leave_nothing(&mut self, ids: &[ObjectId]) {
        if !core::mem::take(&mut self.pressed) {
            return;
        }
        for &id in ids {
            // An error, too little time among them, leaves it as it is.
            while self.with(|s| s.promote(id)) == Ok(true) {
                self.hear();
            }
        }
    }

    /// Makes an object of zeros and opens it, to grow to `maximum` octets.
    pub fn create(
        &mut self,
        id: ObjectId,
        manager: u32,
        size: u64,
        maximum: u64,
    ) -> Result<Opened, Refused> {
        self.hear();
        // An ID is free once a deletion is committed, which may have left
        // work. One that isn't free has none that matters here.
        let free = |s: &mut Storage<'m, M>| s.store.owner(id).map_err(|e| s.refused(e));
        if self.with(free)?.is_none() {
            self.promote(id)?;
            // One that is too large is refused for that.
            let size = if size > LARGEST { 0 } else { size };
            self.make_room(size.div_ceil(PAGE))?;
        }
        let r = self.with(|s| s.create(id, manager, size, maximum));
        self.hear();
        r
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

    /// Searches for the manager's objects among those after `after`, or among
    /// all, in the order of their IDs: every one that a commit or a revert
    /// takes. It ends with [`MOST_LISTED`] of them, after [`MOST_LOOKED_AT`]
    /// objects or after [`SEARCH_MS`], and looks at one at least. So the search
    /// always goes on, whosever the objects are and however slow the disk is.
    ///
    /// **At a damaged node of the store's tree the search is over,** and says
    /// that something is missing. So a manager has all of its objects that come
    /// before that, and knows that there may be others.
    ///
    /// It also ends where the device fails, if it has passed an object by then.
    /// The next call fails there at once, or goes on once the device works.
    ///
    /// The memory server is looked for between two objects. What it asks for is
    /// done after this call, which is soon enough.
    pub fn objects(&mut self, manager: u32, after: Option<ObjectId>) -> Result<Listed, Refused> {
        let mut found = Listed {
            ids: [ObjectId::from_octets([0; 32]); MOST_LISTED],
            count: 0,
            last: after,
            done: false,
            missing: false,
        };
        let from = self.now();
        for _ in 0..MOST_LOOKED_AT {
            let (id, is_its) = match self.with(|s| s.next_owned(found.last, manager)) {
                Ok(Met::Object(id, is_its)) => (id, is_its),
                Ok(end @ (Met::End | Met::Damaged)) => {
                    found.done = true;
                    found.missing = matches!(end, Met::Damaged);
                    break;
                }
                Err(_) if found.last != after => break,
                Err(e) => return Err(e),
            };
            found.last = Some(id);
            if is_its && let Some(place) = found.ids.get_mut(found.count) {
                *place = id;
                found.count += 1;
            }
            self.look();
            if found.count == MOST_LISTED || self.now().saturating_sub(from) >= SEARCH_MS {
                break;
            }
        }
        Ok(found)
    }

    /// Reads a page of an object that isn't open. A volume that has stopped
    /// still gives it.
    pub fn read_page(
        &mut self,
        id: ObjectId,
        manager: u32,
        page: u64,
    ) -> Result<PageRead<'c, 'm, M>, Refused> {
        let mut storage = self.storage().ok_or(Refused::System)?;
        let size = storage.read_page(id, manager, page)?;
        Ok(PageRead { storage, size })
    }

    /// Writes a page of an object that isn't open: these octets, of which there
    /// are at most a page's, and zeros after them. It is a change like any
    /// other, which a commit makes durable and a revert drops.
    pub fn write_page(
        &mut self,
        id: ObjectId,
        manager: u32,
        page: u64,
        data: &[u8],
    ) -> Result<(), Refused> {
        // Before any work is done for it. Nothing opens an object meanwhile.
        self.with(|s| s.closed_with(id, manager, page))?;
        self.change(id, manager, 0, |s| s.with(|s| s.write_page(id, page, data)))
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
        self.with(|s| s.commit(ids))?;
        self.leave_nothing(ids);
        Ok(())
    }

    /// Closes an object, with its changes kept in the store, but for what a
    /// client still writes meanwhile.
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
        let old = self.with(|s| s.size_of(id, manager))?;
        let more = size.div_ceil(PAGE).saturating_sub(old.div_ceil(PAGE));
        let more = if size > LARGEST { 0 } else { more };
        self.change(id, manager, more, |s| {
            let mut shorter = false;
            let r = loop {
                match s.with(|s| s.shorten(id, manager, size, !shorter)) {
                    Ok(true) => shorter = true,
                    Ok(false) => break s.with(|s| s.resize(id, manager, size)),
                    Err(e) => break Err(e),
                }
                s.hear();
            };
            if r.is_err() && shorter {
                s.with(|s| {
                    s.drop_past(id, manager);
                    // It wasn't offline before this call.
                    s.kept()
                })?;
            }
            r
        })
    }

    /// Deletes an object, and closes it.
    pub fn delete(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        self.change(id, manager, 0, |s| s.with(|s| s.delete(id, manager)))
    }

    /// Drops every change of an object since its last commit, and closes it.
    pub fn revert(&mut self, id: ObjectId, manager: u32) -> Result<(), Refused> {
        self.with(|s| s.owns(id, manager))?;
        self.hear();
        // What a commit left over stays: a revert doesn't touch it.
        let mut begun = false;
        let r = loop {
            match self.with(|s| s.revert_some(id)) {
                Ok(true) => begun = true,
                Ok(false) => break self.with(|s| s.revert(id, manager)),
                Err(e) => break Err(e),
            }
            self.hear();
        };
        let r = match r {
            Err(_) if begun => self.with(|s| {
                s.stop();
                Err(Refused::Failed)
            }),
            r => r,
        };
        self.hear();
        r
    }

    /// Gives an object an attribute.
    pub fn set_attribute(
        &mut self,
        id: ObjectId,
        manager: u32,
        attribute: u32,
        value: &[u8],
    ) -> Result<(), Refused> {
        self.change(id, manager, 0, |s| {
            s.with(|s| s.set_attribute(id, manager, attribute, value))
        })
    }

    /// Takes an attribute from an object.
    pub fn remove_attribute(
        &mut self,
        id: ObjectId,
        manager: u32,
        attribute: u32,
    ) -> Result<(), Refused> {
        self.change(id, manager, 0, |s| {
            s.with(|s| s.remove_attribute(id, manager, attribute))
        })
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
                self.clock.swept();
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
