// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pages of open objects: how they come from the volume, how they get
//! back to it, and how they leave the memory again (ADR 0077, rules 7 and
//! 8).
//!
//! **A request brings one page,** the one that faulted. The kernel suggests
//! more, but only that one is pending, and Supply leaves out every other.
//!
//! **Writing back** goes in parts of at most [`PART`] dirty pages, each in
//! this order: ask which are dirty, make those clean, map them, and copy and
//! write one page after another. A page that a client writes after the
//! clean is dirty again, so nothing is lost. The store gets a copy that
//! nobody changes, never the page itself. Between two parts nothing is
//! borrowed and nothing is half done, so pages may leave the memory there
//! ([`Server::commit`](crate::serve::Server::commit)).
//!
//! **After a clean, only the write knows of the change.** The kernel takes
//! the page for clean from then on. If the write fails, an eviction would
//! lose the change, and a commit would leave it out and say that all is
//! well. So whatever fails between the two stops the volume here
//! ([`Storage::is_stopped`]), even where the store itself would go on. All
//! that can fail without harm comes before the clean.
//!
//! **An eviction passes over what can't be written yet.** A page of an object
//! whose last commit left work ([`WORK`]) can only be written once that is
//! done, which takes seconds after a large one. A step of the sweep does one
//! piece of it and goes on to other pages, and the sweep begins again until
//! the pages are there or the time is over
//! ([`Server::work`](crate::serve::Server::work)).
//!
//! **A volume that has stopped evicts nothing:** a page in memory may be the
//! only copy. It still supplies pages.

use core::cell::RefCell;

use aspis_interfaces::aspis::page_error::v1::errors::{Error as Key, detail};
use aspis_object_id::ObjectId;
use aspis_pager::clock::{Object, Pages};
use aspis_store::{BLOCK_SIZE, Block, Error, Source, Store};
use idl_rt::view::Unknown;

use crate::{
    calls::{LONGEST_TURN_MS, OPERATION_MS},
    clock::WORK,
    disk::{HasSerial, Line},
    genesis::Slot,
    open::{Open, Slots, Table},
    start::{Process, Random},
};

/// The most pages that are looked at in one go, and that one step of an
/// eviction writes back.
pub const GROUP: u32 = 64;
/// The most dirty pages of one part of a write-back. The server listens for
/// the memory server only between two parts: 0.3 s on a developer's machine.
pub const PART: u32 = 16;
/// How long after a turn began it still begins to write a part back.
pub const WRITE_BACK_MS: u64 = 20_000;
/// What a turn has besides: the part under way, a step of an eviction after
/// it, and the store's own part.
const REST_MS: u64 = 5_000;

const _: () = assert!(WRITE_BACK_MS + OPERATION_MS + REST_MS <= LONGEST_TURN_MS);

/// A page's octets.
pub(crate) const PAGE: u64 = BLOCK_SIZE as u64;

/// The kernel's calls on the memory objects of rows. Pages are counted from
/// the object's start.
pub trait Pager {
    /// Makes a memory object of this many pages in the row's untyped memory,
    /// with its pager capability. Requests for its pages come to the
    /// server's endpoint with `Badge::kernel(badge)`. False: it can't, and
    /// both slots are empty.
    fn make(&mut self, slots: &Slots, pages: u64, badge: u64) -> bool;

    /// Makes the capability only to read. False: it can't.
    fn make_read_only(&mut self, slots: &Slots) -> bool;

    /// Supplies a page. Nothing happens to one that isn't pending.
    fn supply(&mut self, slots: &Slots, page: u64, from: &Block);

    /// Says with an error's key that there will be no such page. Nothing
    /// happens to one that isn't pending.
    fn fail(&mut self, slots: &Slots, page: u64, key: &[u8; 36]);

    /// Which of at most [`GROUP`] pages are dirty, accessed and resident.
    /// With `clear` the accessed ones no longer are. None: it can't say.
    fn query(&mut self, slots: &Slots, first: u64, count: u32, clear: bool) -> Option<Pages>;

    /// Makes pages clean, so that the next write to one makes it dirty.
    /// False: perhaps not all of them.
    fn clean(&mut self, slots: &Slots, first: u64, count: u64) -> bool;

    /// Takes the clean pages out of memory that aren't pinned. False: it
    /// didn't finish.
    fn evict(&mut self, slots: &Slots, first: u64, count: u64) -> bool;

    /// How many pages are resident. None: it can't say.
    fn resident(&mut self, slots: &Slots) -> Option<u64>;

    /// Ends the memory object, with every capability to it and every
    /// mapping, and empties the slots but for the untyped memory's.
    fn destroy(&mut self, slots: &Slots);
}

/// The server's own sight of the pages. It never waits for a pager, which
/// would be the server itself.
pub trait Window {
    /// Maps at most [`GROUP`] pages, to read. False: it can't.
    fn look(&mut self, slots: &Slots, first: u64, count: u32) -> bool;

    /// Copies one of the pages that are mapped, the `at`th. False: it
    /// isn't there.
    fn copy(&mut self, at: u32, into: &mut Block) -> bool;

    /// Ends the mapping.
    fn end(&mut self);

    /// Makes a resident page zero from this octet on, as a write does.
    /// False: it can't.
    fn zero(&mut self, slots: &Slots, page: u64, from: usize) -> bool;
}

/// What the program has for the server.
pub trait Machine {
    /// The disk under the volume.
    type Device: HasSerial;
    /// Where the volume's numbers come from.
    type Source: Source;
    /// The kernel's calls.
    type Memory: Pager + Window;
    /// The clock and the log.
    type Process: Process;
    /// Where the seed for the next start comes from.
    type Random: Random;
}

/// Why pages aren't written back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Undone {
    /// The time was over. Those that were are safe in the store.
    Unfinished,
    /// Something failed.
    Failed,
}

/// The volume, its open objects and their pages. [`Server`] has it.
///
/// [`Server`]: crate::serve::Server
pub struct Storage<'m, M: Machine> {
    pub(crate) store: Store<'m, M::Device, M::Source>,
    pub(crate) memory: M::Memory,
    pub(crate) table: Table,
    pub(crate) process: M::Process,
    pub(crate) random: M::Random,
    line: &'m Line,
    /// A page on its way.
    pub(crate) page: &'m mut Block,
    /// When this turn began.
    began: u64,
    /// Whether nobody has asked yet how long it took ([`Storage::took`]).
    timed: bool,
    stopped: bool,
    /// Whether the process was asked to finish ([`Storage::finish`]).
    pub(crate) finishing: bool,
    /// Whether it did.
    pub(crate) finished: bool,
    /// Whether the store may have changed in this turn.
    pub(crate) changed: bool,
    /// How often dirty pages were written back.
    pub(crate) writes: u64,
    /// When pages were let go first since the memory server asked last.
    pub(crate) let_go: Option<u64>,
    /// Whether the step of the sweep under way did a piece of what a commit
    /// left over, and so passed over pages (module docs).
    pub(crate) passed: bool,
    /// What the genesis slot's changes need, if the slot is served
    /// ([`Storage::with_slot`]).
    pub(crate) slot: Option<Slot<'m>>,
}

/// How far the write-back of an object has come.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Back {
    row: usize,
    /// The next page, and where to end.
    first: u64,
    end: u64,
    /// How many of the pages from there on are resident, at the most. An
    /// object may be long, and have few pages in memory.
    left: u64,
}

impl<'m, M: Machine> Storage<'m, M> {
    /// Over a volume that is mounted, whose disk has this line. `page` is
    /// memory for one page.
    pub fn new(
        store: Store<'m, M::Device, M::Source>,
        line: &'m Line,
        page: &'m mut Block,
        table: Table,
        memory: M::Memory,
        process: M::Process,
        random: M::Random,
    ) -> Self {
        Self {
            store,
            memory,
            table,
            process,
            random,
            line,
            page,
            began: 0,
            timed: false,
            stopped: false,
            finishing: false,
            finished: false,
            changed: false,
            writes: 0,
            let_go: None,
            passed: false,
            slot: None,
        }
    }

    /// Whether a change of a page was lost on its way to the store, or a
    /// revert was given up halfway. From then on nothing is changed or
    /// evicted (module docs).
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Whether the volume has failed: a change was lost, or the store is
    /// offline.
    pub fn has_failed(&self) -> bool {
        self.stopped || self.store.info().offline
    }

    /// Whether the volume takes changes. It takes none once it has failed,
    /// nor once the process was asked to finish.
    pub fn takes_changes(&self) -> bool {
        !self.finishing && !self.has_failed()
    }

    /// The volume.
    pub fn store(&mut self) -> &mut Store<'m, M::Device, M::Source> {
        &mut self.store
    }

    /// The kernel's calls.
    pub fn memory(&mut self) -> &mut M::Memory {
        &mut self.memory
    }

    /// The open objects.
    pub fn table(&self) -> &Table {
        &self.table
    }

    /// Gives up everything, and gives the volume back as it is.
    pub fn into_store(self) -> Store<'m, M::Device, M::Source> {
        self.store
    }

    /// A turn begins: the disk may be waited for once more, and pages may be
    /// written back for [`WRITE_BACK_MS`].
    pub(crate) fn begin(&mut self) {
        self.line.turn();
        self.began = self.process.now_ms();
        self.timed = true;
    }

    /// How long the turn took that ends at `now`. None if none began since
    /// the last question.
    pub(crate) fn took(&mut self, now: u64) -> Option<u64> {
        let timed = core::mem::take(&mut self.timed);
        timed.then(|| now.saturating_sub(self.began))
    }

    pub(crate) fn is_late(&mut self) -> bool {
        self.process.now_ms().saturating_sub(self.began) >= WRITE_BACK_MS
    }

    /// Nobody may commit anything from now on: an object is in a state that
    /// it never had.
    pub(crate) fn stop(&mut self) {
        self.stopped = true;
    }

    /// The store, for a change.
    pub(crate) fn changing(&mut self) -> &mut Store<'m, M::Device, M::Source> {
        self.changed = true;
        &mut self.store
    }

    /// Answers a request for the page at this offset of an object, which
    /// came with this value on its badge.
    pub(crate) fn supply(&mut self, badge: u64, offset: u64) {
        // An object that was closed since: whoever waited knows already.
        let Some(row) = self.table.named(badge) else {
            return;
        };
        let Some((&Open { id, pages, .. }, &slots)) = self.table.get(row) else {
            return;
        };
        let page = offset / PAGE;
        if !offset.is_multiple_of(PAGE) || page >= pages {
            let said = format_args!("a request for a page at {offset}, where there is none");
            self.process.log(said);
            return;
        }
        match self.store.read_page(id, page, self.page) {
            Ok(()) => {
                self.memory.supply(&slots, page, self.page);
                if let Some(open) = self.table.get_mut(row) {
                    open.reach = open.reach.max(page + 1);
                }
            }
            Err(e) => {
                let key = self.why(id, page, e);
                self.memory.fail(&slots, page, &octets(&key));
            }
        }
    }

    /// Whether a page of a manager's object can be supplied now, and if not,
    /// why. An ID is free once a deletion is committed, so another manager
    /// may have an object with it. This one's is deleted all the same.
    pub(crate) fn check(
        &mut self,
        id: ObjectId,
        manager: u32,
        page: u64,
    ) -> Result<(), Key<'static>> {
        let checked = match self.store.owner(id) {
            Ok(Some(owner)) if owner == manager => self.store.check_page(id, page),
            Ok(_) => Err(Error::NoSuchObject),
            Err(e) => Err(e),
        };
        checked.map_err(|e| self.why(id, page, e))
    }

    /// What `aspis.page_error/1` calls the store's error at a page.
    fn why(&mut self, id: ObjectId, page: u64, e: Error) -> Key<'static> {
        let unknown_ = Unknown::default();
        let (offset, length) = (page.saturating_mul(PAGE), PAGE);
        match e {
            Error::NoSuchObject => Key::ObjectDeleted(detail::ObjectDeleted { unknown_ }),
            Error::PastEnd => Key::PastEnd(detail::PastEnd {
                size: self.size(id).unwrap_or(0),
                unknown_,
            }),
            // The driver didn't answer, so this says nothing of the medium.
            Error::Media | Error::Offline if !self.line.is_reachable() => {
                Key::VolumeOffline(detail::VolumeOffline { unknown_ })
            }
            Error::Media | Error::Offline => Key::MediaError(detail::MediaError {
                offset,
                length,
                unknown_,
            }),
            // The page, or a block of the tree that leads to it.
            _ => Key::ChecksumMismatch(detail::ChecksumMismatch {
                offset,
                length,
                unknown_,
            }),
        }
    }

    fn size(&mut self, id: ObjectId) -> Result<u64, Error> {
        let owner = self.store.owner(id)?.ok_or(Error::NoSuchObject)?;
        Ok(self.store.stat(id, owner)?.size)
    }

    /// Begins to write back every dirty page of a row's object, up to its
    /// size. [`Storage::write_part`] goes on. None: it isn't open.
    pub(crate) fn write_back(&mut self, row: usize) -> Result<Option<Back>, Undone> {
        let Some((open, slots)) = self.table.get(row) else {
            return Ok(None);
        };
        let (id, reach) = (open.id, open.reach);
        let left = self.memory.resident(slots).ok_or(Undone::Failed)?;
        let size = self.size(id).map_err(|_| Undone::Failed)?;
        Ok(Some(Back {
            row,
            first: 0,
            end: size.div_ceil(PAGE).min(reach),
            left,
        }))
    }

    /// Does the next part of a write-back, and says whether it was the last.
    /// A part is at most [`PART`] pages, or a piece of what the object's last
    /// commit left over, which has to be done before.
    ///
    /// Between two parts, pages may leave the memory, and none may come. One
    /// that left was written back, if it was dirty.
    pub(crate) fn write_part(&mut self, back: &mut Back) -> Result<bool, Undone> {
        if back.first >= back.end || back.left == 0 {
            return Ok(true);
        }
        if self.is_late() {
            return Err(Undone::Unfinished);
        }
        let first = back.first;
        let count = (back.end - first).min(GROUP.into()) as u32;
        let (_, slots) = self.table.get(back.row).ok_or(Undone::Failed)?;
        let is = self.memory.query(slots, first, count, false);
        let is = is.ok_or(Undone::Failed)?;
        let dirty = is.dirty & is.resident;
        let part = bits(dirty).take(PART as usize);
        let part = part.map(|at| 1 << at).sum::<u64>();
        // Up to the last page of the part, if more are dirty after it.
        let count = match dirty == part {
            true => count,
            false => u64::BITS - part.leading_zeros(),
        };
        if part != 0 && self.write_pages(back.row, (first, count), part)? {
            return Ok(false);
        }
        back.first += u64::from(count);
        let here = is.resident & lowest(count.into());
        back.left = back.left.saturating_sub(here.count_ones().into());
        Ok(back.first >= back.end || back.left == 0)
    }

    /// Writes back those of at most [`GROUP`] pages that are dirty, in one
    /// go, for an eviction. False: it did a piece of what the object's last
    /// commit left over instead, or another page of this step had that.
    fn write_group(&mut self, row: usize, first: u64, count: u32) -> Result<bool, Undone> {
        let (_, slots) = self.table.get(row).ok_or(Undone::Failed)?;
        let is = self.memory.query(slots, first, count, false);
        let is = is.ok_or(Undone::Failed)?;
        let dirty = is.dirty & is.resident;
        if dirty == 0 {
            return Ok(true);
        }
        if !self.passed {
            self.passed = self.write_pages(row, (first, count), dirty)?;
        }
        Ok(!self.passed)
    }

    /// Writes the pages in `dirty` back (module docs), of these at most
    /// [`GROUP`]. One past the object's end only becomes clean: nobody can
    /// use it, and its octets aren't kept.
    ///
    /// True: nothing was written yet. A change finishes what the last commit
    /// left over, which takes as long as that one was large. So a piece of
    /// that was done, before any page is made clean.
    fn write_pages(
        &mut self,
        row: usize,
        (first, count): (u64, u32),
        dirty: u64,
    ) -> Result<bool, Undone> {
        let Some((&Open { id, .. }, &slots)) = self.table.get(row) else {
            return Err(Undone::Failed);
        };
        if !self.takes_changes() {
            return Err(Undone::Failed);
        }
        let size = self.size(id).map_err(|_| Undone::Failed)?;
        let more = self.changing().work_on(id, WORK);
        if more.map_err(|_| Undone::Failed)? {
            return Ok(true);
        }
        self.writes += 1;
        let written = dirty & lowest(size.div_ceil(PAGE).saturating_sub(first));
        let done = self.clean_and_write(id, &slots, (first, count), dirty, written);
        if done.is_none() {
            self.stopped = true;
            return Err(Undone::Failed);
        }
        Ok(false)
    }

    /// Makes the pages in `dirty` clean and writes those in `written`. None:
    /// it didn't finish, so some change may be lost.
    fn clean_and_write(
        &mut self,
        id: ObjectId,
        slots: &Slots,
        (first, count): (u64, u32),
        dirty: u64,
        written: u64,
    ) -> Option<()> {
        // Exactly those: one that became dirty since the query isn't
        // written now, and has to stay dirty.
        for (at, run) in runs(dirty) {
            let at = first + u64::from(at);
            self.memory.clean(slots, at, run.into()).then_some(())?;
        }
        if written == 0 {
            return Some(());
        }
        self.memory.look(slots, first, count).then_some(())?;
        let mut done = Some(());
        for at in bits(written) {
            let copied = self.memory.copy(at, self.page);
            let write = |s: &mut Self| s.store.write_page(id, first + u64::from(at), s.page);
            if !copied || write(self).is_err() {
                done = None;
                break;
            }
        }
        self.memory.end();
        done
    }

    /// Makes the object zero in memory from `old` octets up to `new`, before
    /// it grows. A page there may hold what a client wrote past the size, or
    /// what a shrink left. One that isn't resident comes from the store
    /// later, as zeros.
    pub(crate) fn clear_growth(&mut self, row: usize, old: u64, new: u64) -> Option<()> {
        let (open, slots) = self.table.get(row)?;
        let cut = old / PAGE;
        let end = new.div_ceil(PAGE).min(open.reach);
        let mut first = cut;
        while first < end {
            let count = (end - first).min(GROUP.into()) as u32;
            let is = self.memory.query(slots, first, count, false)?;
            for at in bits(is.resident) {
                let page = first + u64::from(at);
                let from = if page == cut { old % PAGE } else { 0 };
                let done = self.memory.zero(slots, page, from as usize);
                done.then_some(())?;
            }
            first += u64::from(count);
        }
        Some(())
    }

    /// Takes the pages past the object's end out of memory, once, after it
    /// has shrunk. One that is pinned, or written meanwhile, may stay. It is
    /// never written back, and growth makes it zero.
    pub(crate) fn drop_tail(&mut self, row: usize, size: u64) {
        let Some((open, slots)) = self.table.get(row) else {
            return;
        };
        let first = size.div_ceil(PAGE);
        let count = open.pages.saturating_sub(first);
        if count == 0 {
            return;
        }
        let done = self.memory.clean(slots, first, count) && self.memory.evict(slots, first, count);
        if !done {
            let said = format_args!("pages past the end of an object stay in memory");
            self.process.log(said);
        }
        self.lower_reach(row, first);
    }

    /// Lowers a row's [`Open::reach`] to the end of its highest resident
    /// page, or to `least` if that is lower. Else a client could grow an
    /// object, touch its last page and shrink it, one object after another,
    /// and leave every sweep a long way to go for no space at all.
    fn lower_reach(&mut self, row: usize, least: u64) {
        let Some(&slots) = self.table.get(row).map(|(_, slots)| slots) else {
            return;
        };
        while let Some(open) = self.table.get_mut(row)
            && open.reach > least
        {
            let first = open.reach.saturating_sub(GROUP.into()).max(least);
            let count = (open.reach - first) as u32;
            let Some(is) = self.memory.query(&slots, first, count, false) else {
                return;
            };
            let end = u64::BITS - is.resident.leading_zeros();
            open.reach = first + u64::from(end);
            if end > 0 {
                return;
            }
        }
    }

    /// Ends a row's memory object, whatever is in it.
    pub(crate) fn destroy(&mut self, row: usize) {
        if let Some(slots) = self.table.free(row) {
            self.memory.destroy(&slots);
        }
    }
}

/// An error's key as the kernel's Fail has it.
fn octets(e: &Key<'_>) -> [u8; 36] {
    let key = e.key();
    let mut octets = [0; 36];
    let (interface, rest) = octets.split_at_mut(32);
    let (major, code) = rest.split_at_mut(2);
    interface.copy_from_slice(&key.interface);
    major.copy_from_slice(&key.major.to_be_bytes());
    code.copy_from_slice(&key.code.to_be_bytes());
    octets
}

/// The `n` lowest bits, or all.
fn lowest(n: u64) -> u64 {
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    1u64.checked_shl(n).map_or(u64::MAX, |bit| bit - 1)
}

/// The bits that are set, from the lowest on.
fn bits(of: u64) -> impl Iterator<Item = u32> {
    (0..GROUP).filter(move |at| of >> at & 1 != 0)
}

/// Where each run of set bits begins, and how long it is.
fn runs(mut of: u64) -> impl Iterator<Item = (u32, u32)> {
    core::iter::from_fn(move || {
        let at = of.trailing_zeros();
        let run = of.checked_shr(at)?.trailing_ones();
        of &= !lowest(u64::from(at + run));
        Some((at, run))
    })
}

/// A row, as `aspis-pager`'s sweep over the open objects has it. A row
/// without an object has no pages.
///
/// The sweep belongs to the server and not to what this borrows. Should it be
/// borrowed all the same, then nothing can be looked at now.
pub struct Cached<'c, 'm, M: Machine> {
    storage: &'c RefCell<Storage<'m, M>>,
    row: usize,
}

impl<'c, 'm, M: Machine> Cached<'c, 'm, M> {
    pub(crate) fn new(storage: &'c RefCell<Storage<'m, M>>, row: usize) -> Self {
        Self { storage, row }
    }
}

impl<M: Machine> Object for Cached<'_, '_, M> {
    /// As many as can be resident. A client can open a long object with
    /// nothing in it, and the sweep would have to pass all of that.
    fn pages(&self) -> u64 {
        let storage = self.storage.try_borrow();
        storage.map_or(0, |s| s.table.get(self.row).map_or(0, |(o, _)| o.reach))
    }

    fn query(&mut self, first: u64, count: u32, clear: bool) -> Option<Pages> {
        let mut s = self.storage.try_borrow_mut().ok()?;
        let s = &mut *s;
        let (_, slots) = s.table.get(self.row)?;
        if s.takes_changes() {
            return s.memory.query(slots, first, count, clear);
        }
        // Any page may be the only copy, so none is evicted, and the sweep
        // needn't look at more. What it asks after an eviction, without
        // clearing, it only counts with.
        let is = (!clear).then(|| s.memory.query(slots, first, count, false))??;
        Some(Pages {
            dirty: is.resident,
            ..is
        })
    }

    fn write_back(&mut self, first: u64, count: u32) -> bool {
        let storage = self.storage.try_borrow_mut();
        storage.is_ok_and(|mut s| s.write_group(self.row, first, count) == Ok(true))
    }

    fn evict(&mut self, first: u64, count: u32) {
        let Ok(mut s) = self.storage.try_borrow_mut() else {
            return;
        };
        let s = &mut *s;
        // The write-back of an earlier page may have stopped the volume.
        if s.takes_changes()
            && let Some((_, slots)) = s.table.get(self.row)
        {
            // What isn't evicted is counted by the query that follows.
            let _ = s.memory.evict(slots, first, count.into());
            let now = s.process.now_ms();
            s.let_go.get_or_insert(now);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use super::*;

    #[test]
    fn bits_and_their_runs() {
        for (of, want) in [
            (0, &[][..]),
            (1, &[(0, 1)]),
            (0b1011_0110, &[(1, 2), (4, 2), (7, 1)]),
            (1 << 63, &[(63, 1)]),
            (u64::MAX, &[(0, 64)]),
            (!1, &[(1, 63)]),
        ] {
            let all: Vec<_> = runs(of).take(65).collect();
            assert_eq!(all, want, "{of:#x}");
            let each = all.iter().flat_map(|&(at, run)| at..at + run);
            assert!(each.eq(bits(of)), "{of:#x}");
        }
        assert_eq!([lowest(0), lowest(3)], [0, 7]);
        assert_eq!([lowest(64), lowest(1 << 40)], [u64::MAX; 2]);
    }
}
