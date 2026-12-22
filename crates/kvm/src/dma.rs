// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Device objects and their DMA mappings (C20a; ADR 0075, rules 2 and 3;
//! kernel specification K86): what a device may reach by DMA, for how long,
//! and in what order that ends.
//!
//! **The object.** `2^bits` octets of RAM, made by retype and so zero:
//!
//! | Offset | Holds |
//! |---|---|
//! | 0x000 | 64 slots. Slot 0 is the deletion's park slot and stays empty; slot k, from 1, holds mapping k's copy of its memory object's capability, a [`Binding::Dma`] |
//! | 0x800 | the SMMU's context descriptor, 64 octets, the kernel's to write |
//! | 0x840 | the header |
//! | 0x1000 | 64 records of 64 octets, record k for slot k |
//! | 0x2000 | the level-0 table, then the pool of table pages |
//!
//! | Header word | Holds |
//! |---|---|
//! | 0 | the magic number |
//! | 1 | requester ID (0-31), stream ID (32-63) |
//! | 2 | flags (0-7: translated, stopped, a fault logged), bits (8-15) |
//! | 3 | the table pages in use, the level-0 table included |
//! | 4 | the faults since the last read, saturating |
//! | 5 | the last fault's address |
//! | 6 | the last fault's reason (0-15), a write (16) |
//! | 7 | the frame of the MSI doorbell mapped at [`DOORBELL_IO`], or 0 |
//!
//! | Record word | Holds |
//! |---|---|
//! | 0 | the first I/O address |
//! | 1 | its pages |
//! | 2 | the first page's offset in the object |
//! | 3 | state (0-7), the device may write (8) |
//! | 4 | the pages pinned and mapped, from the first |
//! | 5 | the status to report once an ending mapping has gone |
//!
//! A device behind no SMMU is *untranslated*: it keeps the same records and
//! pins, and has no tables. Its driver gets bus addresses, which the caller
//! gives through a function from a frame's address and length.
//!
//! **I/O addresses.** 48 bits, translated by the four levels a CPU's address
//! space has. Below [`IO_BASE`] is the kernel's, which maps one page there:
//! the MSI doorbell's, for a device that has asked for MSIs
//! ([`map_doorbell`]). It is no mapping of a driver's, takes no record, and
//! stays until the device ends. The rule holds for an untranslated device
//! too, so that a bad address fails on every platform.
//!
//! **A page is the object's own and pinned before the device reaches it,
//! and the device has stopped reaching it before it is unpinned.** The pin
//! ([`crate::index::pin`]) keeps Decommit and Clone from moving or freeing
//! the page. [`map`] makes the page the object's own, pins it and stores
//! its entry in one unit, under one hold of the kernel lock. An unbind step
//! ([`unbind_step`]) clears entries, has [`VmStore::dma_invalidate`]
//! invalidate them and wait until the device's earlier accesses have landed,
//! and only then unpins the pages.
//!
//! **A mapping's life.** Its slot holds the copy, a child of the capability
//! presented, so revoking the memory ends it. Its record is *filling* while
//! [`map`], a long operation, goes on, then *live*. Its slot's unbind makes
//! it *ending*, whatever deletes the slot, and takes pages from its end. When
//! none is left it is *ended*. The slot may then still hold a zombie, where
//! the copy was the memory object's last capability: a record is free only
//! once its slot is empty too ([`is_free`]).
//!
//! **Calls made again.** [`map`] finds a filling record with its own
//! arguments and object, and goes on with it. Where it fails, it writes the
//! status to the record and deletes the slot, and a call made again finishes
//! that before it reports the status. [`unmap`] deletes the slot, and a call
//! made again finds the record until the slot is empty. A `kcap` deletion
//! that is preempted always leaves its slot full, so neither can lose its
//! record between two calls; what another thread did meanwhile counts as
//! done first.
//!
//! **The device's end.** The kernel stops the stream when the object becomes
//! a zombie, before any slot clears, and says so here ([`set_stopped`]).
//! The unbind steps after that send no invalidation. Table pages are linked
//! and never freed or used again before the object goes, so the SMMU's
//! copies of table entries need no invalidation of their own.

use kcap::cap::{Binding, Cap, DEVICE_SLOTS};
use kcap::delete::{self, Unbound};
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;
use kcap::{SLOT_SIZE, SlotRef, ops, slot};
use kmem::desc::{self, Half, UserAttrs, UserMem, UserPerm};
use kmem::table::{FrameSource, Tables, Walk};

use crate::args;
use crate::clone::{self, NotOwned};
use crate::index::{self, Entry};
use crate::object::{self, Held, Kind, PageError};
use crate::store::VmStore;
use crate::{Obj, PAGE_SIZE, PhysWords, Status, USER_TOP, buffer, mapping, range};

/// The lowest I/O address a driver may map: what is below is the kernel's
/// (K86).
pub const IO_BASE: u64 = 1 << 20;
/// Where a translated device finds its MSI doorbell's page (K86).
pub const DOORBELL_IO: u64 = 0x1_0000;
/// Where the context descriptor lies in a device object.
pub const CONTEXT: u64 = 0x800;
/// The size at least, in bits, of a translated device's object: six table
/// pages. One mapped page needs four, the level-0 table included, and an
/// object of half the size holds two.
pub const MIN_TRANSLATED_BITS: u8 = 15;

const HEADER: u64 = 0x840;
const MAGIC: u64 = u64::from_be_bytes(*b"DMADEVIC");
const IDS: u64 = HEADER + 8;
const FLAGS: u64 = HEADER + 16;
const TABLES_USED: u64 = HEADER + 24;
const FAULTS: u64 = HEADER + 32;
const FAULT_ADDRESS: u64 = HEADER + 40;
const FAULT_KIND: u64 = HEADER + 48;
const DOORBELL: u64 = HEADER + 56;

const TRANSLATED: u64 = 1;
const STOPPED: u64 = 1 << 1;
const FAULT_LOGGED: u64 = 1 << 2;
const FAULT_WRITE: u64 = 1 << 16;

const RECORDS: u64 = 0x1000;
const RECORD_BYTES: u64 = 64;
const TABLES: u64 = 0x2000;

/// The pages one unbind step takes: as many addresses as one call of
/// [`VmStore::dma_invalidate`] names.
pub const UNBIND_PAGES: u64 = 16;
/// The pages [`resolve`] and [`map`] look at for a run of bus addresses:
/// a longer run is reported as this long, and the driver asks again past it.
pub const RUN_PAGES: u64 = 256;

/// A device object, by its physical address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dev(pub u64);

impl Dev {
    /// The object a device capability names.
    pub const fn of(cap: &Cap) -> Result<Dev, Status> {
        match *cap {
            Cap::Device { ptr, .. } => Ok(Dev(ptr)),
            Cap::Null => Err(Status::InvalidCapability),
            _ => Err(Status::WrongKind),
        }
    }

    /// The object whose slot `slot` is, and which one: its slots are its
    /// first page's, and the object is aligned to more than a page.
    const fn of_slot(slot: SlotRef) -> (Dev, u64) {
        let base = slot.0 & !(PAGE_SIZE - 1);
        (Dev(base), (slot.0 - base) / SLOT_SIZE)
    }

    /// Slot `k`, below [`DEVICE_SLOTS`].
    pub const fn slot(self, k: u64) -> SlotRef {
        SlotRef(self.0 + k * SLOT_SIZE)
    }

    const fn record(self, k: u64) -> u64 {
        self.0 + RECORDS + k * RECORD_BYTES
    }

    /// The level-0 table of a translated device.
    pub const fn root(self) -> u64 {
        self.0 + TABLES
    }
}

/// What a device object's header says of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The PCIe requester ID it was made for.
    pub requester: u32,
    /// The stream that reaches the SMMU, or `None` for an untranslated
    /// device. It is also the device's ASID: streams are below 2^16, and
    /// each has one device at most.
    pub stream: Option<u16>,
    /// The kernel stopped the stream ([`set_stopped`]).
    pub stopped: bool,
    /// The object's size.
    pub bits: u8,
}

/// The header of the device object `d`, or `None` for memory that isn't
/// one: a kernel bug.
pub fn header<M: PhysWords>(mem: &M, d: Dev) -> Option<Header> {
    if mem.read(d.0 + HEADER) != MAGIC {
        return None;
    }
    let (ids, flags) = (mem.read(d.0 + IDS), mem.read(d.0 + FLAGS));
    Some(Header {
        requester: ids as u32,
        stream: (flags & TRANSLATED != 0).then_some((ids >> 32) as u16),
        stopped: flags & STOPPED != 0,
        bits: (flags >> 8) as u8,
    })
}

/// Whether an object of `2^bits` octets holds a device: a translated one
/// needs table pages.
pub const fn bits_fit(bits: u8, translated: bool) -> bool {
    let min = if translated {
        MIN_TRANSLATED_BITS
    } else {
        kmem::untyped::MIN_DMA_DEVICE_BITS
    };
    min <= bits && bits <= kmem::untyped::MAX_DMA_DEVICE_BITS
}

/// Makes the zeroed object `d`, of `2^bits` octets, the device of
/// `requester`, translated as `stream` or not. The caller has checked
/// [`bits_fit`].
pub fn create<M: PhysWords>(mem: &mut M, d: Dev, bits: u8, requester: u32, stream: Option<u16>) {
    mem.write(
        d.0 + IDS,
        u64::from(requester) | u64::from(stream.unwrap_or(0)) << 32,
    );
    let translated = if stream.is_some() { TRANSLATED } else { 0 };
    mem.write(d.0 + FLAGS, translated | u64::from(bits) << 8);
    // The level-0 table.
    mem.write(d.0 + TABLES_USED, 1);
    mem.write(d.0 + HEADER, MAGIC);
}

/// The device `d` no longer reaches memory: its stream aborts, nothing of
/// it is cached, and its earlier accesses have landed. The unbind steps
/// after this invalidate nothing (module docs).
pub fn set_stopped<M: PhysWords>(mem: &mut M, d: Dev) {
    let flags = mem.read(d.0 + FLAGS);
    mem.write(d.0 + FLAGS, flags | STOPPED);
}

/// The faults of a device since the last read, and the last of them (K88).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Faults {
    /// How many, saturating.
    pub count: u64,
    /// The I/O address of the last, or 0 where the SMMU gave none.
    pub address: u64,
    /// The SMMU's event number.
    pub reason: u8,
    /// The access was a write.
    pub write: bool,
}

/// Records a fault of the device `d`. Returns true for the first in the
/// device's life, which the caller logs. [`take_faults`] doesn't make it
/// true again: a driver could otherwise fill the log, by reading the faults
/// of a device it makes fault for ever.
pub fn fault<M: PhysWords>(mem: &mut M, d: Dev, address: u64, reason: u8, write: bool) -> bool {
    let n = mem.read(d.0 + FAULTS);
    let flags = mem.read(d.0 + FLAGS);
    mem.write(d.0 + FAULTS, n.saturating_add(1));
    mem.write(d.0 + FLAGS, flags | FAULT_LOGGED);
    mem.write(d.0 + FAULT_ADDRESS, address);
    let write = if write { FAULT_WRITE } else { 0 };
    mem.write(d.0 + FAULT_KIND, u64::from(reason) | write);
    flags & FAULT_LOGGED == 0
}

/// Takes the faults of the device `d`: the next read starts from none.
pub fn take_faults<M: PhysWords>(mem: &mut M, d: Dev) -> Faults {
    let kind = mem.read(d.0 + FAULT_KIND);
    let f = Faults {
        count: mem.read(d.0 + FAULTS),
        address: mem.read(d.0 + FAULT_ADDRESS),
        reason: kind as u8,
        write: kind & FAULT_WRITE != 0,
    };
    for at in [FAULTS, FAULT_ADDRESS, FAULT_KIND] {
        mem.write(d.0 + at, 0);
    }
    f
}

/// Where a mapping is in its life (module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Free,
    Filling,
    Live,
    Ending,
    Ended,
}

/// A mapping's record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rec {
    pub io: u64,
    pub pages: u64,
    pub offset: u64,
    pub state: State,
    /// The device may write.
    pub write: bool,
    /// The pages pinned, and mapped for a translated device: the first
    /// `filled` of the range.
    pub filled: u64,
    /// Why [`map`] failed, while its mapping is ending.
    pub failed: Option<Status>,
}

impl Rec {
    /// The I/O address past the range. A record's range was checked.
    pub const fn end(&self) -> u64 {
        self.io + self.pages * PAGE_SIZE
    }
}

/// Record `k` of the device `d`.
pub fn read<M: PhysWords>(mem: &M, d: Dev, k: u64) -> Rec {
    let at = d.record(k);
    let w = mem.read(at + 24);
    Rec {
        io: mem.read(at),
        pages: mem.read(at + 8),
        offset: mem.read(at + 16),
        state: match w as u8 {
            1 => State::Filling,
            2 => State::Live,
            3 => State::Ending,
            4 => State::Ended,
            _ => State::Free,
        },
        write: w & 1 << 8 != 0,
        filled: mem.read(at + 32),
        failed: Status::from_word(mem.read(at + 40))
            .map(|(s, _)| s)
            .filter(|s| *s != Status::Ok),
    }
}

fn write<M: PhysWords>(mem: &mut M, d: Dev, k: u64, r: &Rec) {
    let state = match r.state {
        State::Free => 0,
        State::Filling => 1,
        State::Live => 2,
        State::Ending => 3,
        State::Ended => 4,
    };
    let words = [
        r.io,
        r.pages,
        r.offset,
        state | u64::from(r.write) << 8,
        r.filled,
        r.failed.map_or(0, |s| s as u64),
    ];
    for (i, w) in words.into_iter().enumerate() {
        mem.write(d.record(k) + 8 * i as u64, w);
    }
}

/// Whether mapping `k` can be used for a new one: its record has ended, and
/// its slot is empty (module docs).
pub fn is_free<S: VmStore>(s: &S, d: Dev, k: u64) -> bool {
    matches!(read(s, d, k).state, State::Free | State::Ended)
        && slot::is_empty(&s.slots(), d.slot(k))
}

/// The memory object whose capability mapping `k`'s slot holds.
fn object_of<S: VmStore>(s: &S, d: Dev, k: u64) -> Option<Obj> {
    match slot::cap(&s.slots(), d.slot(k)) {
        Cap::MemoryObject {
            ptr,
            binding: Some(Binding::Dma),
            ..
        } => Some(Obj(ptr)),
        _ => None,
    }
}

/// What a caller asks [`map`] for, as it passed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapArgs {
    /// The first I/O address.
    pub io: u64,
    /// The offset in the object, in pages.
    pub offset: u64,
    pub pages: u64,
    /// The access word ([`args::dma_access`]).
    pub access: u64,
}

/// Where a device finds an I/O address: the address it must use, and how
/// many octets from there it can use the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reach {
    pub address: u64,
    pub contiguous: u64,
}

/// The checks of [`map`], before anything changes: whether the device may
/// write, and the object.
fn check<S: VmStore>(s: &S, src: SlotRef, a: &MapArgs) -> Result<(bool, Obj), Status> {
    let write = args::dma_access(a.access)?;
    args::io_range(a.io, a.pages)?;
    let (o, rights) = match slot::cap(&s.slots(), src) {
        Cap::MemoryObject {
            ptr,
            rights,
            binding: None,
            ..
        } => (Obj(ptr), rights),
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    };
    if !rights.contains(Rights::READ) || (write && !rights.contains(Rights::WRITE)) {
        return Err(Status::MissingRight);
    }
    let r = object::read(s, o).ok_or(Status::WrongKind)?;
    object::live(&r)?;
    // Only an anonymous object that is no clone: a snapshot clone is killed
    // with its source, under a mapping's pins, and a read-through clone's
    // pages are its root's until it writes them.
    let cloned = r.source != 0 || r.root != 0 || r.flags.snapshot || r.flags.root_destroyed;
    if r.flags.kind != Kind::Anonymous || cloned {
        return Err(Status::InvalidArgument);
    }
    if write && r.flags.immutable {
        return Err(Status::MissingRight);
    }
    args::object_range(a.offset, a.pages, r.size)?;
    Ok((write, o))
}

/// What [`find`] found for a range.
enum Found {
    /// The caller's own mapping, which it goes on with.
    Own(u64),
    /// A free record and slot.
    Free(u64),
}

/// The record a [`map`] of `r` from the object `o` goes on with, or a free
/// one for it: "busy" if its range meets another mapping's, and "at limit"
/// if no record is free.
fn find<S: VmStore>(s: &S, d: Dev, o: Obj, want: &Rec) -> Result<Found, Status> {
    let mut free = None;
    for k in 1..DEVICE_SLOTS {
        if is_free(s, d, k) {
            free = free.or(Some(k));
            continue;
        }
        let r = read(s, d, k);
        if want.end() <= r.io || r.end() <= want.io {
            continue;
        }
        let same =
            (r.io, r.pages, r.offset, r.write) == (want.io, want.pages, want.offset, want.write);
        let failing = matches!(r.state, State::Ending | State::Ended) && r.failed.is_some();
        // An ended mapping's slot may hold its object's zombie, which
        // nothing can present, so its object isn't compared.
        let own = same
            && match r.state {
                State::Filling => object_of(s, d, k) == Some(o),
                _ => failing && object_of(s, d, k).is_none_or(|x| x == o),
            };
        return if own {
            Ok(Found::Own(k))
        } else {
            Err(Status::Busy)
        };
    }
    free.map(Found::Free).ok_or(Status::AtLimit)
}

/// Maps `a.pages` pages of the anonymous memory object whose capability is
/// in `src` at the I/O address `a.io` of the device `d`, for it to read, and
/// to write if `a.access` says so. `bus` gives an untranslated device's
/// address for a frame's address and length, if the device can reach it.
///
/// A long operation, a page a unit (module docs, "Calls made again").
/// Everything is checked before anything changes:
///
/// - "invalid argument" for an access word, an I/O range or a range of the
///   object that isn't one, for an object that isn't anonymous, and for a
///   clone;
/// - "missing right" without the read right, or the write right for a
///   device that writes;
/// - "busy" where the range meets another mapping's;
/// - "at limit" with 63 mappings.
///
/// Then each page may fail the call, which first undoes what it did: "no
/// memory" in the object's job, "busy" for a page pinned 255 times, "at
/// limit" with no table page left in the device's object, and "unavailable"
/// for a frame an untranslated device can't reach.
pub fn map<S: VmStore, P: Pending>(
    s: &mut S,
    d: Dev,
    src: SlotRef,
    a: &MapArgs,
    bus: &impl Fn(u64, u64) -> Option<u64>,
    budget: &mut Budget<P>,
) -> Result<Result<Reach, Status>, Preempted> {
    let (write_it, o) = match check(s, src, a) {
        Ok(c) => c,
        Err(e) => return Ok(Err(e)),
    };
    let Some(h) = header(s, d) else {
        return Ok(Err(Status::WrongKind));
    };
    let want = Rec {
        io: a.io,
        pages: a.pages,
        offset: a.offset,
        state: State::Filling,
        write: write_it,
        ..Rec::default()
    };
    let k = match find(s, d, o, &want) {
        Ok(Found::Own(k)) => k,
        Ok(Found::Free(k)) => {
            let bound = ops::bind_copy(&mut s.slots(), src, d.slot(k), Binding::Dma);
            if let Err(e) = bound {
                return Ok(Err(mapping::cap_status(e)));
            }
            write(s, d, k, &want);
            k
        }
        Err(e) => return Ok(Err(e)),
    };
    loop {
        let mut r = read(s, d, k);
        if r.state != State::Filling {
            // This call's failure, being undone. Its slot empties before
            // the status is reported.
            delete::delete(&mut s.slots(), &mut s.hooks(), d.slot(k), budget)?;
            return Ok(Err(r.failed.unwrap_or(Status::Busy)));
        }
        if r.filled == r.pages {
            r.state = State::Live;
            write(s, d, k, &r);
            return Ok(reach(s, d, k, r.io, bus).ok_or(Status::Unavailable));
        }
        match fill(s, d, &h, o, &r, bus, budget)? {
            Ok(()) => {
                r.filled += 1;
                write(s, d, k, &r);
                // The last page's unit has no preemption point: a call made
                // again would find its own mapping live, and in its way.
                if r.filled < r.pages {
                    budget.tick(1)?;
                }
            }
            Err(e) => {
                r.state = State::Ending;
                r.failed = Some(e);
                write(s, d, k, &r);
            }
        }
    }
}

/// Maps the next page of the filling mapping `r` of the object `o`: makes
/// it the object's own, pins it, and stores its entry. Only the first can
/// be preempted, and nothing comes between the three.
fn fill<S: VmStore, P: Pending>(
    s: &mut S,
    d: Dev,
    h: &Header,
    o: Obj,
    r: &Rec,
    bus: &impl Fn(u64, u64) -> Option<u64>,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let page = r.offset + r.filled;
    let frame = match own(s, o, page, budget)? {
        Ok(f) => f,
        Err(e) => return Ok(Err(e)),
    };
    // Everything else that can fail comes before the pin, or is the pin.
    let io = r.io + r.filled * PAGE_SIZE;
    let room = if h.stream.is_none() {
        if bus(frame, PAGE_SIZE).is_none() {
            return Ok(Err(Status::Unavailable));
        }
        None
    } else {
        match room(s, d, h.bits, io) {
            Ok(r) => Some(r),
            Err(e) => return Ok(Err(e)),
        }
    };
    let root = object::index_root(s, o);
    if let Err(e) = index::pin(s, &root, page, true) {
        return Ok(Err(e));
    }
    buffer::add_pinned(s, o, true);
    if let Some(room) = room {
        store(s, d, room, io, frame, UserMem::Normal, r.write);
    }
    Ok(Ok(()))
}

/// The table pages a new entry takes: how many the device `d` has in use,
/// and how many more the entry needs.
#[derive(Clone, Copy)]
struct Room {
    used: u64,
    need: u64,
}

/// The [`Room`] for an entry at the I/O address `io` of the translated
/// device `d`, of `2^bits` octets: "busy" if one is there, and "at limit" if
/// its object has too few table pages left.
fn room<S: VmStore>(s: &S, d: Dev, bits: u8, io: u64) -> Result<Room, Status> {
    let used = s.read(d.0 + TABLES_USED);
    let t = s.tables();
    let need = match tables::<S>(&t, d).walk(io) {
        Walk::Invalid { level } => u64::from(3 - level.min(3)),
        Walk::Leaf { .. } => return Err(Status::Busy),
    };
    if used + need > pool_pages(bits) {
        return Err(Status::AtLimit);
    }
    Ok(Room { used, need })
}

/// Stores the entry of the page at `pa`, memory of the kind `mem`, at the I/O
/// address `io` of the translated device `d`, in the [`room`] found for it.
/// Nothing was mapped there, and the SMMU caches no invalid entry (IHI 0070
/// H.a, 3.21.1), so there is nothing to invalidate.
fn store<S: VmStore>(
    s: &mut S,
    d: Dev,
    Room { used, need }: Room,
    io: u64,
    pa: u64,
    mem: UserMem,
    write: bool,
) {
    s.write(d.0 + TABLES_USED, used + need);
    let mut pool = Pool {
        next: d.root() + used * PAGE_SIZE,
        end: d.root() + (used + need) * PAGE_SIZE,
    };
    // The frame's zeroes or its copy reach the SMMU's walks before the
    // entry does, and so do the new tables', which the retype wrote.
    s.before_entries();
    let perm = UserPerm { write, exec: false };
    let attrs = UserAttrs {
        mem,
        access_flag: true,
    };
    let t = s.tables();
    let stored = tables::<S>(&t, d).map(
        io,
        pa,
        PAGE_SIZE,
        &mut |pa, level| desc::user_leaf_with(pa, level, perm, attrs),
        &mut pool,
    );
    // The address is a page's inside the I/O space, nothing is mapped
    // there, and the tables it needs were counted.
    debug_assert!(stored.is_ok(), "the entry at {io:#x}: {stored:?}");
    s.entries_stored();
}

/// Maps the page of the MSI doorbell at `doorbell`, a physical address, at
/// [`DOORBELL_IO`] of the device `d`, for it to write as device memory, and
/// returns the address the device must write. A page mapped already is found
/// there, so a call made again changes nothing. An untranslated device
/// writes the physical address itself.
///
/// "At limit" with no table page left in the device's object, and
/// "unavailable" where another doorbell's page is mapped: each requester has
/// one MSI controller, so that is a kernel bug, refused all the same.
pub fn map_doorbell<S: VmStore>(s: &mut S, d: Dev, doorbell: u64) -> Result<u64, Status> {
    let h = header(s, d).ok_or(Status::WrongKind)?;
    if h.stream.is_none() {
        return Ok(doorbell);
    }
    let within = doorbell % PAGE_SIZE;
    let page = doorbell - within;
    match s.read(d.0 + DOORBELL) {
        0 => {
            let room = room(s, d, h.bits, DOORBELL_IO)?;
            store(s, d, room, DOORBELL_IO, page, UserMem::Device, true);
            s.write(d.0 + DOORBELL, page);
        }
        p if p == page => {}
        _ => return Err(Status::Unavailable),
    }
    Ok(DOORBELL_IO + within)
}

/// The table pages an object of `2^bits` octets holds, the level-0 table
/// included.
const fn pool_pages(bits: u8) -> u64 {
    ((1 << bits) - TABLES) / PAGE_SIZE
}

/// The table pages one page's entry needs, taken from the device's pool.
/// They are the object's, so already zero.
struct Pool {
    next: u64,
    end: u64,
}

impl FrameSource for Pool {
    fn table(&mut self) -> Option<u64> {
        let at = self.next;
        (at < self.end).then(|| {
            self.next += PAGE_SIZE;
            at
        })
    }
}

/// The tables of the translated device `d`.
fn tables<S: VmStore>(t: &S::Tables, d: Dev) -> Tables<'_, S::Tables> {
    Tables::new(t, d.root(), Half::User)
}

/// Makes page `page` of the anonymous object `o` resident and its own, and
/// returns its frame. A long operation that covers the page is helped
/// first, as a fault does: until a copy-on-write break ends, a thread may
/// still read the old frame, and would miss what the device writes.
fn own<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    page: u64,
    budget: &mut Budget<P>,
) -> Result<Result<u64, Status>, Preempted> {
    range::help(s, o, page, page + 1, budget)?;
    let Some(r) = object::read(s, o) else {
        return Ok(Err(Status::ObjectDestroyed));
    };
    if let Err(e) = object::live(&r) {
        return Ok(Err(e));
    }
    match object::held(s, &r, page) {
        Held::Own(Entry::Resident { frame, .. }) => return Ok(Ok(frame)),
        Held::Own(Entry::Shared(_)) => match clone::own_page(s, o, page, None, budget)? {
            Ok(_) => {}
            Err(NotOwned::Memory(_)) => return Ok(Err(Status::NoMemory)),
            Err(NotOwned::Gone) => return Ok(Err(Status::ObjectDestroyed)),
            Err(NotOwned::NotResident) => return Ok(Err(Status::NotResident)),
        },
        Held::Absent => {
            return Ok(match object::anonymous_page(s, o, r.job, page) {
                Ok(f) => Ok(f),
                Err(PageError::NoFrame | PageError::NoNodes) => Err(Status::NoMemory),
                Err(PageError::NotOwned) => Err(Status::NotResident),
            });
        }
        _ => return Ok(Err(Status::NotResident)),
    }
    Ok(owned_frame(s, o, page).ok_or(Status::NotResident))
}

/// The frame of page `page` of the object `o`, if it is the object's own.
fn owned_frame<M: PhysWords>(mem: &M, o: Obj, page: u64) -> Option<u64> {
    match index::lookup(mem, &object::index_root(mem, o), page) {
        Entry::Resident { frame, .. } => Some(frame),
        _ => None,
    }
}

/// Where the device `d` finds the address `io` of its live mapping `k`.
fn reach<S: VmStore>(
    s: &S,
    d: Dev,
    k: u64,
    io: u64,
    bus: &impl Fn(u64, u64) -> Option<u64>,
) -> Option<Reach> {
    let r = read(s, d, k);
    if header(s, d)?.stream.is_some() {
        return Some(Reach {
            address: io,
            contiguous: r.end() - io,
        });
    }
    let o = object_of(s, d, k)?;
    let first = (io - r.io) / PAGE_SIZE;
    let within = io % PAGE_SIZE;
    let of = |i: u64| owned_frame(s, o, r.offset + i).and_then(|f| bus(f, PAGE_SIZE));
    let base = of(first)?;
    let most = (r.pages - first).min(RUN_PAGES);
    let mut n = 1;
    while n < most
        && base
            .checked_add(n * PAGE_SIZE)
            .is_some_and(|x| of(first + n) == Some(x))
    {
        n += 1;
    }
    Some(Reach {
        address: base + within,
        contiguous: n * PAGE_SIZE - within,
    })
}

/// Where the device `d` finds the I/O address `io`, for a driver to give
/// it: the same address behind an SMMU, and a bus address without one.
/// "Invalid argument" where no live mapping holds it.
pub fn resolve<S: VmStore>(
    s: &S,
    d: Dev,
    io: u64,
    bus: &impl Fn(u64, u64) -> Option<u64>,
) -> Result<Reach, Status> {
    let k = (1..DEVICE_SLOTS)
        .find(|&k| {
            let r = read(s, d, k);
            r.state == State::Live && r.io <= io && io < r.end()
        })
        .ok_or(Status::InvalidArgument)?;
    reach(s, d, k, io, bus).ok_or(Status::Unavailable)
}

/// Unmaps the mapping of the device `d` that starts at the I/O address
/// `io`, filling, live or ending: "invalid argument" if none does. When it
/// returns `Ok`, the device can't reach the pages and they are unpinned. A
/// long operation; a call made again goes on with the record it finds.
pub fn unmap<S: VmStore, P: Pending>(
    s: &mut S,
    d: Dev,
    io: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let k = (1..DEVICE_SLOTS).find(|&k| !is_free(s, d, k) && read(s, d, k).io == io);
    let Some(k) = k else {
        return Ok(Err(Status::InvalidArgument));
    };
    delete::delete(&mut s.slots(), &mut s.hooks(), d.slot(k), budget)?;
    Ok(Ok(()))
}

/// Ends every mapping of the device `d`: revoking a device capability does
/// (ADR 0075, rule 2). A long operation; a call made again goes on with the
/// slots still full. A deletion that ends drops the result of its last check
/// of the budget, and a small mapping's has no other, so this checks after
/// each: 63 of them, each with a wait for the SMMU, are too many at a time.
pub fn end_mappings<S: VmStore, P: Pending>(
    s: &mut S,
    d: Dev,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    for k in 1..DEVICE_SLOTS {
        if slot::is_empty(&s.slots(), d.slot(k)) {
            continue;
        }
        delete::delete(&mut s.slots(), &mut s.hooks(), d.slot(k), budget)?;
        if budget.pending_mut().pending() {
            return Err(Preempted);
        }
    }
    Ok(())
}

/// One step of the unbind of the DMA mapping whose copy is in `slot`
/// (module docs): up to [`UNBIND_PAGES`] pages, from the range's end. Their
/// entries are cleared, then invalidated, with a wait for the device's
/// earlier accesses to land, and only then are they unpinned. A stopped
/// device can't reach them any more, and an untranslated one has no
/// entries.
pub fn unbind_step<S: VmStore>(s: &mut S, slot: SlotRef) -> Unbound {
    let (d, k) = Dev::of_slot(slot);
    let (Some(h), Some(o)) = (header(s, d), object_of(s, d, k)) else {
        debug_assert!(false, "slot {:#x} holds no DMA mapping", slot.0);
        return Unbound::Done(1);
    };
    let mut r = read(s, d, k);
    let first = r.filled.saturating_sub(UNBIND_PAGES);
    let n = r.filled - first;
    if let Some(asid) = h.stream
        && n > 0
    {
        let mut addresses = [0u64; UNBIND_PAGES as usize];
        for (a, i) in addresses.iter_mut().zip(first..r.filled) {
            *a = r.io + i * PAGE_SIZE;
            let t = s.tables();
            let cleared = tables::<S>(&t, d).unmap(*a, PAGE_SIZE, &mut |_, _| {});
            debug_assert_eq!(cleared, Ok(1), "the entry at {:#x}", *a);
        }
        if !h.stopped {
            s.dma_invalidate(asid, addresses.get(..n as usize).unwrap_or(&addresses));
        }
    }
    let root = object::index_root(s, o);
    for i in first..r.filled {
        let unpinned = index::pin(s, &root, r.offset + i, false);
        debug_assert!(unpinned.is_ok(), "page {}: {unpinned:?}", r.offset + i);
        buffer::add_pinned(s, o, false);
    }
    r.filled = first;
    r.state = if first == 0 {
        State::Ended
    } else {
        State::Ending
    };
    write(s, d, k, &r);
    // A page's entry and its pin, each.
    let units = 1 + 2 * n as u32;
    if first == 0 {
        Unbound::Done(units)
    } else {
        Unbound::More(units)
    }
}

/// How many pins the mappings of the device `d` hold on the pages of the
/// object `o`: with its IPC buffers' ([`crate::buffer`]), all it has.
pub fn pins_on<S: VmStore>(s: &S, d: Dev, o: Obj) -> u64 {
    (1..DEVICE_SLOTS)
        .filter(|&k| object_of(s, d, k) == Some(o))
        .map(|k| read(s, d, k).filled)
        .sum()
}

/// What of the device object `d` isn't as this module keeps it, if anything
/// is ([`crate::check::device`]).
pub(crate) fn broken<S: VmStore>(s: &S, d: Dev) -> Option<&'static str> {
    let Some(h) = header(s, d) else {
        return Some("header");
    };
    if !bits_fit(h.bits, h.stream.is_some()) {
        return Some("size");
    }
    if !slot::is_empty(&s.slots(), d.slot(0)) && !h.stopped {
        return Some("park slot");
    }
    let mut mapped = 0u64;
    for k in 1..DEVICE_SLOTS {
        let r = read(s, d, k);
        let o = object_of(s, d, k);
        let held = matches!(r.state, State::Filling | State::Live | State::Ending);
        if held != o.is_some() {
            return Some("record without its binding, or the reverse");
        }
        let Some(o) = o else {
            continue;
        };
        if args::io_range(r.io, r.pages).is_err()
            || r.filled > r.pages
            || (r.state == State::Live && r.filled != r.pages)
        {
            return Some("record");
        }
        let meets = (1..k).any(|j| {
            let q = read(s, d, j);
            !is_free(s, d, j) && q.io < r.end() && r.io < q.end()
        });
        if meets {
            return Some("overlap");
        }
        let root = object::index_root(s, o);
        for i in 0..r.filled {
            let Entry::Resident { frame, pins, .. } = index::lookup(s, &root, r.offset + i) else {
                return Some("page not the object's own");
            };
            if pins == 0 {
                return Some("page not pinned");
            }
            if h.stream.is_none() {
                continue;
            }
            let t = s.tables();
            let Walk::Leaf { leaf, .. } = tables::<S>(&t, d).walk(r.io + i * PAGE_SIZE) else {
                return Some("page not mapped");
            };
            if leaf.pa != frame || leaf.size() != PAGE_SIZE {
                return Some("entry of another frame");
            }
            if leaf.el0_write != r.write || !leaf.uxn || !leaf.pxn || !leaf.access_flag {
                return Some("entry's rights");
            }
            mapped += 1;
        }
    }
    match s.read(d.0 + DOORBELL) {
        0 => {}
        page => {
            let t = s.tables();
            let Walk::Leaf { leaf, .. } = tables::<S>(&t, d).walk(DOORBELL_IO) else {
                return Some("doorbell not mapped");
            };
            let device = leaf.attr_index == desc::MAIR_DEVICE;
            if h.stream.is_none() || leaf.pa != page || leaf.size() != PAGE_SIZE || !device {
                return Some("doorbell's entry");
            }
            if !leaf.el0_write || !leaf.uxn || !leaf.pxn || !leaf.access_flag {
                return Some("doorbell's rights");
            }
            mapped += 1;
        }
    }
    // Every entry is some mapping's or the doorbell's, found above.
    if h.stream.is_some() {
        let mut leaves = 0u64;
        let t = s.tables();
        tables::<S>(&t, d).for_each_leaf(&mut |_, _| leaves += 1);
        if leaves != mapped {
            return Some("entry of no mapping");
        }
        if !(1..=pool_pages(h.bits)).contains(&s.read(d.0 + TABLES_USED)) {
            return Some("table pages");
        }
    }
    None
}

const _: () = {
    assert!(DEVICE_SLOTS * SLOT_SIZE <= CONTEXT);
    assert!(RECORDS + DEVICE_SLOTS * RECORD_BYTES <= TABLES);
    assert!(IO_BASE < USER_TOP);
    assert!(DOORBELL_IO + PAGE_SIZE <= IO_BASE && DOORBELL_IO > 0);
};
