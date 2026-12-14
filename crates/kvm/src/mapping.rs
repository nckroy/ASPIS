// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Mapping records: Map, Unmap and listing (ADR 0057, rule 3; ADR 0049,
//! rule 4; kernel specification, "Memory objects and mappings", K41, K42).
//!
//! **The record.** 128 bytes from a slab page of the address space's job
//! ([`crate::slab`], class [`Class::C128`]):
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x00 | 32 | The slot that holds its copy of the memory object's capability, or a device memory object's: a binding with the mapping role |
//! | 0x20 | 8 | The address space |
//! | 0x28 | 8 | Its first virtual address, the tree's key |
//! | 0x30 | 8 | Its length, in pages |
//! | 0x38 | 8 | Its offset in the object, in pages |
//! | 0x40 | 8 | Flags ([`MapFlags`]) |
//! | 0x48 | 8 | Its fetch timeout, in counts (K52) |
//! | 0x50 | 24 | Its links in the space's tree ([`crate::space`]) |
//! | 0x68 | 16 | Its links in its object's list of mappings while it is live; in the reap list once its copy is gone |
//! | 0x78 | 8 | Its unbind cursor: the entries below this address are cleared |
//!
//! The copy's slot is the record's first 32 bytes, so the copy's unbind
//! step finds the record from the slot alone (kernel specification K07).
//!
//! **Map is lazy.** Map checks its arguments, the capabilities' rights and
//! the object, makes the record and keeps the copy, and writes no page
//! table entry: each fault maps one page ([`crate::fault`]). It fails with
//! "no memory" at once if the space's job can't pay for the record (K51).
//!
//! **Unmap and the unbind.** Deleting the copy, by Unmap, by revoking the
//! object's capability or its untyped memory, or by destroying the address
//! space, unmaps the range: the copy's unbind clears the range's entries in
//! steps ([`unbind_step`]), each a bounded number of tables visited and
//! entries cleared, keeping its cursor in the record, and stays in its slot
//! until its last step (`kcap`'s multi-step unbind). Its walk visits only
//! the tables present, so unmapping 2^36 pages with three touched costs a
//! few units. Unmap and an address space's destruction revoke the copy's
//! descendants first, the capabilities listing yielded, so they go with the
//! mapping (K42).
//!
//! **Reaping.** Once its copy is unbound the record is dead: no fault,
//! lookup or listing sees it, and it has left its object's list. It stays
//! in its space's tree, keeping its range, until its slot is empty, since
//! the copy may have been the object's last capability, whose zombie then
//! drains in the slot (`kcap`'s rule for a final copy). Unmap and the
//! space's drain free the record once the slot empties; a record whose copy
//! another deletion removed waits on the reap list, of which [`reap`] frees
//! a bounded number after each capability operation. A deletion that
//! unbinds many copies at once can leave more than that, so Map also frees
//! the dead records in its own range before it calls the range busy, and a
//! listing counts the records it skips against its bound.
//!
//! **The kernel interface library** (C17a; ADR 0059, rule 3; kernel
//! specification, "The kernel interface library"). The library's object
//! carries [`object::Flags::library`] and its code segment's range. An
//! executable map of it follows rules of its own, so that the kernel's call
//! check, which reads the space's library word ([`space::library`]), can
//! trust the range:
//!
//! - it maps exactly the code segment, at a nonzero address, and at most
//!   once in a space ("invalid argument", "busy");
//! - its copy is a child of the library's original, which the kernel holds
//!   where no lookup reaches ([`VmStore::library_original`]), with the
//!   presented capability's rights, not a child of the presented
//!   capability: the third exception to ADR 0049, rule 4. So no revocation
//!   a process can make removes it;
//! - Unmap refuses any range that touches it, and there is no remap or
//!   move: only the space's drain removes it, clearing the word first.
//!
//! A read-only mapping of any part of the library, its entry table and
//! read-only data, is an ordinary mapping, a child of the presented
//! capability. A clone of the library is a new object without the flag, so
//! its mappings are ordinary too.

use kcap::SlotRef;
use kcap::cap::{Binding, Cap};
use kcap::delete::{self, Unbound};
use kcap::mdb;
use kcap::ops::{self, MintData};
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;
use kcap::slot;

use crate::args::{self, Timeout};
use crate::job::Class;
use crate::object::{self, Kind};
use crate::store::VmStore;
use crate::{Map, Obj, PAGE_SIZE, PhysWords, Status, list, slab, space};

/// The slot of the copy.
pub const SLOT: u64 = 0x00;
/// The address space.
pub const SPACE: u64 = 0x20;
/// The first virtual address.
pub const VA: u64 = 0x28;
const PAGES: u64 = 0x30;
const OFFSET: u64 = 0x38;
const FLAGS: u64 = 0x40;
const TIMEOUT: u64 = 0x48;
/// The tree links: left, right, parent with the color in bit 0.
pub const TREE: u64 = 0x50;
/// The object list's links, or the reap list's.
pub const LINKS: u64 = 0x68;
const CURSOR: u64 = 0x78;

/// The most mapping descriptions one listing call returns: what fits in
/// the 120 words of an IPC buffer's message, six words each, below the
/// buffer's capability words (K41).
pub const MAX_LISTED: usize = 19;

/// The units one unbind step may take: tables visited and entries cleared.
const UNBIND_UNITS: u32 = 16;
/// The dead records one [`reap`] visits.
const REAP_VISITS: u32 = 16;

/// A mapping's flags (module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapFlags {
    pub write: bool,
    pub exec: bool,
    /// Its unbind has begun: faults on it are unmapped faults, so no entry
    /// is made behind the unbind's cursor, and no lookup finds it.
    pub dying: bool,
    /// The copy is unbound: the mapping is gone, and the record waits to be
    /// freed.
    pub dead: bool,
    /// The record is on the reap list.
    pub reaping: bool,
    /// The copy is a device memory object's.
    pub device: bool,
}

impl MapFlags {
    const fn encode(&self) -> u64 {
        1 | (self.write as u64) << 1
            | (self.exec as u64) << 2
            | (self.dead as u64) << 3
            | (self.reaping as u64) << 4
            | (self.device as u64) << 5
            | (self.dying as u64) << 6
    }

    const fn decode(w: u64) -> MapFlags {
        MapFlags {
            write: w & 1 << 1 != 0,
            exec: w & 1 << 2 != 0,
            dead: w & 1 << 3 != 0,
            reaping: w & 1 << 4 != 0,
            device: w & 1 << 5 != 0,
            dying: w & 1 << 6 != 0,
        }
    }

    /// The rights a mapping word names: bit 0 read, 1 write, 2 execute.
    pub const fn rights_word(&self) -> u64 {
        1 | (self.write as u64) << 1 | (self.exec as u64) << 2
    }
}

/// A mapping record, read whole (but its slot and links).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapRec {
    pub space: u64,
    pub va: u64,
    pub pages: u64,
    pub offset: u64,
    pub flags: MapFlags,
    pub timeout: u64,
    pub cursor: u64,
}

impl MapRec {
    /// The address past the range.
    pub const fn end(&self) -> u64 {
        self.va + self.pages * PAGE_SIZE
    }

    /// The page of the object that `va`, inside the range, maps.
    pub const fn page_at(&self, va: u64) -> u64 {
        self.offset + (va - self.va) / PAGE_SIZE
    }
}

/// The record `m`.
pub fn read<M: PhysWords>(mem: &M, m: Map) -> MapRec {
    MapRec {
        space: mem.read(m.0 + SPACE),
        va: mem.read(m.0 + VA),
        pages: mem.read(m.0 + PAGES),
        offset: mem.read(m.0 + OFFSET),
        flags: MapFlags::decode(mem.read(m.0 + FLAGS)),
        timeout: mem.read(m.0 + TIMEOUT),
        cursor: mem.read(m.0 + CURSOR),
    }
}

fn write<M: PhysWords>(mem: &mut M, m: Map, r: &MapRec) {
    mem.write(m.0 + SPACE, r.space);
    mem.write(m.0 + VA, r.va);
    mem.write(m.0 + PAGES, r.pages);
    mem.write(m.0 + OFFSET, r.offset);
    mem.write(m.0 + FLAGS, r.flags.encode());
    mem.write(m.0 + TIMEOUT, r.timeout);
    mem.write(m.0 + CURSOR, r.cursor);
}

fn set_flags<M: PhysWords>(mem: &mut M, m: Map, f: MapFlags) {
    mem.write(m.0 + FLAGS, f.encode());
}

/// The capability the record's copy is, as `kcap` reads its slot.
pub fn copy_of<S: VmStore>(s: &S, m: Map) -> Cap {
    slot::cap(&s.slots(), SlotRef(m.0 + SLOT))
}

/// What a mapping maps: a memory object, or a range of device memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Object(Obj),
    /// Device memory from `base`, `pages` pages.
    Device {
        base: u64,
        pages: u64,
    },
}

/// What a live record's copy maps, or `None` if its slot holds no mapping
/// copy.
pub fn target<S: VmStore>(s: &S, m: Map) -> Option<Target> {
    match copy_of(s, m) {
        Cap::MemoryObject {
            ptr,
            binding: Some(Binding::Mapping),
            ..
        } => Some(Target::Object(Obj(ptr))),
        Cap::DeviceMemory {
            base,
            bits,
            pages,
            binding: Some(Binding::Mapping),
            ..
        } => Some(Target::Device {
            base,
            pages: device_pages(bits, pages),
        }),
        _ => None,
    }
}

/// The pages of a device memory object of `2^bits` bytes whose exact
/// length is `pages`, 0 for the whole range.
const fn device_pages(bits: u8, pages: u64) -> u64 {
    if pages != 0 {
        pages
    } else {
        1 << (bits as u32 - kmem::PAGE_SHIFT)
    }
}

/// `kcap`'s refusal, as a status.
pub const fn cap_status(e: ops::Error) -> Status {
    match e {
        ops::Error::Empty => Status::InvalidCapability,
        ops::Error::WrongKind => Status::WrongKind,
        ops::Error::MissingRight => Status::MissingRight,
        _ => Status::InvalidArgument,
    }
}

/// Map's arguments, as the caller passed them (kernel specification,
/// "The kernel interface library"): the address, the offset in the object and
/// the length, in pages, the rights word and the fetch timeout word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapArgs {
    pub va: u64,
    pub offset: u64,
    pub pages: u64,
    pub rights: u64,
    pub timeout: u64,
}

/// Maps the memory object, or device memory object, whose capability is in
/// `src` into the address space `space`, whose capability the caller
/// looked up (module docs). Every check comes first, so a refusal changes
/// nothing:
///
/// 1. the arguments ([`crate::args`]);
/// 2. the address space's capability, with the write right;
/// 3. the object's capability: the read right always, the write right for
///    a writable mapping; a pager capability maps nothing (ADR 0057,
///    rule 5);
/// 4. the object: live; the range inside it; never writable if immutable;
///    never executable if it is device memory, non-cacheable or outside the
///    direct map (ADR 0048, rule 6);
/// 5. the fetch timeout: one named, or the default of the pager-backed
///    object the pages come from; an object with none needs one named
///    (K52);
/// 6. no other mapping overlaps the range ("busy");
/// 7. a record from the space's job ("no memory", K51).
///
/// An executable map of the kernel interface library's object checks its
/// rules in step 4, and that the space maps no library yet in step 6
/// (module docs, "The kernel interface library").
///
/// Then the copy is kept in the record's slot, a child of `src` (ADR 0049,
/// rule 4), or, for the library's executable mapping, of the library's
/// original, and the record joins the space's tree and the object's list.
/// No page table entry is written.
pub fn map<S: VmStore>(s: &mut S, src: SlotRef, space: &Cap, a: &MapArgs) -> Result<Map, Status> {
    // 1. The arguments, before any lookup.
    let end = args::address_range(a.va, a.pages)?;
    let rights = args::map_rights(a.rights)?;
    let timeout = args::fetch_timeout(a.timeout)?;
    // 2. The address space.
    let base = match *space {
        Cap::AddressSpace { base, rights } if rights.contains(Rights::WRITE) => base,
        Cap::AddressSpace { .. } => return Err(Status::MissingRight),
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    };
    // 3 and 4. The object, through its capability.
    let cap = slot::cap(&s.slots(), src);
    // The library's original, for its executable mapping.
    let mut library = None;
    let (cap_rights, device, timeout) = match cap {
        Cap::MemoryObject {
            ptr,
            rights: r,
            binding: None,
            ..
        } => {
            let o = object::read(s, Obj(ptr)).ok_or(Status::WrongKind)?;
            object::live(&o)?;
            args::object_range(a.offset, a.pages, o.size)?;
            if rights.write && o.flags.immutable {
                return Err(Status::MissingRight);
            }
            if rights.exec && (o.flags.outside_direct_map || o.flags.non_cacheable) {
                return Err(Status::InvalidArgument);
            }
            if rights.exec && o.flags.library {
                library = Some(library_parent(s, Obj(ptr), a)?);
            }
            let t = match timeout {
                Timeout::Counts(t) => t,
                // The pager-backed object the pages come from: the object
                // itself, or a clone's root (K52).
                Timeout::Default => default_timeout(s, &o).ok_or(Status::InvalidArgument)?,
            };
            (r, false, t)
        }
        Cap::DeviceMemory {
            rights: r,
            bits,
            pages,
            binding: None,
            ..
        } => {
            args::object_range(a.offset, a.pages, device_pages(bits, pages))?;
            if rights.exec {
                return Err(Status::InvalidArgument);
            }
            let t = match timeout {
                Timeout::Counts(t) => t,
                Timeout::Default => return Err(Status::InvalidArgument),
            };
            (r, true, t)
        }
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    };
    if !cap_rights.contains(Rights::READ) || (rights.write && !cap_rights.contains(Rights::WRITE)) {
        return Err(Status::MissingRight);
    }
    // 6. At most one executable library mapping a space.
    if library.is_some() && space::library(s, base) != 0 {
        return Err(Status::Busy);
    }
    // No overlap, dead records included: they keep their range until
    // they are freed. Those whose slot has emptied go first: the reap
    // list's head, then any in the range itself.
    reap(s);
    if !clear_range(s, base, a.va, end) {
        return Err(Status::Busy);
    }
    // 7. The record, from the space's job.
    let job = space::job(s, base);
    let rec = slab::take(s, job, Class::C128).ok_or(Status::NoMemory)?;
    let m = Map(rec);
    let bound = match library {
        Some(parent) => {
            ops::bind_mapping_copy_under(&mut s.slots(), parent, cap_rights, SlotRef(rec + SLOT))
        }
        None => ops::bind_mapping_copy(&mut s.slots(), src, SlotRef(rec + SLOT)),
    };
    if let Err(e) = bound {
        slab::give(s, rec);
        return Err(cap_status(e));
    }
    write(
        s,
        m,
        &MapRec {
            space: base,
            va: a.va,
            pages: a.pages,
            offset: a.offset,
            flags: MapFlags {
                write: rights.write,
                exec: rights.exec,
                device,
                ..MapFlags::default()
            },
            timeout,
            cursor: a.va,
        },
    );
    space::insert(s, base, m);
    if let Cap::MemoryObject { ptr, .. } = cap {
        list::push(s, object::mappings_head(Obj(ptr)), rec, LINKS);
    }
    if library.is_some() {
        space::set_library(s, base, a.va);
    }
    Ok(m)
}

/// Checks an executable map of the library's object `o` against its rules
/// (module docs, "The kernel interface library"), and returns the slot of
/// the original its copy goes under: the exact code segment, at a nonzero
/// address, and an original that names `o`. Otherwise "invalid argument".
fn library_parent<S: VmStore>(s: &S, o: Obj, a: &MapArgs) -> Result<SlotRef, Status> {
    let (first, pages) = object::library_code(s, o).ok_or(Status::InvalidArgument)?;
    if a.va == 0 || a.offset != first || a.pages != pages {
        return Err(Status::InvalidArgument);
    }
    let parent = s.library_original().ok_or(Status::InvalidArgument)?;
    match slot::cap(&s.slots(), parent) {
        Cap::MemoryObject {
            ptr, binding: None, ..
        } if ptr == o.0 => Ok(parent),
        _ => Err(Status::InvalidArgument),
    }
}

/// The range `[start, end)` of `space`'s executable library mapping, if it
/// has one ([`space::library`]).
pub fn library_range<M: PhysWords>(mem: &M, space: u64) -> Option<(u64, u64)> {
    let start = space::library(mem, space);
    if start == 0 {
        return None;
    }
    space::containing(mem, space, start).map(|(_, r)| (r.va, r.end()))
}

/// The dead records Map frees in its own range before it refuses "busy".
const MAP_FREES: u32 = 16;

/// Whether no record of `space` overlaps `[va, end)`, once the dead ones
/// there whose slot has emptied are freed (module docs, "Reaping"): at most
/// [`MAP_FREES`] of them, each a tree removal, so the walk is bounded. A
/// live or dying record there, a dead one whose slot still holds a zombie,
/// or more dead ones than the bound, and the range is busy; a call made
/// again goes on freeing. Freeing a dead record changes nothing a caller
/// can see, so a refusal still changes nothing.
fn clear_range<S: VmStore>(s: &mut S, space: u64, va: u64, end: u64) -> bool {
    let mut at = space::containing(s, space, va)
        .map(|(m, _)| m)
        .or_else(|| space::ceiling(s, space, va));
    let mut freed = 0;
    while let Some(m) = at {
        let r = read(s, m);
        if r.va >= end {
            return true;
        }
        if !r.flags.dead || !slot::is_empty(&s.slots(), SlotRef(m.0 + SLOT)) || freed == MAP_FREES {
            return false;
        }
        at = space::next(s, m);
        free(s, space, m);
        freed += 1;
    }
    true
}

/// The default fetch timeout of the pager-backed object a mapping of `o`
/// takes its pages from (K52): `o`'s own, or a clone's root's; `None` if
/// its pages come from no pager-backed object.
fn default_timeout<M: PhysWords>(mem: &M, o: &object::ObjRec) -> Option<u64> {
    match o.flags.kind {
        Kind::PagerBacked => Some(o.param),
        Kind::Anonymous if o.root != 0 && !o.flags.root_destroyed => {
            let r = object::read(mem, Obj(o.root))?;
            (r.flags.kind == Kind::PagerBacked).then_some(r.param)
        }
        _ => None,
    }
}

/// One step of the unbind of the mapping copy in `slot` (module docs):
/// clears up to [`UNBIND_UNITS`] units of the range's entries, from the
/// cursor, each invalidated in the TLB before the next, and returns
/// [`Unbound::More`] until the range is clear. The last step takes the
/// record out of its object's list, marks it dead and puts it on the reap
/// list: [`Unbound::Done`], and `kcap` removes the copy.
///
/// The first step marks the record dying, so from then on a fault in the
/// range is an unmapped fault and makes no entry: the cursor's walk never
/// leaves one behind it. Every entry is cleared and invalidated, with the
/// `DSB ISH` after its `TLBI` complete, before the frame it mapped can be
/// freed (kernel specification, "Copy-on-write clones"). A thread running
/// in the space needs no stall: an access after its entry is cleared
/// faults, looks the mapping up again under the lock, and finds it dying
/// (kernel specification, "Kernel bindings that hold capabilities").
pub fn unbind_step<S: VmStore>(s: &mut S, slot: SlotRef) -> Unbound {
    let m = Map(slot.0 - SLOT);
    let mut r = read(s, m);
    // Never dead here: only this function's last step marks a record dead,
    // and it returns `Done`, after which `kcap` empties the copy's slot or
    // makes it a zombie, which is no binding. A killed clone's caps phase
    // only clears entries before it deletes the copy ([`crate::destroy`],
    // phase 10). The return is defensive.
    debug_assert!(!r.flags.dead, "a dead mapping's copy unbound again");
    if r.flags.dead {
        return Unbound::Done(1);
    }
    let (done, units) = clear_step(s, m);
    if !done {
        return Unbound::More(units);
    }
    if let Some(Target::Object(o)) = target(s, m) {
        // An op walking the object's mappings moves past it first (K23).
        crate::range::leaving(s, o, m);
        list::remove(s, object::mappings_head(o), m.0, LINKS);
    }
    r = read(s, m);
    r.flags.dead = true;
    r.flags.reaping = true;
    write(s, m, &r);
    push_reap(s, m);
    Unbound::Done(units)
}

/// One step of clearing the record `m`'s entries (module docs, "Unmap and
/// the unbind"): the first marks it dying; each clears up to
/// [`UNBIND_UNITS`] units from its cursor, each entry invalidated before
/// the next. Returns whether the range is clear, and the units it took, at
/// least 1. The record stays in its object's list: [`unbind_step`] takes
/// it out once its copy goes, and a killed clone's teardown clears its
/// mappings before it deletes their copies ([`crate::destroy`]).
pub fn clear_step<S: VmStore>(s: &mut S, m: Map) -> (bool, u32) {
    let mut r = read(s, m);
    if !r.flags.dying {
        r.flags.dying = true;
        r.cursor = r.va;
        set_flags(s, m, r.flags);
    }
    let end = r.end();
    let t = s.tables();
    let tables = space::tables::<S>(&t, r.space);
    let mut units = 0u32;
    while units < UNBIND_UNITS && r.cursor < end {
        let scan = tables.scan(r.cursor, end, UNBIND_UNITS - units);
        units = units.saturating_add(scan.visits.max(1));
        if let Some((lv, leaf)) = scan.leaf {
            // The leaf `scan` found, whole: never refused.
            let cleared = tables.unmap(lv, leaf.size(), &mut |_, _| {});
            debug_assert!(cleared.is_ok(), "the entry at {lv:#x}: {cleared:?}");
            s.invalidate(r.space, lv);
            units = units.saturating_add(1);
        }
        r.cursor = scan.resume;
    }
    s.write(m.0 + CURSOR, r.cursor);
    (r.cursor >= end, units.max(1))
}

/// Whether the record `m`'s entries are all cleared ([`clear_step`]).
pub fn cleared<M: PhysWords>(mem: &M, m: Map) -> bool {
    let r = read(mem, m);
    r.flags.dying && r.cursor >= r.end()
}

fn push_reap<S: VmStore>(s: &mut S, m: Map) {
    let head = s.reap_head();
    s.write(m.0 + LINKS, 0);
    s.write(m.0 + LINKS + 8, head);
    if head != 0 {
        s.write(head + LINKS, m.0);
    }
    s.set_reap_head(m.0);
}

fn unlink_reap<S: VmStore>(s: &mut S, m: Map) {
    let prev = s.read(m.0 + LINKS);
    let next = s.read(m.0 + LINKS + 8);
    if prev == 0 {
        s.set_reap_head(next);
    } else {
        s.write(prev + LINKS + 8, next);
    }
    if next != 0 {
        s.write(next + LINKS, prev);
    }
    s.write(m.0 + LINKS, 0);
    s.write(m.0 + LINKS + 8, 0);
}

/// Frees the record `m` of `space`, whose slot is empty: out of the tree,
/// off the reap list, back to its slab page.
pub(crate) fn free<S: VmStore>(s: &mut S, space: u64, m: Map) {
    let r = read(s, m);
    debug_assert!(slot::is_empty(&s.slots(), SlotRef(m.0 + SLOT)));
    space::remove(s, space, m);
    if r.flags.reaping {
        unlink_reap(s, m);
    }
    slab::give(s, m.0);
}

/// Frees up to [`REAP_VISITS`] dead records whose slots have emptied (module
/// docs). The kernel calls it after each capability operation; one whose
/// slot still holds a zombie stays, and its deleter steps it to its end.
pub fn reap<S: VmStore>(s: &mut S) {
    let mut at = s.reap_head();
    for _ in 0..REAP_VISITS {
        if at == 0 {
            return;
        }
        let next = s.read(at + LINKS + 8);
        if slot::is_empty(&s.slots(), SlotRef(at + SLOT)) {
            let space = s.read(at + SPACE);
            free(s, space, Map(at));
        }
        at = next;
    }
}

/// One `kcap` unit on the record `m` of `space`, for a drain (module docs):
/// a descendant of its copy deleted, or a step of deleting the copy, or,
/// once its slot is empty, the record freed.
pub fn step_record<S: VmStore>(s: &mut S, space: u64, m: Map) {
    let rs = SlotRef(m.0 + SLOT);
    let mut slots = s.slots();
    let mut hooks = s.hooks();
    if let Some(d) = mdb::first_child(&slots, rs) {
        delete::delete_unit(&mut slots, &mut hooks, d);
    } else if !slot::is_empty(&slots, rs) {
        delete::delete_unit(&mut slots, &mut hooks, rs);
    } else {
        free(s, space, m);
    }
}

/// Unmaps every mapping inside `pages` pages from `va` of the address
/// space whose capability is `space`, which needs the write right (module
/// docs). A range that would cut a mapping, or that touches the space's
/// executable library mapping, is refused, with nothing changed ("invalid
/// argument"). Each mapping's copy has its descendants
/// revoked, then is deleted, its unbind clearing its entries, then its
/// record is freed. On [`Preempted`] the call is made again: each mapping
/// keeps its own progress, and those already gone are gone, so it goes on.
pub fn unmap<S: VmStore, P: Pending>(
    s: &mut S,
    space: &Cap,
    va: u64,
    pages: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let end = match args::address_range(va, pages) {
        Ok(e) => e,
        Err(e) => return Ok(Err(e)),
    };
    let base = match *space {
        Cap::AddressSpace { base, rights } if rights.contains(Rights::WRITE) => base,
        Cap::AddressSpace { .. } => return Ok(Err(Status::MissingRight)),
        Cap::Null => return Ok(Err(Status::InvalidCapability)),
        _ => return Ok(Err(Status::WrongKind)),
    };
    // The library's code stays mapped while the space exists (ADR 0059,
    // rule 3).
    if library_range(s, base).is_some_and(|(lo, hi)| va < hi && lo < end) {
        return Ok(Err(Status::InvalidArgument));
    }
    // Only the two ends can cut a mapping.
    let cuts_start = space::containing(s, base, va).is_some_and(|(_, r)| r.va < va);
    let cuts_end = space::containing(s, base, end - PAGE_SIZE).is_some_and(|(_, r)| r.end() > end);
    if cuts_start || cuts_end {
        return Ok(Err(Status::InvalidArgument));
    }
    while let Some(m) = space::ceiling(s, base, va).filter(|&m| read(s, m).va < end) {
        let rs = SlotRef(m.0 + SLOT);
        let mut slots = s.slots();
        let mut hooks = s.hooks();
        delete::revoke(&mut slots, &mut hooks, rs, budget)?;
        delete::delete(&mut slots, &mut hooks, rs, budget)?;
        free(s, base, m);
        budget.tick(1)?;
    }
    Ok(Ok(()))
}

/// What a listed mapping's flags word says (K41): the rights in bits 0 to
/// 2, the object's kind in bits 4 to 7 (1 anonymous, 2 pager-backed, 3
/// contiguous, 4 device memory), immutability in bit 8, a destroyed object
/// in bit 9 and one still being made in bit 10.
pub mod listed {
    pub const KIND_SHIFT: u32 = 4;
    pub const ANONYMOUS: u64 = 1;
    pub const PAGER_BACKED: u64 = 2;
    pub const CONTIGUOUS: u64 = 3;
    pub const DEVICE: u64 = 4;
    pub const IMMUTABLE: u64 = 1 << 8;
    pub const DESTROYED: u64 = 1 << 9;
    pub const BEING_MADE: u64 = 1 << 10;
}

/// One listed mapping: its address, length in pages, offset in the object,
/// flags ([`listed`]), fetch timeout and its pager's badge, six words, as a
/// listing call writes them into the caller's IPC buffer (K41).
pub type Description = [u64; 6];

/// The records one listing call visits at most: those it lists, and up to
/// as many again that it skips, dying or dead ones waiting to be freed.
pub const LIST_VISITS: usize = 2 * MAX_LISTED;

/// What one listing call found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listing {
    /// The descriptions written.
    pub count: usize,
    /// The cursor for the next call: the address of the next record not
    /// yet visited, or 0 at the end. A call that visited
    /// [`LIST_VISITS`] records stops there, so it may list none and still
    /// return a cursor: the caller goes on until the cursor is 0.
    pub next: u64,
    /// The first listed record, for the capability the call may yield.
    pub first: Option<Map>,
}

/// Lists the live mappings of `space` from the address `cursor` on, as many
/// as `out` holds, up to [`MAX_LISTED`] (K41). Bounded: each call visits at
/// most [`LIST_VISITS`] records, whatever the space holds, and stops at the
/// first record it didn't visit, live or not. Results may change between
/// calls unless the space's threads are stopped.
pub fn list<S: VmStore>(s: &S, space: u64, cursor: u64, out: &mut [Description]) -> Listing {
    let max = out.len().min(MAX_LISTED);
    let mut at = space::ceiling(s, space, cursor);
    let mut count = 0;
    let mut first = None;
    let mut visits = 0;
    while let Some(m) = at {
        let r = read(s, m);
        if visits == LIST_VISITS {
            return Listing {
                count,
                next: r.va,
                first,
            };
        }
        visits += 1;
        if !r.flags.dying {
            if count == max {
                return Listing {
                    count,
                    next: r.va,
                    first,
                };
            }
            first = first.or(Some(m));
            out[count] = describe(s, m, &r);
            count += 1;
        }
        at = space::next(s, m);
    }
    Listing {
        count,
        next: 0,
        first,
    }
}

fn describe<S: VmStore>(s: &S, m: Map, r: &MapRec) -> Description {
    let mut flags = r.flags.rights_word();
    let mut badge = 0;
    match target(s, m) {
        Some(Target::Object(obj)) => {
            badge = crate::pager::endpoint_badge(s, obj);
            if let Some(o) = object::read(s, obj) {
                let kind = match o.flags.kind {
                    Kind::Anonymous => listed::ANONYMOUS,
                    Kind::PagerBacked => listed::PAGER_BACKED,
                    Kind::Contiguous => listed::CONTIGUOUS,
                };
                flags |= kind << listed::KIND_SHIFT;
                if o.flags.immutable {
                    flags |= listed::IMMUTABLE;
                }
                if o.flags.destroyed {
                    flags |= listed::DESTROYED;
                }
                if o.flags.being_made {
                    flags |= listed::BEING_MADE;
                }
            }
        }
        Some(Target::Device { .. }) => flags |= listed::DEVICE << listed::KIND_SHIFT,
        None => {}
    }
    // A pager-backed object's badge is its pager endpoint copy's, which
    // its page requests carry; any other mapping's is 0.
    [r.va, r.pages, r.offset, flags, r.timeout, badge]
}

/// Gives the caller a capability to the object the listed mapping `m`
/// maps, in the empty slot `dst`: a child of the mapping's own copy, with
/// the mapping's rights (K42). So revoking the object's capability,
/// unmapping, or destroying the space takes it back. A mapping whose
/// object is destroyed or still being made yields none: "object
/// destroyed" or "busy". The space's executable library mapping yields
/// none either, "invalid argument" with nothing changed: its copy is a
/// child of the library's original, which no holder's revocation reaches
/// and Unmap refuses (module docs), so a capability made from it would
/// outlive every revocation a process can make (ADR 0049, rule 4). Its
/// read-only mappings yield as any other does.
pub fn yield_cap<S: VmStore>(s: &mut S, m: Map, dst: SlotRef) -> Result<(), Status> {
    let r = read(s, m);
    if r.flags.dying {
        return Err(Status::ObjectDestroyed);
    }
    if let Some(Target::Object(o)) = target(s, m) {
        if r.flags.exec && object::library_code(s, o).is_some() {
            return Err(Status::InvalidArgument);
        }
        let o = object::read(s, o).ok_or(Status::ObjectDestroyed)?;
        object::live(&o)?;
    }
    let mut mask = Rights::READ;
    if r.flags.write {
        mask = mask.union(Rights::WRITE);
    }
    ops::mint(
        &mut s.slots(),
        SlotRef(m.0 + SLOT),
        dst,
        mask,
        MintData::None,
    )
    .map_err(cap_status)
}
