// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Long operations on a range of a memory object, and helping them (ADR
//! 0057, rule 8; ADR 0052, rule 2; kernel specification, "The kernel lock
//! and long operations", K23, K45, K48).
//!
//! **One op an object.** A memory object has at most one long operation in
//! progress, in its op record ([`crate::object::Op`]): the operation and its
//! phase, its range of pages, and its cursor. Anything that would change
//! the object's pages or mappings in an op's range runs that op first,
//! under its own budget ([`help`]): another long operation on the object,
//! a pager call, and a fault that would map a page in the range
//! ([`covers`]). A system call stopped there is made again from its `SVC`;
//! a fault returns to EL0 and is taken again, with the fetch timeout its
//! first attempt armed, so helping can't keep it from timing out. Word
//! waits and wakes change neither, and don't help.
//!
//! **The ops.** Evict, Clean and Query with clearing on a pager-backed
//! object; Decommit and the copy-on-write break on an anonymous one; and
//! Clone's two phases on the object cloned ([`crate::clone`]). Each runs in
//! two phases:
//!
//! 1. the walk of the object's mappings, then of the mappings of the
//!    objects that read through it (ADR 0057, rule 8): each mapping's
//!    entries for pages of the range, over the page tables present only,
//!    one table visited or entry changed a unit, each changed entry
//!    invalidated before the next. A reader's entry is changed only if it
//!    maps a frame the reader doesn't hold itself, so a page it has
//!    written stays. Evict clears the entries of every page in the range,
//!    pinned ones included: the pin keeps the frame resident, not its
//!    entries, and an IPC buffer unregistered between the two phases
//!    unpins its page, which the second phase then frees, so it must be
//!    mapped nowhere by then; the next access maps a page that stayed
//!    again. Clean makes them read-only, so the next write marks the page
//!    dirty again; Query clears their access flag, so the next access sets
//!    it again (K48); Decommit clears the entries as Evict does; the
//!    copy-on-write break clears its page's entries; Clone makes the
//!    range read-only, so a write after it copies.
//! 2. the walk of the object's index over the range, one node visited or
//!    entry changed a unit, over the nodes present only. Evict frees each
//!    resident page that is clean and isn't pinned, and drops each pending
//!    page, whose waiters repeat their access and send a new request once
//!    the op has ended (K45). A page dirty when the second phase reaches it
//!    stays resident, mapped nowhere, so a write made after the pager's
//!    last Clean is never lost: phase 1 left every entry of the range
//!    invalid, and any access since helped the op first, so the dirty bit
//!    read here is the page's last. Clean clears the dirty bits; Decommit frees each page
//!    the object owns that isn't pinned and drops its share of each shared
//!    one (K47); the copy-on-write break drops the object's share of the
//!    old frame; Clone copies each entry into the clone. Query has no
//!    second phase: its first unit computed its accessed mask, cleared the
//!    index's accessed bits, and stored the mask in the op record.
//!
//! So an op's cost follows the tables and nodes present, never the range's
//! length (kernel specification, "Long operations"). Each unit records its
//! cursor before the budget may stop it. A mapping that leaves its
//! object's list while it is the cursor moves the cursor on first
//! ([`leaving`]), and so does a reader that leaves its root's list
//! ([`reader_leaving`]). A read-through clone's cut keeps its cursor in
//! the clone's record, apart from any op, and walks its mappings with the
//! same unit ([`walk_mapping`]; [`crate::reader`]; K78).
//!
//! **Its end.** Evict and Clean end with their op record cleared, so a call
//! made again starts afresh, which finds nothing left to do. Query with
//! clearing ends with its accessed mask held in the record until a Query
//! with clearing of the same range collects it, whoever calls; another op
//! on the object discards it, which loses only a hint. The accessed mask
//! is the one destructive read, so only it is kept: the dirty and resident
//! masks are read from the index when the result is collected, so a caller
//! that collects a result another left behind is never told that a page
//! dirtied or supplied since is clean or absent.

use kcap::preempt::{Budget, Pending, Preempted};
use kmem::desc::{self, UserPerm};

use crate::index::{self, Entry};
use crate::job;
use crate::mapping;
use crate::object::{self, Op};
use crate::pager::{self, QueryMasks};
use crate::store::VmStore;
use crate::{Map, Obj, PAGE_SIZE, PhysWords, Share, list, share, space};

/// The operations, in bits 0 to 7 of the op word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Evict,
    Clean,
    QueryClear,
    /// The copy-on-write break of one page of an anonymous object with
    /// other mappings: the argument is the share record whose frame the
    /// page left, or 0 for a page read through from a root, and the first
    /// result word that old frame.
    CowBreak,
    Decommit,
    /// Clone of an anonymous object: the argument is the clone being made.
    Clone,
}

impl Kind {
    const fn code(self) -> u64 {
        match self {
            Kind::Evict => 1,
            Kind::Clean => 2,
            Kind::QueryClear => 3,
            Kind::CowBreak => 4,
            Kind::Decommit => 5,
            Kind::Clone => 6,
        }
    }

    const fn from_code(c: u64) -> Option<Kind> {
        match c {
            1 => Some(Kind::Evict),
            2 => Some(Kind::Clean),
            3 => Some(Kind::QueryClear),
            4 => Some(Kind::CowBreak),
            5 => Some(Kind::Decommit),
            6 => Some(Kind::Clone),
            _ => None,
        }
    }
}

/// An op's phase, in bits 8 to 15 of the op word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// The walk of the object's mappings.
    Mappings,
    /// The walk of the object's index.
    Pages,
    /// Done, with a result held for whoever collects it.
    Held,
}

impl Phase {
    const fn code(self) -> u64 {
        match self {
            Phase::Mappings => 1,
            Phase::Pages => 2,
            Phase::Held => 3,
        }
    }

    const fn from_code(c: u64) -> Phase {
        match c {
            1 => Phase::Mappings,
            2 => Phase::Pages,
            _ => Phase::Held,
        }
    }
}

/// An op record, decoded: `None` for no op.
pub fn decode(op: &Op) -> Option<(Kind, Phase)> {
    Some((
        Kind::from_code(op.what & 0xff)?,
        Phase::from_code((op.what >> 8) & 0xff),
    ))
}

pub(crate) const fn word(k: Kind, p: Phase) -> u64 {
    k.code() | p.code() << 8
}

/// The units one index walk of an op visits before it counts them.
const VISITS: u32 = 16;

/// Whether `o` has an op in progress whose range holds `page`: a fault
/// that would map the page helps it first.
pub fn covers<M: PhysWords>(mem: &M, o: Obj, page: u64) -> bool {
    let op = object::op(mem, o);
    matches!(decode(&op), Some((_, Phase::Mappings | Phase::Pages)))
        && op.first <= page
        && page < op.end
}

/// Whether `o` has an op in progress whose range meets `[first, end)`.
fn meets<M: PhysWords>(mem: &M, o: Obj, first: u64, end: u64) -> bool {
    let op = object::op(mem, o);
    matches!(decode(&op), Some((_, Phase::Mappings | Phase::Pages)))
        && op.first < end
        && first < op.end
}

/// Runs `o`'s op in progress, if its range meets `[first, end)`, to its
/// end, under `budget` (module docs).
pub fn help<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    first: u64,
    end: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    if meets(s, o, first, end) {
        run(s, o, budget)?;
    }
    Ok(())
}

/// Runs `o`'s op in progress, whatever its range, to its end.
pub fn run<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    while step(s, o, budget)? {}
    Ok(())
}

/// One unit of `o`'s op, then the budget's tick: true while the op goes
/// on. On [`Preempted`] the unit is done and its cursor recorded.
pub fn step<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    budget: &mut Budget<P>,
) -> Result<bool, Preempted> {
    let mut op = object::op(s, o);
    let Some((kind, phase)) = decode(&op) else {
        return Ok(false);
    };
    let units = match phase {
        Phase::Held => return Ok(false),
        Phase::Mappings => mappings_unit(s, o, kind, &mut op),
        Phase::Pages => pages_unit(s, o, kind, &mut op),
    };
    let more = decode(&op).is_some_and(|(_, p)| p != Phase::Held);
    object::set_op(s, o, &op);
    // The unit that ends the op takes no preemption point: a call stopped
    // there would be made again, and start the op afresh.
    if more {
        budget.tick(units.max(1))?;
    }
    Ok(more)
}

/// Starts an op of `kind` over `[first, end)` on `o`, after running any op
/// in progress to its end, and runs it to its end. A call made again,
/// which finds its own op in progress, goes on with it.
fn start_and_run<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    kind: Kind,
    first: u64,
    end: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let op = object::op(s, o);
    let ours = matches!(decode(&op), Some((k, Phase::Mappings | Phase::Pages)) if k == kind)
        && op.first == first
        && op.end == end;
    if !ours {
        run(s, o, budget)?;
        begin(s, o, kind, first, end, 0);
        // Starting costs a unit, so a call made again after it goes on.
        budget.tick(1)?;
    }
    run(s, o, budget)
}

/// Starts an op of `kind` over `[first, end)` on `o`, which has none, with
/// the argument `arg`: its first phase, the walk of `o`'s own mappings.
pub(crate) fn begin<M: PhysWords>(mem: &mut M, o: Obj, kind: Kind, first: u64, end: u64, arg: u64) {
    let head = mem.read(object::mappings_head(o));
    object::set_op(
        mem,
        o,
        &Op {
            what: word(kind, Phase::Mappings),
            first,
            end,
            cursor_obj: o.0,
            cursor_map: head,
            cursor_at: 0,
            arg,
            ..Op::default()
        },
    );
}

/// Whether `o` has an op in progress, of any kind.
pub fn busy<M: PhysWords>(mem: &M, o: Obj) -> bool {
    matches!(
        decode(&object::op(mem, o)),
        Some((_, Phase::Mappings | Phase::Pages))
    )
}

/// Decommit (ADR 0057, rule 8; kernel specification, "Decommit"; K45, K47)
/// of `[first, end)` of the anonymous object `o`: unmaps the range's pages
/// in every mapping of the object, then frees the pages it owns but pinned
/// ones, which stay resident, and drops its share of the pages it shares. It touches only the
/// object's own entries, so a clone's decommit never reaches its root's
/// pages or requests. Made again from its `SVC` after [`Preempted`].
pub fn decommit<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    first: u64,
    end: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    start_and_run(s, o, Kind::Decommit, first, end, budget)
}

/// Evict (ADR 0057, rule 8; K45): unmaps the range's pages everywhere they
/// are mapped, then frees the clean ones but pinned ones, and drops
/// pending ones. Pinned and dirty pages stay resident; a dirty one is the
/// pager's to Clean and write back first (module docs; K48).
pub fn evict<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    first: u64,
    end: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    start_and_run(s, o, Kind::Evict, first, end, budget)
}

/// Clean (ADR 0057, rule 8; K48): makes the range's mapped entries
/// read-only, then clears its pages' dirty bits, so a write after it marks
/// a page dirty again. The pager calls Clean, then writes the pages back:
/// a write during or after the write-back marks its page dirty again. The
/// other order loses a write made between the write-back and the Clean.
pub fn clean<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    first: u64,
    end: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    start_and_run(s, o, Kind::Clean, first, end, budget)
}

/// Query with clearing (K48; module docs): the accessed mask of `count`
/// pages from `first`, computed and the index's accessed bits cleared in
/// the op's first unit, then every entry mapping them rewritten with its
/// access flag clear. A call that finds the op on the same range, in
/// progress or done, finishes it and returns its stored accessed mask,
/// whoever started it, with the dirty and resident masks as the index
/// holds them now.
pub fn query_clear<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<QueryMasks, Preempted> {
    let end = first + count;
    let op = object::op(s, o);
    let ours =
        matches!(decode(&op), Some((Kind::QueryClear, _))) && op.first == first && op.end == end;
    if !ours {
        // Another op first; a held result nobody collected is dropped.
        if matches!(decode(&op), Some((_, Phase::Held))) {
            object::set_op(s, o, &Op::default());
        }
        run(s, o, budget)?;
        let q = pager::query_masks(s, o, first, count, true);
        begin(s, o, Kind::QueryClear, first, end, 0);
        let mut op = object::op(s, o);
        op.result = [0, q.accessed];
        object::set_op(s, o, &op);
        budget.tick(1)?;
    }
    run(s, o, budget)?;
    let op = object::op(s, o);
    object::set_op(s, o, &Op::default());
    // Read now, not kept: never older than this call (module docs).
    let now = pager::query_masks(s, o, first, count, false);
    Ok(QueryMasks {
        dirty: now.dirty,
        accessed: op.result[1],
        resident: now.resident,
    })
}

/// The pages of `[first, end)` that the mapping `r` maps, as a range of its
/// addresses, or `None` if it maps none of them.
fn window(r: &mapping::MapRec, first: u64, end: u64) -> Option<(u64, u64)> {
    let lo = first.max(r.offset);
    let hi = end.min(r.offset + r.pages);
    (lo < hi).then(|| {
        (
            r.va + (lo - r.offset) * PAGE_SIZE,
            r.va + (hi - r.offset) * PAGE_SIZE,
        )
    })
}

/// The range `[first, end)` of the root `o`'s pages, as pages of its
/// reader `c`, which reads through from `c.root_offset`: `None` if it
/// reads none of them.
fn reader_range<M: PhysWords>(mem: &M, c: Obj, first: u64, end: u64) -> Option<(u64, u64)> {
    let r = object::read(mem, c)?;
    let lo = first.max(r.root_offset) - r.root_offset;
    let hi = end
        .min(r.root_offset.saturating_add(r.size))
        .saturating_sub(r.root_offset);
    (lo < hi).then_some((lo, hi))
}

/// The walk of mappings moves to the next list (module docs, phase 1):
/// from the object's own mappings to its first reader's, and from a
/// reader's to the next reader's; `cursor_obj` 0 when every list is
/// walked.
fn next_list<M: PhysWords>(mem: &M, o: Obj, op: &mut Op) {
    let next = if op.cursor_obj == o.0 {
        mem.read(object::readers_head(o))
    } else {
        list::next(mem, op.cursor_obj, object::READER_LINKS_AT)
    };
    op.cursor_obj = next;
    op.cursor_map = if next == 0 {
        0
    } else {
        mem.read(object::mappings_head(Obj(next)))
    };
    op.cursor_at = 0;
}

/// One unit of the walk of the mappings of `o` and of its readers (module
/// docs, phase 1), changing each entry as `kind` says. Returns its units,
/// and whether the walk is done. An object's teardown walks its own
/// mappings with it ([`crate::destroy`]); it meets no reader, since each
/// reader holds a copy of one of its capabilities (K78).
pub(crate) fn walk_unit<S: VmStore>(s: &mut S, o: Obj, kind: Kind, op: &mut Op) -> (u32, bool) {
    if op.cursor_obj == 0 {
        return (1, true);
    }
    let m = op.cursor_map;
    if m == 0 {
        next_list(s, o, op);
        return (1, op.cursor_obj == 0);
    }
    let reader = (op.cursor_obj != o.0).then_some(Obj(op.cursor_obj));
    let range = match reader {
        Some(c) => reader_range(s, c, op.first, op.end),
        None => Some((op.first, op.end)),
    };
    let (units, done) = walk_mapping(s, Map(m), range, reader, kind, &mut op.cursor_at);
    if done {
        op.cursor_map = list::next(s, m, mapping::LINKS);
        op.cursor_at = 0;
    }
    (units, false)
}

/// One unit of the walk of one mapping `m`, from the address `*at`, over
/// the pages `range` of the object it maps (`None` for none), changing
/// each entry as `kind` says (module docs, phase 1): one `scan` of up to
/// [`VISITS`] tables, and the entry it finds, if any. A reader's entry,
/// when `reader` names the object `m` maps, is changed only where it maps
/// a frame the reader doesn't hold itself. Returns its units, and whether
/// the mapping is done; otherwise `*at` is where the next unit goes on.
/// Root ops and a read-through clone's cut ([`crate::reader`]; K78) share
/// it.
pub(crate) fn walk_mapping<S: VmStore>(
    s: &mut S,
    m: Map,
    range: Option<(u64, u64)>,
    reader: Option<Obj>,
    kind: Kind,
    at: &mut u64,
) -> (u32, bool) {
    let r = mapping::read(s, m);
    let Some((lo, hi)) = range.and_then(|(f, e)| window(&r, f, e)) else {
        return (1, true);
    };
    let from = (*at).max(lo);
    let t = s.tables();
    let tables = space::tables::<S>(&t, r.space);
    let scan = tables.scan(from, hi, VISITS);
    let mut units = scan.visits.max(1);
    if let Some((va, leaf)) = scan.leaf {
        // User tables hold page leaves only (`crate::fault::map_page`):
        // `scan` steps over a block that starts before its range, which a
        // block here would make Clean and Evict miss.
        debug_assert_eq!(leaf.size(), PAGE_SIZE, "a block at {va:#x}");
        let page = r.page_at(va);
        // A reader's entry is changed only where it maps what it reads
        // through, not a page it holds itself (module docs).
        let skip = reader.is_some_and(|c| {
            object::read(s, c)
                .and_then(|c| own_frame(s, &c, page))
                .is_some_and(|f| f == leaf.pa)
        });
        match kind {
            _ if skip => {}
            // A pinned page's entries go too: the pin keeps the frame, not
            // its entries, and the page may be unpinned before the second
            // phase, which then frees it (module docs).
            // The leaf `scan` found, whole, so its unmap is never refused;
            // the second phase frees frames only once every entry is clear.
            Kind::Evict | Kind::Decommit | Kind::CowBreak => {
                let cleared = tables.unmap(va, leaf.size(), &mut |_, _| {});
                debug_assert!(cleared.is_ok(), "the entry at {va:#x}: {cleared:?}");
                s.invalidate(r.space, va);
                units += 1;
            }
            // Read-only, or its access flag clear. A refused change, which
            // no leaf C15 writes can meet, clears the entry instead: the
            // next access refaults and helps, so the op's guarantee holds
            // either way, and no write is lost to a page left writable.
            Kind::Clone | Kind::Clean if leaf.el0_write => {
                let perm = UserPerm {
                    write: false,
                    exec: !leaf.uxn,
                };
                reperm_or_clear(&tables, va, &leaf, perm, leaf.access_flag);
                s.invalidate(r.space, va);
                units += 1;
            }
            Kind::QueryClear if leaf.access_flag => {
                let perm = UserPerm {
                    write: leaf.el0_write,
                    exec: !leaf.uxn,
                };
                reperm_or_clear(&tables, va, &leaf, perm, false);
                s.invalidate(r.space, va);
                units += 1;
            }
            _ => {}
        }
    }
    if scan.resume >= hi {
        (units, true)
    } else {
        *at = scan.resume;
        (units, false)
    }
}

/// Rewrites the user leaf at `va` with `perm` and access flag `af`, or, if
/// the tables refuse the change, clears it (module docs, phase 1). The
/// caller invalidates.
fn reperm_or_clear<T: kmem::table::PhysMem>(
    tables: &kmem::table::Tables<'_, T>,
    va: u64,
    leaf: &desc::Leaf,
    perm: UserPerm,
    af: bool,
) {
    let changed = tables.change(va, |old, level| desc::user_reperm(old, level, perm, af));
    debug_assert!(changed.is_ok(), "the entry at {va:#x}: {changed:?}");
    if changed.is_err() {
        let _ = tables.unmap(va, leaf.size(), &mut |_, _| {});
    }
}

/// The frame the object `c` holds itself for page `page`, owned or shared:
/// not one it reads through.
pub(crate) fn own_frame<M: PhysWords>(mem: &M, c: &object::ObjRec, page: u64) -> Option<u64> {
    match index::lookup(mem, &c.index, page) {
        Entry::Resident { frame, .. } => Some(frame),
        Entry::Shared(sh) => Some(share::read(mem, Share(sh)).frame),
        _ => None,
    }
}

/// One unit of the walk of `o`'s mappings and its readers' (module docs,
/// phase 1). Returns its units.
fn mappings_unit<S: VmStore>(s: &mut S, o: Obj, kind: Kind, op: &mut Op) -> u32 {
    let (units, done) = walk_unit(s, o, kind, op);
    if done {
        // Every mapping walked.
        if kind == Kind::QueryClear {
            op.what = word(kind, Phase::Held);
        } else {
            op.what = word(kind, Phase::Pages);
            op.cursor_at = op.first;
        }
    }
    units
}

/// One unit of the walk of `o`'s index (module docs, phase 2). Returns its
/// units.
fn pages_unit<S: VmStore>(s: &mut S, o: Obj, kind: Kind, op: &mut Op) -> u32 {
    let Some(mut rec) = object::read(s, o) else {
        *op = Op::default();
        return 1;
    };
    match kind {
        // Every entry that mapped the old frame is gone: the share is
        // dropped, and the frame freed with its last (K47).
        Kind::CowBreak => {
            if op.arg != 0 {
                share::release(s, Share(op.arg));
            }
            *op = Op::default();
            return 1;
        }
        Kind::Clone => return crate::clone::copy_unit(s, o, op),
        _ => {}
    }
    let n = index::next(s, &rec.index, op.cursor_at, op.end, VISITS);
    let units = n.visits.max(1);
    let Some((page, e)) = n.found else {
        if n.resume >= op.end {
            // The op is done.
            *op = Op::default();
        } else {
            op.cursor_at = n.resume;
        }
        return units;
    };
    op.cursor_at = page + 1;
    match (kind, e) {
        // A dirty page stays: a write since the pager's last Clean is
        // never lost (module docs).
        (
            Kind::Evict,
            Entry::Resident {
                frame,
                pins: 0,
                dirty: false,
                ..
            },
        ) => {
            let _ = index::set(s, rec.job, &mut rec.index, page, Entry::Absent);
            object::set_index_root(s, o, &rec.index);
            job::give_frame(s, rec.job, frame);
            object::add_resident(s, o, false);
        }
        (Kind::Evict, Entry::Pending(p)) => pager::drop_pending(s, crate::Pend(p)),
        (Kind::Decommit, Entry::Resident { frame, pins: 0, .. }) => {
            let _ = index::set(s, rec.job, &mut rec.index, page, Entry::Absent);
            object::set_index_root(s, o, &rec.index);
            job::give_frame(s, rec.job, frame);
            object::add_resident(s, o, false);
        }
        (Kind::Decommit, Entry::Shared(sh)) => {
            let _ = index::set(s, rec.job, &mut rec.index, page, Entry::Absent);
            object::set_index_root(s, o, &rec.index);
            share::release(s, Share(sh));
        }
        (Kind::Clean, Entry::Resident { dirty: true, .. }) => {
            let _ = index::update(s, &rec.index, page, |e| match e {
                Entry::Resident {
                    frame,
                    accessed,
                    pins,
                    ..
                } => Entry::Resident {
                    frame,
                    dirty: false,
                    accessed,
                    pins,
                },
                other => other,
            });
        }
        _ => {}
    }
    units + 1
}

/// The mapping `m` is leaving `o`'s list of mappings: an op whose cursor
/// it is moves on to the next first (module docs), `o`'s own, or its
/// root's walking `o`'s mappings as a reader's, and so does `o`'s cut of
/// its read-through ([`crate::reader`]; K78). The caller removes it
/// after.
pub fn leaving<M: PhysWords>(mem: &mut M, o: Obj, m: Map) {
    let Some(mut rec) = object::read(mem, o) else {
        return;
    };
    if rec.flags.cutting && rec.cut_map == m.0 {
        rec.cut_map = list::next(mem, m.0, mapping::LINKS);
        rec.cut_at = 0;
        object::write(mem, o, &rec);
    }
    let root = rec.root;
    for owner in [o.0, root] {
        if owner == 0 {
            continue;
        }
        let mut op = object::op(mem, Obj(owner));
        if op.what != 0 && op.cursor_obj == o.0 && op.cursor_map == m.0 {
            op.cursor_map = list::next(mem, m.0, mapping::LINKS);
            op.cursor_at = 0;
            object::set_op(mem, Obj(owner), &op);
        }
    }
}

/// The reader `c` is leaving its root `o`'s list of readers: an op of
/// `o`'s walking `c`'s mappings moves on to the next reader's first
/// (module docs). The caller removes it after.
pub fn reader_leaving<M: PhysWords>(mem: &mut M, o: Obj, c: Obj) {
    let mut op = object::op(mem, o);
    if op.what != 0 && op.cursor_obj == c.0 && c != o {
        let next = list::next(mem, c.0, object::READER_LINKS_AT);
        op.cursor_obj = next;
        op.cursor_map = if next == 0 {
            0
        } else {
            mem.read(object::mappings_head(Obj(next)))
        };
        op.cursor_at = 0;
        object::set_op(mem, o, &op);
    }
}
