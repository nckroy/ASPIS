// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Destroying a memory object, and killing its snapshot clones (ADR 0057,
//! rules 4 and 8; ADR 0054, rule 3; kernel specification, "Copy-on-write
//! clones", "Ending a job", K23, K29, K46, K78).
//!
//! **The teardown.** An object is torn down in phases, one unit a step,
//! its progress in its op record, which no operation uses once it is
//! destroyed:
//!
//! 1. **Mark**: destroyed, so every operation on it fails "object
//!    destroyed", a fault on its mappings is an unmapped fault, and a
//!    clone's fault through it sees the mark before anything of it is
//!    mapped (K46). Any op it had is dropped, and if a Clone was still
//!    making it, its source's op too.
//! 2. **Buffers**: each IPC buffer registered in it is unregistered, one a
//!    unit, before any page is freed ([`crate::buffer::unregister`]).
//! 3. **Walk**: every entry of its own mappings is cleared, over the page
//!    tables present ([`crate::range::walk_unit`]). So no entry maps a
//!    frame the teardown frees. It has no reader: each reader holds a copy
//!    of one of its capabilities, so its teardown begins only once every
//!    reader's copy is gone, and each copy's unbind cleared the reader's
//!    entries of its frames first ([`crate::reader`]; K46, K78).
//! 4. **Root**: an anonymous object's copy of its read-through root's
//!    capability, in its slot 1, is deleted, one [`kcap::delete::delete_unit`]
//!    a unit, which cuts its read-through ([`crate::reader`]). If that copy
//!    was the root's last capability, the root's zombie then sits in slot 1,
//!    and each later unit steps it, the root's own teardown included, until
//!    slot 1 is empty. A pager-backed object's slot 1 holds its pager
//!    endpoint's copy, which this phase leaves to its zombie's slots.
//! 5. **Clones**: its snapshot clones are killed, depth first (below).
//! 6. **Pending**: its pending-page records are finished, one a unit: a
//!    request is dropped, its frame freed, and its waiters repeat their
//!    access and meet the destroyed object ([`crate::pager::drain_unit`]).
//! 7. **Words**: each thread waiting on one of its words is woken "object
//!    destroyed", one a unit ([`crate::wordwait::drain_unit`]; K30). The
//!    mark keeps new waits out.
//! 8. **Pages**: each page it owns goes back to its job, and each share it
//!    holds is dropped, the frame going back to its own job with its last
//!    sharer (K47), one a unit, over the index nodes present; the nodes go
//!    as they empty.
//! 9. **Unlink**: it leaves its source's list of snapshot clones. Its
//!    root's list of readers it left in phase 4.
//! 10. **Caps** (a killed clone only): its mapping records' copies have
//!     their descendants deleted, then are deleted, and the records freed,
//!     so the ranges are free to map again (K42).
//!
//! An object whose last capability is gone has no mapping, no IPC buffer
//! and no reader, since each holds a copy of one of its capabilities, so
//! phases 2 and 3 find nothing, and phase 7 only waiters that began while
//! it had mappings; its zombie steps the teardown ([`drain_step`]).
//!
//! **Kills.** Destroying an anonymous original destroys its snapshot
//! clones, which may still have capabilities, mappings and IPC buffers
//! (ADR 0057, rule 4). The original's teardown walks its tree of clones
//! depth first, its cursor in its op record: each clone it reaches is
//! marked destroyed and killed, with the original as its killer; a killed
//! clone's own clones are reached before its own phases run, so every
//! level is killed top down and finished bottom up. Phases 2 to 8 of a
//! killed clone are its own, phase 4 included, which empties its slot 1
//! before its killer's phase 10 deletes its last mapping copy as a leaf;
//! anyone may step them: its killer, or its zombie if its last capability
//! goes meanwhile. Phases 9 and 10 are its
//! killer's, which keeps the walk's cursor right; until they are done the
//! clone's zombie, if it has one, helps its killer instead, and can't
//! finish, so the walk never meets a freed record. Before the killer
//! deletes a clone's last capability it marks the clone done, so that
//! deletion is a leaf step: the clone's drain then finds nothing left
//! ([`kcap::delete::delete_leaf`]).
//!
//! A clone that is tearing itself down, destroyed on its own and not
//! killed, when its original's walk reaches it, leaves the original's list
//! in that unit, and finishes its own teardown without the original: its
//! deletion steps it, or any operation that steps its zombie. The walk
//! doesn't help it, so no unit of a walk takes a unit of another object's
//! walk, and a chain of clones, each tearing itself down, nests
//! nothing: a unit's work and stack are bounded whatever the chain's depth
//! (kernel specification, "Zombies that drain first"). A clone destroyed
//! by a Clone that failed "no memory", whose teardown hasn't begun, is
//! killed like a live one.
//!
//! **Nesting.** A drain step nests at most one other object's teardown
//! through its kills: a killed clone's zombie, in phase 9 or 10, takes one
//! unit of its killer's teardown, whose walk is then in its clones phase.
//! Either unit takes at most one deletion unit: a leaf deletion, one of a
//! mapping copy's descendant, which has no drain (`caps_unit`), or, in a
//! clone's phase 4, one of its slot 1. That last may step its root's
//! zombie, whose own drain steps only the root's teardown: a root is
//! pager-backed or a boot object, never a clone, so it kills nothing, has
//! no reader, and its slot 1 holds only its pager endpoint's copy, whose
//! queue zombie has no slots. So no chain forms, and a step nests at most
//! five levels below an address space's drain (kernel specification,
//! "Zombies that drain first").

use kcap::SlotRef;
use kcap::delete;
use kcap::mdb;
use kcap::slot;

use crate::reader;

use crate::index::{self, Entry};
use crate::job;
use crate::mapping::{self, LINKS as MAP_LINKS};
use crate::object::{self, Kind, Op};
use crate::range;
use crate::store::VmStore;
use crate::{MAX_PAGES, Map, Obj, PhysWords, Share, list, share};

/// The op word's kind code for a teardown: no [`range::Kind`] has it, so
/// no range op, fault or call sees one in progress.
const TEARDOWN: u64 = 0x80;

/// A teardown's phase (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Buffers,
    Walk,
    Root,
    Clones,
    Pending,
    Words,
    Pages,
    Unlink,
    Caps,
    Done,
}

impl Phase {
    const fn code(self) -> u64 {
        match self {
            Phase::Buffers => 1,
            Phase::Walk => 2,
            Phase::Root => 3,
            Phase::Clones => 4,
            Phase::Pending => 5,
            Phase::Pages => 6,
            Phase::Unlink => 7,
            Phase::Caps => 8,
            Phase::Done => 9,
            Phase::Words => 10,
        }
    }

    const fn from_code(c: u64) -> Option<Phase> {
        match c {
            1 => Some(Phase::Buffers),
            2 => Some(Phase::Walk),
            3 => Some(Phase::Root),
            4 => Some(Phase::Clones),
            5 => Some(Phase::Pending),
            6 => Some(Phase::Pages),
            7 => Some(Phase::Unlink),
            8 => Some(Phase::Caps),
            9 => Some(Phase::Done),
            10 => Some(Phase::Words),
            _ => None,
        }
    }
}

const fn word(p: Phase) -> u64 {
    TEARDOWN | p.code() << 8
}

/// The teardown phase an op record holds, if it holds one.
pub fn phase(op: &Op) -> Option<Phase> {
    if op.what & 0xff != TEARDOWN {
        return None;
    }
    Phase::from_code((op.what >> 8) & 0xff)
}

/// The units one index walk of the pages phase visits.
const VISITS: u32 = 16;

/// Marks `o` destroyed (module docs, phase 1), killed by `killer` if it
/// isn't 0, and sets its teardown going. An op it had is dropped: a Clone
/// it was making leaves its clone to be killed; a copy-on-write break's
/// share is kept to drop once every entry is cleared.
fn mark<S: VmStore>(s: &mut S, o: Obj, killer: u64) {
    let Some(mut r) = object::read(s, o) else {
        return;
    };
    // Each reader holds a copy of one of its capabilities, and a killed
    // clone is never a root: nobody reads through an object whose teardown
    // begins (module docs, phase 3; K78).
    debug_assert_eq!(r.readers.count, 0, "a reader of {:#x} at its mark", o.0);
    let mut pending_share = 0;
    if let Some((range::Kind::CowBreak, _)) = range::decode(&r.op) {
        pending_share = r.op.arg;
    }
    if r.flags.being_made && r.source != 0 {
        // The Clone making it stops: its source's op is dropped.
        let sop = object::op(s, Obj(r.source));
        if matches!(range::decode(&sop), Some((range::Kind::Clone, _))) && sop.arg == o.0 {
            object::set_op(s, Obj(r.source), &Op::default());
        }
    }
    r.flags.destroyed = true;
    r.flags.being_made = false;
    r.flags.killed = killer != 0;
    r.op = Op {
        what: word(Phase::Buffers),
        arg: killer,
        result: [0, pending_share],
        ..Op::default()
    };
    object::write(s, o, &r);
}

/// Moves `o`'s teardown to `p`, with its cursor reset.
fn set_phase<M: PhysWords>(mem: &mut M, o: Obj, p: Phase) {
    let mut op = object::op(mem, o);
    op.what = word(p);
    op.cursor_obj = 0;
    op.cursor_map = 0;
    op.cursor_at = 0;
    if p == Phase::Walk {
        op.first = 0;
        op.end = MAX_PAGES;
        op.cursor_obj = o.0;
        op.cursor_map = mem.read(object::mappings_head(o));
    }
    object::set_op(mem, o, &op);
}

/// One step of a memory object's drain, once its last capability is gone
/// (module docs): one unit of its teardown. Returns true when nothing is
/// left, and the zombie may clear its slots: slot 1's pager endpoint copy
/// goes then, with no request left to drop.
pub fn drain_step<S: VmStore>(s: &mut S, o: Obj) -> bool {
    let Some(r) = object::read(s, o) else {
        return true;
    };
    if r.flags.kind == Kind::Contiguous {
        // A boot object is never destroyed, and its pages are kept memory.
        return true;
    }
    match phase(&r.op) {
        None => {
            if r.flags.destroyed && r.flags.killed {
                // Killed, and marked done by its killer: nothing is left.
                return true;
            }
            mark(s, o, 0);
            false
        }
        Some(Phase::Done) => true,
        Some(Phase::Unlink | Phase::Caps) if r.flags.killed => {
            // Its killer's phases: help the killer (module docs).
            if r.op.arg != 0 && r.op.arg != o.0 {
                drain_step(s, Obj(r.op.arg));
            }
            false
        }
        Some(p) => {
            unit(s, o, p);
            false
        }
    }
}

/// One unit of `o`'s teardown in phase `p` (module docs).
fn unit<S: VmStore>(s: &mut S, o: Obj, p: Phase) {
    let Some(r) = object::read(s, o) else {
        return;
    };
    match p {
        Phase::Buffers => {
            let t = r.buffers.head;
            if t == 0 {
                set_phase(s, o, Phase::Walk);
            } else {
                crate::buffer::unregister(s, o, t);
            }
        }
        Phase::Walk => {
            let mut op = r.op;
            let (_, done) = range::walk_unit(s, o, range::Kind::Evict, &mut op);
            object::set_op(s, o, &op);
            if done {
                set_phase(s, o, Phase::Root);
            }
        }
        Phase::Root => {
            let s1 = reader::slot_of(o);
            let mut slots = s.slots();
            if r.flags.kind == Kind::Anonymous && !slot::is_empty(&slots, s1) {
                // Its copy of its root's capability: one deletion unit,
                // which cuts its read-through, and may step its root's
                // zombie in this slot (module docs).
                let mut hooks = s.hooks();
                delete::delete_unit(&mut slots, &mut hooks, s1);
            } else {
                set_phase(
                    s,
                    o,
                    if r.flags.killed {
                        // Its killer walks its clones.
                        Phase::Pending
                    } else {
                        Phase::Clones
                    },
                );
            }
        }
        Phase::Clones => {
            let mut op = r.op;
            let done = clones_unit(s, o, &mut op);
            // The unit may have changed the op's cursor through a clone
            // leaving: the latest record wins, then this unit's.
            let mut now = object::op(s, o);
            if phase(&now) == Some(Phase::Clones) {
                if now.cursor_obj == r.op.cursor_obj {
                    now.cursor_obj = op.cursor_obj;
                }
                now.result = op.result;
                object::set_op(s, o, &now);
            }
            if done {
                set_phase(s, o, Phase::Pending);
            }
        }
        Phase::Pending => {
            if !crate::pager::drain_unit(s, o) {
                set_phase(s, o, Phase::Words);
            }
        }
        Phase::Words => {
            if !crate::wordwait::drain_unit(s, o) {
                set_phase(s, o, Phase::Pages);
            }
        }
        Phase::Pages => pages_unit(s, o),
        Phase::Unlink => {
            unlink(s, o);
            set_phase(
                s,
                o,
                if r.flags.killed {
                    Phase::Caps
                } else {
                    Phase::Done
                },
            );
        }
        Phase::Caps => {
            if caps_unit(s, o) {
                set_phase(s, o, Phase::Done);
            }
        }
        Phase::Done => {}
    }
}

/// One unit of the pages phase (module docs, phase 8): first a
/// copy-on-write break's share the mark kept, then the next entry.
fn pages_unit<S: VmStore>(s: &mut S, o: Obj) {
    let Some(mut r) = object::read(s, o) else {
        return;
    };
    if r.op.result[1] != 0 {
        share::release(s, Share(r.op.result[1]));
        r.op.result[1] = 0;
        object::set_op(s, o, &r.op);
        return;
    }
    if r.index.node == 0 {
        set_phase(s, o, Phase::Unlink);
        return;
    }
    let n = index::next(s, &r.index, r.op.cursor_at, MAX_PAGES, VISITS);
    let Some((page, e)) = n.found else {
        // Out of visits, or past the last page: on from where it stopped.
        r.op.cursor_at = if n.resume >= MAX_PAGES { 0 } else { n.resume };
        object::set_op(s, o, &r.op);
        return;
    };
    let _ = index::set(s, r.job, &mut r.index, page, Entry::Absent);
    object::set_index_root(s, o, &r.index);
    match e {
        Entry::Resident { frame, pins, .. } => {
            debug_assert_eq!(pins, 0, "a pinned page outlived its buffer");
            job::give_frame(s, r.job, frame);
            object::add_resident(s, o, false);
        }
        Entry::Shared(sh) => share::release(s, Share(sh)),
        // Pending pages were finished in phase 6.
        Entry::Pending(_) | Entry::Absent => {}
    }
    let mut op = object::op(s, o);
    op.cursor_at = page + 1;
    object::set_op(s, o, &op);
}

/// `o` leaves its source's list of snapshot clones (module docs, phase 9),
/// moving any cursor at it first. Its root's list of readers it left in
/// phase 4, when its copy of the root's capability went (K78).
fn unlink<S: VmStore>(s: &mut S, o: Obj) {
    leave_source(s, o);
    // Read again: the removal cleared its links, which a write of the
    // record read before it would put back. A read-through clone's
    // source goes too, though it is on no list of its source's.
    if let Some(mut r) = object::read(s, o) {
        debug_assert_eq!(r.root, 0, "{:#x} still reads through at its unlink", o.0);
        r.source = 0;
        r.root = 0;
        r.flags.snapshot = false;
        object::write(s, o, &r);
    }
}

/// The snapshot clone `x` leaves its source's list of snapshot clones, a
/// kill walk whose cursor it is moving first ([`clone_leaving`]), and is
/// no longer its source's snapshot: phase 9, or a walk reaching a clone
/// that tears itself down (module docs). Its op record is left as it is.
fn leave_source<S: VmStore>(s: &mut S, x: Obj) {
    let Some(r) = object::read(s, x) else {
        return;
    };
    if !r.flags.snapshot || r.source == 0 {
        return;
    }
    clone_leaving(s, Obj(r.source), x);
    list::remove(
        s,
        object::clones_head(Obj(r.source)),
        x.0,
        object::CLONE_LINKS_AT,
    );
    // Read again, after the removal cleared its links (as in `unlink`).
    if let Some(mut r) = object::read(s, x) {
        r.source = 0;
        r.flags.snapshot = false;
        object::write(s, x, &r);
    }
}

/// The clone `x` is leaving its source `p`'s list of snapshot clones: a
/// kill walk whose cursor it is moves first (module docs). The walk is
/// `p`'s own, or its killer's if `p` was killed.
pub fn clone_leaving<M: PhysWords>(mem: &mut M, p: Obj, x: Obj) {
    let Some(pr) = object::read(mem, p) else {
        return;
    };
    let owner = if pr.flags.killed && pr.op.arg != 0 {
        Obj(pr.op.arg)
    } else {
        p
    };
    let mut op = object::op(mem, owner);
    if phase(&op) == Some(Phase::Clones) && op.cursor_obj == x.0 {
        op.cursor_obj = if owner == p { 0 } else { p.0 };
        object::set_op(mem, owner, &op);
    }
}

/// One unit of the walk of `a`'s tree of snapshot clones (module docs,
/// "Kills"), its cursor in `op`: the clone it is at (0 for `a`'s first),
/// and in its first result word a killed clone whose caps phase is left.
/// Returns true when no clone is left.
fn clones_unit<S: VmStore>(s: &mut S, a: Obj, op: &mut Op) -> bool {
    if op.result[0] != 0 {
        let v = Obj(op.result[0]);
        if caps_unit(s, v) {
            op.result[0] = 0;
        }
        return false;
    }
    let mut x = op.cursor_obj;
    if x == 0 {
        x = s.read(object::clones_head(a));
        if x == 0 {
            return true;
        }
        op.cursor_obj = x;
    }
    let x = Obj(x);
    let Some(xr) = object::read(s, x) else {
        op.cursor_obj = 0;
        return false;
    };
    if !xr.flags.destroyed || (!xr.flags.killed && phase(&xr.op).is_none()) {
        // Live, or destroyed by a Clone that failed, its teardown not
        // begun: killed (module docs).
        mark(s, x, a.0);
        return false;
    }
    if !xr.flags.killed {
        // Tearing itself down: it leaves the list in this unit, moving the
        // stored cursor ([`clone_leaving`]), and its teardown goes on
        // without the original, unhelped, so this unit nests no other
        // object's walk (module docs). This unit's cursor may be one the
        // record doesn't hold yet, read from the list's head above, so it
        // moves on here too, to where `clone_leaving` puts it.
        let parent = xr.source;
        leave_source(s, x);
        op.cursor_obj = if parent == a.0 { 0 } else { parent };
        return false;
    }
    if xr.clones.head != 0 {
        // Its clones first.
        op.cursor_obj = xr.clones.head;
        return false;
    }
    match phase(&xr.op) {
        Some(Phase::Unlink) => {
            let parent = xr.source;
            unlink(s, x);
            set_phase(s, x, Phase::Caps);
            op.result[0] = x.0;
            op.cursor_obj = if parent == a.0 { 0 } else { parent };
        }
        Some(Phase::Caps) => {
            op.result[0] = x.0;
            op.cursor_obj = 0;
        }
        Some(Phase::Done) | None => op.cursor_obj = 0,
        Some(p) => unit(s, x, p),
    }
    false
}

/// One unit of the caps phase of the killed clone `v` (module docs, phase
/// 10), on its first mapping record: a descendant of its copy deleted, its
/// entries cleared, or its copy deleted and the record freed. Returns true
/// when no mapping is left, or when the unit deleted `v`'s last capability:
/// then `v` is done, and must not be touched again.
fn caps_unit<S: VmStore>(s: &mut S, v: Obj) -> bool {
    let m = s.read(object::mappings_head(v));
    if m == 0 {
        set_phase(s, v, Phase::Done);
        return true;
    }
    let m = Map(m);
    let rs = SlotRef(m.0 + mapping::SLOT);
    let mut slots = s.slots();
    let mut hooks = s.hooks();
    if let Some(d) = mdb::first_child(&slots, rs) {
        // A capability listing yielded, or one derived from it (K42).
        delete::delete_unit(&mut slots, &mut hooks, d);
        return false;
    }
    if !mapping::cleared(s, m) {
        let _ = mapping::clear_step(s, m);
        return false;
    }
    let space = s.read(m.0 + mapping::SPACE);
    if mdb::is_final(&slots, rs) {
        // Its last capability: `v` is done first, so the deletion is a
        // leaf step that finds nothing left to drain.
        set_phase(s, v, Phase::Done);
        if delete::delete_leaf(&mut slots, &mut hooks, rs).is_ok() {
            mapping::free(s, space, m);
        }
        return true;
    }
    delete::delete_unit(&mut slots, &mut hooks, rs);
    if slot::is_empty(&s.slots(), rs) {
        mapping::free(s, space, m);
    }
    false
}

/// The links the mapping list keeps, for the checker.
pub const MAPPING_LINKS: u64 = MAP_LINKS;
