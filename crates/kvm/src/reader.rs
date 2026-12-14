// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A read-through clone's copy of its root's capability (ADR 0049, rule 4;
//! ADR 0057, rule 4; kernel specification, "Kernel bindings that hold
//! capabilities", K46, K78).
//!
//! **The copy.** Clone of a pager-backed or immutable contiguous object keeps a copy
//! of the capability presented, read only, in the clone's slot 1, in the
//! read-through role, as a child of the presented capability; a clone of
//! a clone that reads through keeps another copy beside the cloned
//! clone's, with its ancestors ([`crate::clone`]). So a clone is on its root's list of readers exactly
//! while its slot 1 holds a copy that names the root, and the copy keeps
//! the root alive while the clone holds it, as a mapping's copy does: no
//! root whose teardown has begun has a reader.
//!
//! **The cut.** Revoking or deleting the copy runs its unbind in steps
//! ([`unbind_step`]), each a bounded unit, with kcap's preemption points
//! between them (ADR 0052, rule 2; K23):
//!
//! 1. **The mark**: the clone's root is marked destroyed for it alone
//!    (`root_destroyed`), and its cut begins (`cutting`), its cursor at its
//!    first mapping record. From here on [`crate::object::held`] gives
//!    [`crate::object::Held::RootDestroyed`] for every page the clone
//!    doesn't hold itself, so its fault maps no frame of the root's, helps
//!    no operation of the root's, sends no page request and takes no frame
//!    from the root's job: it takes K46's page-unavailable fault with the
//!    key `original_destroyed`. Pages it wrote stay.
//! 2. **The walk**: each of the clone's mappings, one record moved past or
//!    one `scan` of the tables present a unit, plus one for each entry it
//!    clears: every present entry that maps a frame the clone doesn't hold
//!    itself is cleared and invalidated before the next
//!    ([`crate::range::walk_mapping`]). The test is the frame, not the
//!    index: during a copy-on-write break the index already says the page
//!    is the clone's while another mapping still maps the root's frame.
//! 3. **Leaving**: an op of the root's whose cursor is the clone moves on
//!    first ([`crate::range::reader_leaving`]); then the clone leaves the
//!    root's list of readers, and its root and offset are cleared.
//!
//! Then kcap removes the copy as any binding: it unlinks it, or, if the
//! copy was the root's last capability, makes the root a zombie in the
//! clone's slot 1 (ADR 0049, rule 4).
//!
//! **Progress.** The cut keeps its progress in the clone's record, never
//! in an op record: the flags and the cut cursor at 0x168. A clone has one
//! slot 1, so at most one copy and one cut. No op of the clone's or the
//! root's waits for the cut or uses its cursor: each of them only clears
//! entries or makes them read-only, and after the mark only a fault writes
//! a new entry of the clone's, which never maps a root frame. A mapping
//! that leaves the clone's list while it is the cut's cursor moves the
//! cursor on first ([`crate::range::leaving`]). Until the last step the
//! copy stays in its slot, so a revoke or delete made again takes the next
//! step, whichever deletion reaches it.

use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::delete::Unbound;

use crate::object::{self, Kind};
use crate::range;
use crate::store::VmStore;
use crate::{Map, Obj, list, mapping};

/// Where a memory object's slot 1 lies in its record: a read-through
/// clone's copy of its root's capability (K07, K78).
pub const SLOT: u64 = 0x20;

/// The slot that holds the clone `c`'s copy of its root's capability.
pub const fn slot_of(c: Obj) -> SlotRef {
    SlotRef(c.0 + SLOT)
}

/// One step of unbinding the read-through copy `cap` from `slot`, slot 1
/// of its clone (module docs): the mark, a unit of the walk, or leaving the
/// root's readers, which is the last.
pub fn unbind_step<S: VmStore>(s: &mut S, slot: SlotRef, cap: &Cap) -> Unbound {
    let c = Obj(slot.0 & !((1 << object::BITS) - 1));
    let Cap::MemoryObject { ptr, .. } = *cap else {
        return Unbound::Done(1);
    };
    let p = Obj(ptr);
    let Some(mut r) = object::read(s, c) else {
        return Unbound::Done(1);
    };
    debug_assert_eq!(r.flags.kind, Kind::Anonymous, "a reader that isn't a clone");
    if r.root != p.0 {
        // Already left: kcap removes the copy in the step that leaves, so
        // no later step finds it (module docs).
        debug_assert_eq!(r.root, p.0, "the copy at {:#x} names another root", slot.0);
        return Unbound::Done(1);
    }
    if !r.flags.root_destroyed {
        // The mark: from now on the clone's faults read nothing of the
        // root's (K46).
        r.flags.root_destroyed = true;
        r.flags.cutting = true;
        r.cut_map = r.mappings.head;
        r.cut_at = 0;
        object::write(s, c, &r);
        return Unbound::More(1);
    }
    if r.flags.cutting {
        return Unbound::More(cut_unit(s, c, &r));
    }
    // Leaving: the root's op moves on from the clone first.
    range::reader_leaving(s, p, c);
    list::remove(s, object::readers_head(p), c.0, object::READER_LINKS_AT);
    // Read again: the removal cleared its links, which a write of the
    // record read before it would put back.
    if let Some(mut r) = object::read(s, c) {
        r.root = 0;
        r.root_offset = 0;
        object::write(s, c, &r);
    }
    Unbound::Done(1)
}

/// One unit of the cut's walk of the clone `c`'s mappings, whose record
/// `r` was just read (module docs, step 2). Returns its units. The unit
/// after the last mapping ends the walk.
fn cut_unit<S: VmStore>(s: &mut S, c: Obj, r: &object::ObjRec) -> u32 {
    let m = r.cut_map;
    if m == 0 {
        let mut r = *r;
        r.flags.cutting = false;
        r.cut_at = 0;
        object::write(s, c, &r);
        return 1;
    }
    let mut at = r.cut_at;
    let (units, done) = range::walk_mapping(
        s,
        Map(m),
        Some((0, r.size)),
        Some(c),
        range::Kind::Evict,
        &mut at,
    );
    // The walk changed entries only, never the record: read it again all
    // the same, and record the cursor before the next preemption point.
    if let Some(mut r) = object::read(s, c) {
        if done {
            r.cut_map = list::next(s, m, mapping::LINKS);
            r.cut_at = 0;
        } else {
            r.cut_at = at;
        }
        object::write(s, c, &r);
    }
    units
}
