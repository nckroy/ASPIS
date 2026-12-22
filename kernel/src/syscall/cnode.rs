// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The CNode invocations (`aspis.kernel.cnode`; ADR 0049; kernel
//! specification, "Capability spaces and lookup"), as seL4 names a slot
//! for a CNode operation: x0 is the address of a CNode capability in the
//! caller's capability space, and the slot is the one `index` names from
//! that CNode at exactly `depth` bits (seL4's `lookupSlotForCNodeOp`;
//! `kcap::lookup::lookup_slot`).
//!
//! A name that doesn't resolve is "invalid capability"; x0 naming anything
//! but a CNode, "wrong kind"; a depth outside 1 to 64, "invalid argument".
//! A CNode capability carries no rights, as in seL4. Revoking or deleting
//! an empty slot does nothing and succeeds, as in seL4.
//!
//! Revoke and delete are long: at a preemption point they leave zombies
//! that the call made again finishes (`kcap::delete`; ADR 0049, rule 7).
//!
//! Copy, mint, mutate and move name the destination as above, in x0 to
//! x2, and the source the same way, in x3 to x5 (seL4's `CNode_Copy`
//! shape). A copy's rights are masked by x6, so a copy never gains a
//! right (ADR 0049, rule 2); a mask with a bit set past the four rights is
//! "invalid argument", as `pager_object/derive`'s is. Mint's x7, and mutate's x6, is the data
//! word: a badge for a copy of an unbadged endpoint (ADR 0049, rule 3), or
//! of an unbadged log-ring capability, below 2^44 (C19a; ADR 0042, rule 2);
//! for a CNode, the guard's size in bits 0 to 5 and its value from bit 6;
//! for anything else, 0. A copy or a move of untyped memory of a dying
//! job, or inside a piece being taken back, is refused first, "job dying"
//! or "busy" (`crate::job::check_untyped`; kernel specification, "Job
//! memory").
//!
//! Identify (K75) reports the capability's private kind code, the `kcap`
//! tag (`kabi::kind`), in x1, and its rights in x2: an empty slot and a
//! zombie are kind 0, and a slot that doesn't resolve is "invalid
//! capability". It reports no badge and no ID (ADR 0047, rule 3; ADR
//! 0050, rule 1). The library maps the kind to the public one.

use super::{budget, cap_status, ipc, results, status};
use crate::cap::DirectSlots;
use crate::ipc::endpoint::set_status;
use crate::sched::entry::restart;
use crate::sched::object::Tcb;
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::lookup::{self, LookupError};
use kcap::ops::{Guard, MintData};
use kcap::rights::Rights;
use kipc::msg::Status;

/// The slot that `index` names at `depth` bits from the CNode whose
/// capability is at `cnode` in `t`'s space (module docs).
pub fn slot(t: Tcb, cnode: u64, index: u64, depth: u64) -> Result<SlotRef, Status> {
    let (_, root) = ipc::lookup(t, cnode)?;
    if !matches!(root, Cap::CNode { .. }) {
        return Err(Status::WrongKind);
    }
    let depth = u32::try_from(depth).map_err(|_| Status::InvalidArgument)?;
    lookup::lookup_slot(&DirectSlots, root, index, depth).map_err(|e| match e {
        LookupError::BadDepth => Status::InvalidArgument,
        _ => Status::InvalidCapability,
    })
}

/// `cnode/revoke`: revokes the capability in the slot named.
pub fn revoke(t: Tcb, cnode: u64, index: u64, depth: u64) {
    match slot(t, cnode, index, depth) {
        Ok(s) => revoke_slot(t, s),
        Err(e) => set_status(t, e),
    }
}

/// `cnode/delete`: deletes the capability in the slot named.
pub fn delete(t: Tcb, cnode: u64, index: u64, depth: u64) {
    match slot(t, cnode, index, depth) {
        Ok(s) => delete_slot(t, s),
        Err(e) => set_status(t, e),
    }
}

/// Revokes every descendant of the capability in `slot`, made again from
/// its `svc` at a preemption point. On its end, x1 is how many of the ITS's
/// shared tables it left (C13b; K40).
pub fn revoke_slot(t: Tcb, slot: SlotRef) {
    match crate::cap::revoke_with(slot, &mut budget()) {
        Ok(()) => {
            let kept = kcap::mdb::kept_children(&DirectSlots, slot);
            t.with(|b| b.ctx.x[1] = kept as u64);
            set_status(t, Status::Ok);
        }
        Err(_) => restart(t),
    }
}

/// Deletes the capability in `slot`, made again from its `svc` at a
/// preemption point.
pub fn delete_slot(t: Tcb, slot: SlotRef) {
    match crate::cap::delete_with(slot, &mut budget()) {
        Ok(()) => set_status(t, Status::Ok),
        Err(_) => restart(t),
    }
}

/// The destination slot, x0 to x2, and the source slot, x3 to x5, of a
/// copy, a mint, a mutate or a move (module docs).
fn pair(t: Tcb, x: &[u64; 8]) -> Result<(SlotRef, SlotRef), Status> {
    let dst = slot(t, x[0], x[1], x[2])?;
    let src = slot(t, x[3], x[4], x[5])?;
    Ok((dst, src))
}

/// Refuses untyped memory of a dying job, or inside a piece being taken
/// back, with its status, before a copy or a move (module docs).
fn job_check(src: SlotRef) -> Result<(), Status> {
    crate::job::check_untyped(&crate::cap::cap(src))
}

/// A CNode's guard from a data word: its size in bits 0 to 5, its value
/// from bit 6 (module docs). `kcap` refuses a guard that doesn't fit.
const fn guard_of(data: u64) -> Guard {
    Guard {
        size: (data & 0x3f) as u8,
        value: data >> 6,
    }
}

/// `cnode/copy`, and with `mint`, `cnode/mint`: a copy of the source's
/// capability into the empty destination, a child of it, with the rights
/// in x6 masked, and for a mint the data in x7 (module docs).
pub fn copy(t: Tcb, x: &[u64; 8], mint: bool) {
    let r = (|| {
        let (dst, src) = pair(t, x)?;
        if x[6] & !0xf != 0 {
            return Err(Status::InvalidArgument);
        }
        job_check(src)?;
        let rights = Rights::from_bits(x[6] as u8);
        let data = match (mint, crate::cap::cap(src), x[7]) {
            (false, _, _) => MintData::None,
            // An empty source is refused as one, whatever the data, as
            // seL4 looks the source up before it reads the data.
            (true, Cap::Null, _) => return Err(Status::InvalidCapability),
            // As seL4's mint, a CNode's guard is always the data's.
            (true, Cap::CNode { .. }, d) => MintData::Guard(guard_of(d)),
            (true, _, 0) => MintData::None,
            // `kcap` refuses a badge on a capability that has one, and one
            // too large for a log ring's.
            (true, Cap::Endpoint { .. } | Cap::LogRing { .. }, b) => MintData::Badge(b),
            _ => return Err(Status::InvalidArgument),
        };
        crate::cap::mint(src, dst, rights, data).map_err(cap_status)
    })();
    status(t, r);
}

/// `cnode/mutate`: moves the source's capability into the empty
/// destination, with a CNode's guard set from the data word in x6. Any
/// other capability moves unchanged, with a data word of 0 (module docs).
pub fn mutate(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let (dst, src) = pair(t, x)?;
        match (crate::cap::cap(src), x[6]) {
            (Cap::CNode { .. }, d) => crate::cap::mutate(src, dst, guard_of(d)).map_err(cap_status),
            (_, 0) => {
                job_check(src)?;
                crate::cap::move_cap(src, dst).map_err(cap_status)
            }
            (Cap::Null, _) => Err(Status::InvalidCapability),
            _ => Err(Status::InvalidArgument),
        }
    })();
    status(t, r);
}

/// `cnode/move`: moves the source's capability into the empty
/// destination, keeping its place in the derivation tree. A zombie and a
/// binding never move ("not derivable").
pub fn move_cap(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let (dst, src) = pair(t, x)?;
        job_check(src)?;
        crate::cap::move_cap(src, dst).map_err(cap_status)
    })();
    status(t, r);
}

/// `cnode/identify`: the private kind code and the rights of the
/// capability in the slot named, in x1 and x2 (module docs; K75).
pub fn identify(t: Tcb, x: &[u64; 8]) {
    let r = slot(t, x[0], x[1], x[2]).map(|s| {
        let (kind, rights) = crate::cap::identify(s);
        [u64::from(kind.code()), u64::from(rights.bits())]
    });
    results(t, r);
}
