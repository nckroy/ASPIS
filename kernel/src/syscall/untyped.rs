// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `untyped/retype` (0x0801): seL4's `Untyped_Retype` (ADR 0048, rule 1;
//! kernel specification, "Untyped memory and kernel records").
//!
//! x0 is the untyped capability's address; x1 the type, as its private
//! kind code (`kabi::kind`, the `kcap` tag; the library maps the public
//! `kind`); x2 the size in bits, for a type whose size varies (untyped
//! memory, a CNode's radix, a scheduling context, a wait set), and 0
//! otherwise; x3 the address of a CNode capability, the destination's
//! root; x4 and x5 the index and depth, from that root, of the CNode the
//! objects go into, depth 0 naming the root itself, with an index of 0;
//! x6 the first slot's offset in it and x7 the count. A size for a type of
//! fixed size, or an index with depth 0, is "invalid argument", so each
//! retype has one encoding.
//!
//! The types are seL4's that ASPIS has: untyped memory, a CNode, an
//! address space, an endpoint, a thread, a scheduling context, a reply
//! object, an eventcount and a wait set. Any other code is "invalid
//! argument": a memory object, a pager, device memory and a device have
//! their makers, a job its parent's `make_child`, and a frame no interface
//! (ADR 0075, rule 4).
//!
//! A long call: a retype that resets its piece first may stop at a
//! preemption point, with its progress in the watermark, and is made again
//! from its `svc`. A new object belongs to the job of its untyped memory
//! (K14; `crate::cap::retype_with`), which mustn't be dying, nor the
//! memory inside a piece being taken back (`crate::job::check_untyped`).

use super::{budget, cap_status, ipc, slot_at, status};
use crate::cap::DirectSlots;
use crate::sched::entry::restart;
use crate::sched::object::Tcb;
use kabi::kind;
use kcap::lookup::{self, LookupError};
use kcap::ops::Error;
use kipc::msg::Status;
use kmem::untyped::ObjectType;

/// The object type that the private kind code `code` names, with `bits`
/// for a type whose size varies (module docs).
fn object_type(code: u64, bits: u64) -> Result<ObjectType, Status> {
    let bits = u8::try_from(bits).map_err(|_| Status::InvalidArgument)?;
    let code = u8::try_from(code).map_err(|_| Status::InvalidArgument)?;
    let fixed = |t: ObjectType| {
        if bits == 0 {
            Ok(t)
        } else {
            Err(Status::InvalidArgument)
        }
    };
    match code {
        kind::UNTYPED => Ok(ObjectType::Untyped(bits)),
        kind::CNODE => Ok(ObjectType::CNode(bits)),
        kind::ADDRESS_SPACE => fixed(ObjectType::AddressSpace),
        kind::ENDPOINT => fixed(ObjectType::Endpoint),
        kind::THREAD => fixed(ObjectType::Thread),
        kind::SCHED_CONTEXT => Ok(ObjectType::SchedContext(bits)),
        kind::REPLY => fixed(ObjectType::Reply),
        kind::EVENTCOUNT => fixed(ObjectType::Eventcount),
        kind::WAIT_SET => Ok(ObjectType::WaitSet(bits)),
        _ => Err(Status::InvalidArgument),
    }
}

/// `untyped/retype` (module docs).
pub fn retype(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let ut = slot_at(t, x[0])?;
        let ty = object_type(x[1], x[2])?;
        // The destination CNode: the root itself at depth 0, or the slot
        // its index and depth name from it, as seL4's
        // `lookupTargetSlot`.
        let (root_slot, root) = ipc::lookup(t, x[3])?;
        let dest = match x[5] {
            0 if x[4] != 0 => return Err(Status::InvalidArgument),
            0 => root_slot,
            depth => {
                let depth = u32::try_from(depth).map_err(|_| Status::InvalidArgument)?;
                lookup::lookup_slot(&DirectSlots, root, x[4], depth).map_err(|e| match e {
                    LookupError::BadDepth => Status::InvalidArgument,
                    _ => Status::InvalidCapability,
                })?
            }
        };
        crate::job::check_untyped(&crate::cap::cap(ut))?;
        Ok(crate::cap::retype_with(
            ut,
            ty,
            dest,
            x[6],
            x[7],
            &mut budget(),
        ))
    })();
    match r {
        Ok(Err(Error::Preempted)) => restart(t),
        r => status(t, r.and_then(|r| r.map_err(cap_status))),
    }
}
