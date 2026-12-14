// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The scheduling-context and scheduling-control calls
//! (`aspis.kernel.sched_context` and `aspis.kernel.sched_control`; seL4
//! MCS's `SchedContext` and `SchedControl` invocations; ADR 0051, rule 1;
//! kernel specification, "Scheduling contexts and budgets").
//!
//! x0 is the context's, or the scheduling control's, capability address.
//! Neither carries rights, as in seL4.
//!
//! - `sched_context/bind` (0x0501) is `thread/bind_context`, with the
//!   thread in x1 (`super::thread::bind_context`).
//! - `unbind` (0x0502) unbinds the context from its thread, and
//!   `unbind_object` (0x0503) only from the thread in x1: "invalid
//!   argument" if it is bound to none, or to another.
//! - `consumed` (0x0504): x1 the counts of the virtual counter its threads
//!   have used, as charged so far, since this call or a timeout fault
//!   last read it, and resets that, as seL4's `SchedContext_Consumed`.
//!   The timeout fault's `used` reads and resets the same count.
//! - `sched_control/configure` (0x0601): x1 the context, x2 its budget and
//!   x3 its period in microseconds, x4 its extra refills, x5 its badge, x6
//!   the flags, which must be 0 (seL4's `SchedControl_ConfigureFlags`;
//!   `crate::sched::context::configure`).

use super::{results, sched_status, slot_at, status};
use crate::sched::object::{Sc, Tcb};
use crate::sched::{context, thread as th};
use kcap::cap::Cap;
use kipc::msg::Status;

/// `sched_context/unbind`, and with `object`, `unbind_object` (module
/// docs).
pub fn unbind(t: Tcb, x: &[u64; 8], object: bool) {
    let r = (|| {
        let sc = slot_at(t, x[0])?;
        let from = if object {
            Some(slot_at(t, x[1])?)
        } else {
            None
        };
        th::unbind_context_of(sc, from).map_err(sched_status)
    })();
    status(t, r);
}

/// `sched_context/consumed`: the context's use since the last read, by
/// this call or a timeout fault, in x1 (module docs).
pub fn consumed(t: Tcb, x: &[u64; 8]) {
    let r = crate::ipc::syscall::lookup(t, x[0]).and_then(|(_, c)| match c {
        Cap::SchedContext { ptr, .. } => Ok([Sc(ptr).with(|h| {
            let since = h.consumed.saturating_sub(h.consumed_read);
            h.consumed_read = h.consumed;
            since
        })]),
        Cap::Null => Err(Status::InvalidCapability),
        _ => Err(Status::WrongKind),
    });
    results(t, r);
}

/// `sched_control/configure` (module docs).
pub fn configure(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        let control = slot_at(t, x[0])?;
        let sc = slot_at(t, x[1])?;
        let extra = u32::try_from(x[4]).map_err(|_| Status::InvalidArgument)?;
        // No flags are defined yet; a set one is refused, so a later flag
        // can't be mistaken for none.
        if x[6] != 0 {
            return Err(Status::InvalidArgument);
        }
        context::configure(control, sc, x[2], x[3], extra, x[5]).map_err(sched_status)
    })();
    status(t, r);
}
