// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Kinds (K75; kernel specification, "The kernel interface library",
//! "Names and errors").
//!
//! `cnode/identify` returns a capability's kind, and `untyped/retype`
//! takes the kind of object to make. The kernel speaks private kind
//! codes, its capability tags (`kabi::kind`); programs see the public
//! `kind` enum of `aspis.kernel.cnode` and `aspis.kernel.untyped`, whose
//! values are the ADR 0070 numbers of the kinds' interfaces. The library
//! maps one to the other, so no private code ever reaches a program (ADR
//! 0059, rule 2).

use kabi::iface;
use kabi::kind as k;

/// The public kind of an empty slot, a zombie, or a capability of a kind
/// with no interface yet, such as a frame (until C20).
pub const NONE: u16 = 0;

/// The public kind of private kind code `private`, as identify reports
/// it: the kind's interface number, or [`NONE`].
pub const fn public(private: u64) -> u16 {
    if private > u8::MAX as u64 {
        return NONE;
    }
    match private as u8 {
        k::UNTYPED => iface::UNTYPED,
        k::CNODE => iface::CNODE,
        k::ADDRESS_SPACE => iface::ADDRESS_SPACE,
        k::ENDPOINT => iface::ENDPOINT,
        k::THREAD => iface::THREAD,
        k::SCHED_CONTEXT => iface::SCHED_CONTEXT,
        k::SCHED_CONTROL => iface::SCHED_CONTROL,
        k::REPLY => iface::REPLY,
        k::EVENTCOUNT => iface::EVENTCOUNT,
        k::WAIT_SET => iface::WAIT_SET,
        k::MEMORY_OBJECT => iface::MEMORY,
        k::PAGER => iface::PAGER_OBJECT,
        k::DEVICE_MEMORY => iface::DEVICE_MEMORY,
        k::JOB => iface::JOB,
        k::JOB_MEMORY => iface::JOB_MEMORY,
        k::LOG_RING => iface::LOG_RING,
        k::IRQ_CONTROL => iface::INTERRUPT_CONTROL,
        k::IRQ_HANDLER => iface::INTERRUPT_HANDLER,
        k::ITS_DEVICE => iface::ITS_DEVICE,
        // Null, a frame (no interface until C20), and anything else.
        _ => NONE,
    }
}

/// The private kind code that `untyped/retype` takes for public kind
/// `public`: only the kinds a retype through a capability makes (seL4's
/// object types that ASPIS has). Any other value is `None`, which the
/// library refuses as `invalid_argument` before making the call. Memory
/// objects, pagers, device memory, jobs and the interrupt objects come
/// from their own calls.
pub const fn private(public: u16) -> Option<u8> {
    Some(match public {
        iface::UNTYPED => k::UNTYPED,
        iface::CNODE => k::CNODE,
        iface::ADDRESS_SPACE => k::ADDRESS_SPACE,
        iface::ENDPOINT => k::ENDPOINT,
        iface::THREAD => k::THREAD,
        iface::SCHED_CONTEXT => k::SCHED_CONTEXT,
        iface::REPLY => k::REPLY,
        iface::EVENTCOUNT => k::EVENTCOUNT,
        iface::WAIT_SET => k::WAIT_SET,
        _ => return None,
    })
}
