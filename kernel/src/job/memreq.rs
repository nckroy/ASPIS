// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Memory requests on the kernel's objects (C16; ADR 0058, rules 6 and 7;
//! ADR 0056, rules 3 and 4; kernel specification, "Memory requests and
//! reclaim", K51, K54): the effects `kvm::memreq` asks of the store, and the
//! seams in the scheduler and IPC that reach it. It mirrors the pager
//! protocol's (`crate::vm::pager`), whose carrier role and owed list it
//! shares.
//!
//! - **A memory wait** is the thread's [`Wait::Memory`], donation's
//!   `Other`, with the fault attempt's deadline in its core's deadline tree
//!   ([`begin_wait`]). A carrier's request is queued on its paying job's
//!   memory endpoint by `kipc` as a sender that donates nothing, in the
//!   page request's role, and the message is composed when the memory
//!   server receives ([`message`]).
//! - **An answer, the endpoint's loss or the job's end** decides the
//!   request: the core's work list resumes or faults each waiter, one per
//!   unit ([`work_unit`]), as `ksched::worklist`'s `MEMREQ` items.
//! - **A timeout or a cancel** ends a memory wait through donation: its
//!   `cancel_other` detaches the thread ([`cancel_other`]), and once
//!   donation has ended the wait, its `changed` puts the thread on the
//!   pager's owed list (`crate::vm::pager::changed`), which raises the
//!   memory fault before the kernel leaves ([`raise`]).

use crate::sched::donation;
use crate::sched::fault::{self, Kind};
use crate::sched::object::{Tcb, Wait};
use crate::sched::percore::this_core;
use crate::sched::run;
use crate::vm::KStore;
use ksched::donation::Res;
use ksched::worklist::Tagged;
use kvm::memreq::{self, End, MWait};

/// `t`, running, starts its memory wait with `deadline` (`kvm` has linked
/// it into its job's record).
pub fn begin_wait(t: Tcb, deadline: u64) {
    t.update(|s| s.wait = Wait::Memory as u8);
    run::deadline_insert(t, deadline);
    donation::wait_other(t);
}

/// `t`'s memory wait ends as `end` says (`kvm` has taken it out of its
/// record): it repeats its access, or takes its memory fault at once.
pub fn end_wait(t: Tcb, end: End) {
    let _ = donation::wake(t, Res::None);
    match end {
        End::Repeat => {}
        End::Fault(_) => raise(t),
    }
}

/// Raises `t`'s memory fault, with the details its memory wait kept: the
/// abort's syndrome and address, what it needed and why it failed (kernel
/// specification, "Fault delivery"). The fault attempt ends with it.
pub fn raise(t: Tcb) {
    let d = memreq::details(&KStore, t.0);
    kvm::fault::clear(&mut KStore, t.0);
    memreq::clear_wait(&mut KStore, t.0);
    if t.has(crate::sched::object::flag::DEAD) {
        return;
    }
    let need = match d.need {
        kvm::fault::Need::Frame => kmsg::MemoryNeed::Frame as u64,
        kvm::fault::Need::Record | kvm::fault::Need::Table => kmsg::MemoryNeed::KernelMemory as u64,
    };
    let cause = d.cause.unwrap_or(memreq::Cause::Refused);
    fault::raise_with(t, Kind::Memory, d.esr, d.far, need | cause.code() << 8);
}

/// Whether `t` is owed a memory fault: its memory wait was detached by a
/// timeout or a cancel, or refused before its unit.
pub fn owed(t: Tcb) -> bool {
    memreq::mwait(&KStore, t.0) == MWait::Owed
}

/// Donation's `cancel_other` for a memory wait: the thread leaves its
/// record, a carrier passing the request on or withdrawing it
/// (`kvm::memreq::detach`); what it is owed is noted once donation has
/// ended the wait (`crate::vm::pager::changed`).
pub fn cancel_other(t: Tcb) {
    memreq::detach(&mut KStore, t.0);
}

/// A decided memory-request record, as a work-list item.
pub fn item(rec: u64) -> Tagged {
    match Tagged::new(rec, Tagged::MEMREQ) {
        Some(t) => t,
        None => panic!("memory-request record {rec:#x} isn't aligned"),
    }
}

/// Puts the record at `rec` on this core's work list, and records which.
pub fn queue(rec: u64) {
    let c = this_core();
    c.work
        .push_back(&mut crate::ipc::store::WorkItems, item(rec));
    memreq::set_core(&mut KStore, rec, c.index);
}

/// Takes the record at `rec` off the work list of the core that holds it.
pub fn unqueue(rec: u64) {
    let k = memreq::core_of(&KStore, rec);
    crate::sched::percore::core(k)
        .work
        .remove(&mut crate::ipc::store::WorkItems, item(rec));
}

/// One unit of the work list's record at `rec` (K23, K51).
pub fn work_unit(rec: u64) {
    memreq::work_unit(&mut KStore, rec);
}

/// The memory request `from` carries, which a memory server receives, as
/// `aspis.kernel.memory_request/1`'s `memory_request` (`kmsg`): the record
/// is marked received, with the job whose limit binds now (K54). `None` if
/// `from` carries none.
pub fn message(from: Tcb) -> Option<kmsg::MemoryRequest> {
    let r = memreq::received(&mut KStore, from.0)?;
    let usage = match r.need {
        kvm::fault::Need::Frame => kmsg::MemoryUse::Frame,
        kvm::fault::Need::Record => kmsg::MemoryUse::KernelRecord,
        kvm::fault::Need::Table => kmsg::MemoryUse::Table,
    };
    Some(kmsg::MemoryRequest {
        seq: r.seq,
        pages: r.pages,
        usage,
        limit_badge: r.limit_badge,
        limit_up: r.limit_up,
    })
}

/// A memory request was dropped from its endpoint's queue unreceived, by a
/// canceled badge's sends (`kipc`): its waiters repeat their access.
pub fn dropped(t: Tcb) {
    memreq::drop_request(&mut KStore, t.0);
}
