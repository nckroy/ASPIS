// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pager protocol on the kernel's objects (C15; ADR 0057, rules 5 to
//! 8; ADR 0056, rules 3 and 4; kernel specification, "The pager protocol",
//! "Waiting for a page", K17, K20, K74): the effects `kvm::pager` asks of
//! the store, and the seams in the scheduler and IPC that reach it.
//!
//! - **A page wait** is the thread's [`Wait::Page`], donation's `Other`,
//!   with the fault attempt's deadline in its core's deadline tree
//!   ([`begin_wait`]). A carrier's request is queued on the pager's
//!   endpoint by `kipc` as a sender that donates nothing, and the message
//!   is composed when the pager receives ([`message`]).
//! - **Supply, Fail and drops** decide: a drop is an Evict or Decommit of
//!   a pending page (K45), the loss of the pager endpoint, a canceled
//!   badge's sends, or the object's teardown. The core's work list resumes
//!   or faults each waiter, one per unit ([`work_unit`]), as
//!   `ksched::worklist`'s `PENDING` items.
//! - **The owed list** is shared with C16's memory waits
//!   (`crate::job::memreq`): a memory wait a timeout or a cancel ended
//!   owes a memory fault, raised the same way, at the same point.
//! - **A timeout or a cancel** ends a page wait through donation, as any
//!   wait ends: its `cancel_other` detaches the thread
//!   ([`cancel_other`]), and once donation has ended the wait, its
//!   `changed` notes the page-deadline or page-unavailable fault the thread
//!   is owed ([`changed`]). The kernel raises owed faults before it leaves
//!   the kernel ([`raise_owed`]), so no user code runs between: a fault
//!   raised from inside donation's own transitions could deliver into a
//!   take-back still under way (K17).
//! - **A stranded server's page wait** (K17). A take-back's cut cancels the
//!   holder's page wait after it has taken the holder's context, while the
//!   holder still serves the cut's reply: the walk clears that later, at
//!   its step past the reply. So a page wait whose thread holds no context
//!   and still serves a reply is a stranded server's, whatever ended the
//!   wait: a cancel by the cut, or its own timeout, a Fail or a drop just
//!   before the cut in the same batch, with the walk's step in a later
//!   one. It is owed no fault, and a fault owed before the cut is dropped,
//!   in [`changed`] and again in [`raise_owed`]: the walk sends it its
//!   context-withdrawn fault, as every
//!   stranded server gets (ADR 0051, rule 3), and it repeats its access
//!   once something gives it a context, as a stranded server's withdrawn
//!   fault-endpoint fault does, with a fresh attempt. A thread that lost
//!   its own context otherwise, through UnbindSC or its context's
//!   deletion, serves no reply: canceled, it takes its page-deadline fault
//!   at once, marked canceled, as every canceled page wait does (ADR 0057,
//!   rule 6).

use super::store::KStore;
use crate::sched::donation;
use crate::sched::fault::{self, Kind};
use crate::sched::object::{Tcb, Wait};
use crate::sched::percore::this_core;
use crate::sched::run;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::cap::Cap;
use kipc::Ep;
use ksched::donation::{Res, Tcb as DTcb};
use ksched::worklist::{Tagged, WLinks};
use kvm::Pend;
use kvm::pager::{self, Cause, TWait, WaitEnd};

/// The head of the threads owed a page fault, linked through their kept
/// word `kvm::pager::T_KERNEL`, 0 for none. The last one's link is [`END`],
/// so a thread is on the list exactly when its link isn't 0. Under the
/// kernel lock.
static OWED: AtomicU64 = AtomicU64::new(0);

/// The link of the owed list's last thread.
const END: u64 = 1;

/// `t`, running, starts its page wait with `deadline` (`kvm` has linked it
/// into its record).
pub fn begin_wait(t: Tcb, deadline: u64) {
    t.update(|s| s.wait = Wait::Page as u8);
    run::deadline_insert(t, deadline);
    donation::wait_other(t);
}

/// `t` carries its page request on the endpoint the copy `ep` names.
pub fn send(t: Tcb, ep: &Cap) {
    let Cap::Endpoint { ptr, badge, .. } = *ep else {
        panic!("a page request sent on {ep:x?}");
    };
    kipc::endpoint::page_request(
        &mut crate::sched::donation::KStore,
        DTcb(t.0),
        Ep(ptr),
        badge,
    );
}

/// `t`'s request leaves its endpoint's queue.
pub fn withdraw(t: Tcb) {
    kipc::endpoint::leave(&mut crate::sched::donation::KStore, DTcb(t.0));
}

/// `t`'s page wait ends as `end` says (`kvm` has taken it out of its
/// record): it repeats its access, or takes its fault at once.
pub fn end_wait(t: Tcb, end: WaitEnd) {
    let _ = donation::wake(t, Res::None);
    match end {
        WaitEnd::Resume => {}
        WaitEnd::Unavailable => raise(t, Kind::PageUnavailable),
        WaitEnd::Deadline(c) => {
            pager::owe(&mut KStore, t.0, c);
            raise(t, Kind::PageDeadline);
        }
    }
}

/// Raises `t`'s page fault of `kind`, with the abort's syndrome and address
/// its page-wait record kept; its details travel in its kept bytes. The
/// fault attempt ends with it.
pub fn raise(t: Tcb, kind: Kind) {
    let d = pager::details(&KStore, t.0);
    kvm::fault::clear(&mut KStore, t.0);
    pager::clear_wait(&mut KStore, t.0);
    if t.has(crate::sched::object::flag::DEAD) {
        return;
    }
    fault::raise_with(t, kind, d.esr, d.far, d.cause);
}

/// Donation's `cancel_other` for a page wait: the thread leaves its
/// record, as its timeout or cancel says (`kvm::pager::detach`); what it is
/// owed is noted once donation has ended the wait ([`changed`]).
pub fn cancel_other(t: Tcb) {
    pager::detach(&mut KStore, t.0);
}

/// Donation's `changed`, for a thread whose page wait a timeout, a cancel
/// or a destruction ended: if it is owed a fault, the cause follows the
/// wait's result, and it joins the owed list; a destroyed thread is owed
/// nothing.
pub fn changed(t: Tcb) {
    // C16: a memory wait that a timeout or a cancel ended owes a memory
    // fault, on the same list (`crate::job::memreq`).
    if crate::job::memreq::owed(t) {
        if t.wait() == Wait::None {
            changed_memory(t);
        }
        return;
    }
    let owed = pager::twait(&KStore, t.0);
    if !matches!(owed, TWait::OwedDeadline | TWait::OwedUnavailable) || t.wait() != Wait::None {
        return;
    }
    if stranded(t) {
        // A stranded server's, cut while it serves, whatever ended its wait
        // (module docs): owed nothing, and its next access, once it holds a
        // context, starts afresh.
        pager::clear_wait(&mut KStore, t.0);
        kvm::fault::clear(&mut KStore, t.0);
        return;
    }
    let d = ksched::donation::Store::thread(&crate::sched::donation::KStore, DTcb(t.0));
    let cause = match d.result {
        Res::Canceled => Cause::Canceled,
        Res::TimedOut => Cause::TimedOut,
        _ => {
            pager::clear_wait(&mut KStore, t.0);
            return;
        }
    };
    if owed == TWait::OwedDeadline {
        pager::owe(&mut KStore, t.0, cause);
    }
    push_owed(t);
}

/// [`changed`] for a memory wait (C16): as a page wait's, the cause follows
/// the wait's result, unless the request was refused before the thread's
/// unit, which set it already (`kvm::memreq::detach`).
fn changed_memory(t: Tcb) {
    if stranded(t) {
        kvm::memreq::clear_wait(&mut KStore, t.0);
        kvm::fault::clear(&mut KStore, t.0);
        return;
    }
    let d = ksched::donation::Store::thread(&crate::sched::donation::KStore, DTcb(t.0));
    let cause = match d.result {
        Res::Canceled => kvm::memreq::Cause::Canceled,
        Res::TimedOut => kvm::memreq::Cause::TimedOut,
        _ => {
            kvm::memreq::clear_wait(&mut KStore, t.0);
            return;
        }
    };
    if kvm::memreq::details(&KStore, t.0).cause.is_none() {
        kvm::memreq::owe(&mut KStore, t.0, cause);
    }
    push_owed(t);
}

/// Puts `t` on the owed list, once.
fn push_owed(t: Tcb) {
    // Once on the list: a second change before it is raised finds it there.
    let link = t.0 + pager::T_KERNEL;
    if kvm::PhysWords::read(&KStore, link) != 0 {
        return;
    }
    let head = OWED.load(Ordering::Relaxed);
    kvm::PhysWords::write(&mut KStore, link, if head == 0 { END } else { head });
    OWED.store(t.0, Ordering::Relaxed);
}

/// Whether `t` is a stranded server (module docs): it holds no context and
/// still serves a reply, so a take-back's cut took its context, and the
/// walk owes it its context-withdrawn fault (ADR 0051, rule 3; K17). Only
/// a donated call sets what it serves (`ksched::donation::deliver`).
fn stranded(t: Tcb) -> bool {
    let d = ksched::donation::Store::thread(&crate::sched::donation::KStore, DTcb(t.0));
    d.sc.is_none() && d.serving.is_some()
}

/// Raises every owed page fault (module docs): the exit path calls it
/// before it chooses a thread to run, and after its batch. A thread that
/// is in a wait again by then, such as a fault send, owes nothing more: it
/// can't send two faults at once (K17), and it repeats its access when it
/// next runs. Nor does a stranded server, cut after its fault was owed:
/// the walk sends it its context-withdrawn fault instead.
pub fn raise_owed() {
    loop {
        let t = OWED.load(Ordering::Relaxed);
        if t == 0 {
            return;
        }
        let link = t + pager::T_KERNEL;
        let next = kvm::PhysWords::read(&KStore, link);
        OWED.store(if next == END { 0 } else { next }, Ordering::Relaxed);
        kvm::PhysWords::write(&mut KStore, link, 0);
        let t = Tcb(t);
        // C16: a memory fault, owed the same way.
        if crate::job::memreq::owed(t) {
            if t.wait() != Wait::None || stranded(t) {
                kvm::memreq::clear_wait(&mut KStore, t.0);
                kvm::fault::clear(&mut KStore, t.0);
            } else {
                crate::job::memreq::raise(t);
            }
            continue;
        }
        let owed = pager::twait(&KStore, t.0);
        if !matches!(owed, TWait::OwedDeadline | TWait::OwedUnavailable) {
            continue;
        }
        if t.wait() != Wait::None || stranded(t) {
            pager::clear_wait(&mut KStore, t.0);
            kvm::fault::clear(&mut KStore, t.0);
            continue;
        }
        match owed {
            TWait::OwedDeadline => raise(t, Kind::PageDeadline),
            _ => raise(t, Kind::PageUnavailable),
        }
    }
}

/// Whether no thread is owed a page fault: the owed list is empty, as it
/// is whenever the kernel has left (module docs).
#[cfg(aspis_test_build)]
pub fn owed_is_empty() -> bool {
    OWED.load(Ordering::Relaxed) == 0
}

/// `t`'s object is becoming a zombie: it leaves the owed list, if it is
/// on it, before its memory can be reused, and owes nothing. The list is
/// short, the faults owed since this entry began, so the walk is too.
pub fn forget(t: Tcb) {
    let link = t.0 + pager::T_KERNEL;
    let mut prev = 0u64;
    let mut at = OWED.load(Ordering::Relaxed);
    while at != 0 && at != END {
        let next = kvm::PhysWords::read(&KStore, at + pager::T_KERNEL);
        if at == t.0 {
            if prev == 0 {
                OWED.store(if next == END { 0 } else { next }, Ordering::Relaxed);
            } else {
                kvm::PhysWords::write(&mut KStore, prev + pager::T_KERNEL, next);
            }
            break;
        }
        prev = at;
        at = next;
    }
    kvm::PhysWords::write(&mut KStore, link, 0);
    if matches!(
        pager::twait(&KStore, t.0),
        TWait::OwedDeadline | TWait::OwedUnavailable
    ) {
        pager::clear_wait(&mut KStore, t.0);
    }
    // C16: a memory fault it was owed.
    if crate::job::memreq::owed(t) {
        kvm::memreq::clear_wait(&mut KStore, t.0);
    }
}

/// A pending-page record, as a work-list item.
pub fn item(p: Pend) -> Tagged {
    match Tagged::new(p.0, Tagged::PENDING) {
        Some(t) => t,
        None => panic!("pending-page record {:#x} isn't aligned", p.0),
    }
}

/// Puts `p` on this core's work list, and records which.
pub fn queue(p: Pend) {
    let c = this_core();
    c.work.push_back(&mut crate::ipc::store::WorkItems, item(p));
    pager::set_core(&mut KStore, p, c.index);
}

/// Takes `p` off the work list of the core that holds it.
pub fn unqueue(p: Pend) {
    let k = pager::core_of(&KStore, p);
    crate::sched::percore::core(k)
        .work
        .remove(&mut crate::ipc::store::WorkItems, item(p));
}

/// One unit of the work list's record at `addr` (K24, K74).
pub fn work_unit(addr: u64) {
    pager::work_unit(&mut KStore, Pend(addr));
}

/// The record's work-list links, for `crate::ipc::store::WorkItems`.
pub fn wlinks(addr: u64) -> WLinks {
    pager::wlinks(&KStore, Pend(addr))
}

pub fn set_wlinks(addr: u64, l: WLinks) {
    pager::set_wlinks(&mut KStore, Pend(addr), l);
}

/// The page request `from` carries, which `to` receives, as
/// `aspis.kernel.pager/1`'s `page_request` (`kmsg`): the record is marked
/// received (`kvm::pager::received`), and the message goes as a fault
/// message does (`crate::ipc::message`). `None` if `from` carries none.
pub fn message(from: Tcb) -> Option<(kmsg::PageRequest, u64)> {
    let r = pager::received(&mut KStore, from.0)?;
    let access = match r.access {
        kvm::fault::Access::Read => kmsg::Access::Read,
        kvm::fault::Access::Write => kmsg::Access::Write,
        kvm::fault::Access::Exec => kmsg::Access::Execute,
    };
    Some((
        kmsg::PageRequest {
            offset: r.offset,
            length: r.length as u32,
            access,
        },
        r.badge,
    ))
}

/// A page request was dropped from its endpoint's queue unreceived, by a
/// canceled badge or the endpoint's destruction (`kipc`).
pub fn dropped(t: Tcb) {
    pager::drop_request(&mut KStore, t.0);
}
