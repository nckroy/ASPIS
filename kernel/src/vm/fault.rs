// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The abort entry's call for C15's faults (kernel specification, "Fault
//! delivery"; ADR 0056, rules 1 and 3; ADR 0057, rule 3; K51).
//!
//! A translation, access-flag or permission fault from EL0, at an address
//! `FAR_EL1` holds, goes to `kvm::fault`, which maps the page, or finds the
//! access unmapped, or finds no free memory. A mapped page returns to EL0,
//! where the access is retried. Otherwise the thread raises a typed fault
//! (`crate::sched::fault`): an unmapped fault, or a memory fault with the
//! cause `kvm::memreq` gave it, or a wait on the paying job's memory
//! request (C16; `crate::job::memreq`). An address-size fault, or one whose
//! `FAR_EL1` isn't valid, is an unmapped fault at once. A pager-backed page that isn't resident is the pager
//! protocol's (`super::pager`): the thread waits on it, or takes a
//! page-unavailable or page-deadline fault at once.

use super::store::KStore;
use crate::sched::fault::{self, Kind};
use crate::sched::object::Tcb;
use kcap::cap::Cap;
use kvm::fault::{Access, Fault, Need};

/// `ESR_EL1.ISS.FnV`: `FAR_EL1` isn't valid.
const FNV: u64 = 1 << 10;

// `kvm` doesn't depend on the IDL's bindings, so it keeps its own copies of
// the kernel's error codes, their major and the pager's page limit. These
// tie them to `kmsg`'s, which follow `aspis.kernel.fault/1` and
// `aspis.kernel.pager/1` (K46, K74).
const _: () = {
    assert!(kvm::pager::ORIGINAL_DESTROYED_CODE == kmsg::Key::ORIGINAL_DESTROYED_CODE);
    assert!(kvm::pager::NO_PAGER_CODE == kmsg::Key::NO_PAGER_CODE);
    assert!(kmsg::Key::ORIGINAL_DESTROYED.major == 1);
    assert!(kvm::MAX_PAGER_PAGES == kmsg::MAX_SUGGESTED as u64);
    // The memory causes and uses, which `kvm::memreq` keeps its own copies
    // of (`aspis.kernel.fault/1`'s `memory_cause`,
    // `aspis.kernel.memory_request/1`'s `memory_use`; K51).
    use kvm::memreq::Cause;
    assert!(Cause::AtLimit.code() == kmsg::MemoryCause::AtLimit as u64);
    assert!(Cause::Refused.code() == kmsg::MemoryCause::Refused as u64);
    assert!(Cause::TimedOut.code() == kmsg::MemoryCause::TimedOut as u64);
    assert!(Cause::Canceled.code() == kmsg::MemoryCause::Canceled as u64);
    assert!(Cause::NoRequest.code() == kmsg::MemoryCause::NoRequest as u64);
    assert!(Need::Frame.code() == kmsg::MemoryUse::Frame as u64);
    assert!(Need::Record.code() == kmsg::MemoryUse::KernelRecord as u64);
    assert!(Need::Table.code() == kmsg::MemoryUse::Table as u64);
    assert!(kvm::memreq::NO_LIMIT == kmsg::NO_LIMIT);
};

/// The access an abort with syndrome `esr` made: `kmsg`'s decoder, which
/// the fault message's access comes from too, so the two never disagree.
const fn access_of(esr: u64) -> Access {
    match kmsg::access_of(esr) {
        kmsg::Access::Execute => Access::Exec,
        kmsg::Access::Write => Access::Write,
        kmsg::Access::Read => Access::Read,
    }
}

/// `t` entered the kernel other than by an abort: its fault attempt ends
/// (`kvm::fault`, "The fault attempt"), unless the entry is an interrupt
/// taken at the attempt's own PC, as one is before a preempted help's
/// retry runs, so a help stopped by an interrupt keeps its deadline.
pub fn entered(t: Tcb, irq: bool) {
    let a = kvm::fault::attempt(&KStore, t.0);
    if a.deadline == 0 || (irq && t.with(|b| b.ctx.pc) == a.pc) {
        return;
    }
    kvm::fault::clear(&mut KStore, t.0);
}

/// The abort `t` took, with syndrome `esr` at `far`, whose fault status is
/// one of no mapping or one without the right (module docs). A fault that
/// helps a long operation on the page's object does so under the
/// interrupt budget, and returns to EL0 to be taken again; one that waits
/// on a page has started its wait through the store (`super::pager`).
pub fn abort(t: Tcb, esr: u64, far: u64) {
    let fsc = esr & 0x3f;
    let Cap::AddressSpace { base, .. } = t.slot_cap(2) else {
        return fault::raise(t, Kind::Unmapped, esr, far);
    };
    // Translation, access-flag and permission faults, at any level; an
    // address-size fault is no mapping C15 can make.
    if !matches!(fsc, 0x04..=0x0f) || esr & FNV != 0 {
        return fault::raise(t, Kind::Unmapped, esr, far);
    }
    let pc = t.with(|b| b.ctx.pc);
    let out = kvm::fault::fault(
        &mut KStore,
        t.0,
        base,
        pc,
        esr,
        far,
        access_of(esr),
        &kmsg::FAULT_INTERFACE,
        &mut crate::cap::budget(),
    );
    match out {
        Fault::Retry | Fault::Wait => {}
        Fault::Unmapped => fault::raise(t, Kind::Unmapped, esr, far),
        Fault::PageUnavailable => super::pager::raise(t, Kind::PageUnavailable),
        Fault::PageDeadline => super::pager::raise(t, Kind::PageDeadline),
        Fault::Memory(need, cause) => {
            let need = match need {
                Need::Frame => kmsg::MemoryNeed::Frame as u64,
                Need::Record | Need::Table => kmsg::MemoryNeed::KernelMemory as u64,
            };
            fault::raise_with(t, Kind::Memory, esr, far, need | cause.code() << 8);
        }
    }
}
