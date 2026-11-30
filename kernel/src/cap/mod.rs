// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's capability layer (ADR 0049; kernel specification,
//! "Capabilities"): the capability system of the `kcap` crate, run on real
//! memory.
//!
//! `kcap` holds the logic, tested on the host. This module gives it what it
//! needs from the kernel:
//!
//! - [`DirectSlots`]: slot memory, through the direct map;
//! - [`KernelHooks`]: what deleting a binding or the last capability to an
//!   object does to the hardware: a mapping's entries cleared, an address
//!   space's tables freed and its ASID released (C15, through `kvm`), and
//!   an interrupt masked and reset (C13b);
//! - [`IrqPending`]: the pending-interrupt check at preemption points,
//!   `ISR_EL1.I` (C13a).
//!
//! and the kernel-internal operations on top: lookup, copy, mint, mutate,
//! move, delete, revoke, retype, reset, identify and transfer. Map and
//! Unmap are memory objects' since C15 ([`crate::vm`]). The boot capability
//! space is in [`boot`].
//!
//! C11 has no threads, so no system call reaches these yet, and lookups
//! start at the boot root CNode. C12 and C14 decode invocations, look the
//! capabilities up from the calling thread's root CNode, and call these.
//! Since C13a, [`budget`] checks for a pending interrupt, so a long
//! operation stops at its next preemption point when one waits; the
//! run-to-end wrappers ([`delete`], [`revoke`], [`retype`]) call again
//! until it ends. C12 restarts a preempted system call instead.
//!
//! Kernel objects carry no IDs (ADR 0050, rule 1): nothing here stores one.
//!
//! # Seams for later chunks
//!
//! Each later chunk plugs into this layer at a named place. The rules they
//! must keep are in the kernel specification, "Derivation and revocation"
//! and "Kernel bindings that hold capabilities".
//!
//! - **C12, threads:** a thread is a zombie kind, `ZombieKind::Thread`,
//!   whose slot 0 is its park slot and whose other slots hold its root
//!   CNode, address space, fault and timeout endpoints, scheduling context,
//!   bound eventcount and IPC buffer. [`KernelHooks`] passes C12's kinds to
//!   [`crate::sched`]: its zombify hook stops a thread before its slots are
//!   cleared, its unbind hook removes a thread's endpoint or context
//!   binding (K50, K08), and its finish hook releases a context's share.
//!   Scheduling control copies like any capability, as in seL4. Still to
//!   come in C12's later stages: the restart of a system call stopped with
//!   [`Preempted`] or [`Error::Preempted`], lookups from the calling
//!   thread's root CNode instead of [`boot::root`], and an address space's
//!   finish deactivating it on every core, not only this one.
//! - **C13b:** the interrupt handler kind, an entry of the interrupt table
//!   with two slots, whose zombify and finish hooks [`KernelHooks`] passes
//!   to [`crate::irq::handler`]; its slot 1 holds a plain copy of its
//!   eventcount, with no binding role. Interrupt control, in root slot 6,
//!   can't be derived. K40: a revoke steps past the ITS's shared tables,
//!   and `kcap::mdb::kept_children` counts what it left.
//! - **C14:** [`KernelHooks`] passes C14's kinds to [`crate::ipc`]: an
//!   endpoint's or an eventcount's last capability becomes a queue zombie,
//!   which its drain hook steps one waiter at a time, then its finish; a
//!   wait set is a zombie kind whose zombify ends its wait; a wait-set
//!   entry's unbind unlinks its node; a thread's bound eventcount (slot 6)
//!   and IPC buffer (slot 7) unbind through [`crate::sched`]. Canceling a
//!   badge's sends (`crate::ipc::endpoint::cancel_badged`) comes between
//!   the revoke and the delete that release a badge (ADR 0049, rule 5), and
//!   the IPC path (`crate::ipc::message`) calls [`transfer`] with the
//!   addresses in the sender's IPC buffer and the receiver's slots.
//! - **C15:** memory objects replace frame mapping: a mapping record keeps
//!   a copy of the memory object's capability, whose unbind clears the
//!   mapping's entries in steps, and an address space's and a memory
//!   object's zombies drain first ([`KernelHooks`], through `kvm::hooks`).
//!   The address space's record keeps its binding slots, which nothing
//!   fills any more, for `kcap`'s frame binding, until that binding goes.
//!   The boot memory objects are in root slots 8 to 12 ([`boot`]).
//! - **C16:** the job's pieces replace the root job's pool behind
//!   `kvm::job::JobMem`; the job kinds; ending a job by revoking its pieces;
//!   taking an empty piece back with [`reset_with`].
//! - **C17:** the capability-table copy, as a library operation built on
//!   [`copy`] (K09); the ABI numbers for kinds and errors (K28, K30);
//!   publishing identify (K75).
//! - **C19:** the root server receives the root CNode's capability, from
//!   root slot [`boot::ROOT_SELF`], and the layout of root slots 2 to 15.

pub mod boot;
#[cfg(aspis_test_build)]
pub mod testkit;
#[cfg(aspis_test_build)]
mod tests;

use crate::mm::arch;
use crate::mm::phys::{DirectMem, Window};
use crate::vm::KStore;
#[cfg(aspis_test_build)]
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::{Binding, Cap, Kind, ZombieKind};

use kcap::delete::{self, Hooks, Unbound};
use kcap::lookup::{self, LookupError};
use kcap::ops::{self, Error, Guard, MintData};
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;
use kcap::slot::{self, Mem};
use kcap::transfer::{self, Send, Transferred};
use kmem::untyped::ObjectType;
use kmem::{PAGE_SIZE, align_up};

/// Capability slots, read and written through the direct map.
///
/// Every object that has slots (a CNode, an address space's record) is made
/// from RAM, and the boot CNodes are pages of usable RAM, so every slot is
/// in the direct map, read-write. Each word moves with a single volatile
/// access. The kernel lock serializes every access (C12), with exceptions
/// masked.
pub struct DirectSlots;

impl DirectSlots {
    fn words(slot: SlotRef) -> *mut u64 {
        assert!(
            slot.0.is_multiple_of(kcap::SLOT_SIZE),
            "capability slot {:#x} is misaligned",
            slot.0
        );
        DirectMem.va(slot.0) as *mut u64
    }
}

impl Mem for DirectSlots {
    fn read(&self, slot: SlotRef) -> [u64; 4] {
        let p = Self::words(slot);
        // SAFETY: a slot of a CNode or an address-space record, 32 bytes of
        // RAM aligned to 32 in the direct map, which only the kernel writes,
        // under the kernel lock.
        core::array::from_fn(|i| unsafe { core::ptr::read_volatile(p.add(i)) })
    }

    fn write(&mut self, slot: SlotRef, words: [u64; 4]) {
        let p = Self::words(slot);
        for (i, w) in words.into_iter().enumerate() {
            // SAFETY: as for `read`.
            unsafe { core::ptr::write_volatile(p.add(i), w) };
        }
    }

    fn clear(&mut self, pa: u64, len: u64) {
        // kcap clears only RAM pieces: device memory is never written, and
        // isn't in the direct map. The range ends where the watermark did,
        // perhaps partway through a page. Everything above the watermark is
        // free, so already zero, and the piece ends on a page, so the
        // clear rounds up to whole pages, which `DC ZVA` clears fastest.
        let len = align_up(len, PAGE_SIZE).unwrap_or(len);
        let va = DirectMem.va(pa);
        // SAFETY: RAM of an untyped piece below its watermark, or free above
        // it, in the direct map, read-write. kcap clears only a piece
        // nothing derives from, so nothing uses it (ADR 0048, rule 1).
        unsafe { arch::zero(va, len) };
        // The zeroes reach every table walker before the memory is retyped
        // into a translation table again.
        arch::dsb_ishst();
    }

    fn corrupt(&self, slot: SlotRef) -> ! {
        panic!(
            "capability slot {:#x} is corrupt: {:x?}",
            slot.0,
            self.read(slot)
        )
    }
}

/// How many objects deletion has finished, and how many bindings it has
/// removed, for the tests.
#[cfg(aspis_test_build)]
pub static FINISHED: AtomicU64 = AtomicU64::new(0);
#[cfg(aspis_test_build)]
pub static UNBOUND: AtomicU64 = AtomicU64::new(0);

/// What deleting a binding, or the last capability to an object, does to
/// the hardware (kernel specification, "Derivation and revocation" and
/// "Kernel bindings that hold capabilities").
pub struct KernelHooks;

impl Hooks for KernelHooks {
    fn finish(&mut self, cap: &Cap) -> u32 {
        #[cfg(aspis_test_build)]
        FINISHED.fetch_add(1, Ordering::Relaxed);
        // An address space or a memory object (C15): its drain has done
        // the work. An address space has no mapping record left, has been
        // dropped from every core with its ASID released, and its tables
        // are back with its job; a memory object's pages are back with its
        // job. Its record goes back with its untyped piece's next reset.
        //
        // C12's kinds: a thread, a scheduling context, scheduling control
        // and a reply object ([`crate::sched::finish`]).
        //
        // C14's kinds: an endpoint's or an eventcount's queue zombie, once
        // its queue is drained, and a wait set's zombie ([`crate::ipc`]).
        //
        // Nothing else needs work. A CNode's slots are clear. Untyped memory
        // goes back at its parent's next reset.
        //
        // The units: 1, but for a reply object or a scheduling context,
        // whose take-back ends its holder's wait (K23), and an ITS device,
        // which counts its events (C13b).
        match *cap {
            Cap::Zombie {
                kind: ZombieKind::Endpoint | ZombieKind::Eventcount | ZombieKind::WaitSet { .. },
                ..
            } => {
                crate::ipc::finish(cap);
                1
            }
            Cap::Zombie {
                kind: ZombieKind::Thread,
                ..
            }
            | Cap::SchedContext { .. }
            | Cap::SchedControl { .. }
            | Cap::Reply { .. } => crate::sched::finish(cap),
            // C13b's interrupt handler: its SPI goes back to the boot
            // defaults, and its entry is free.
            Cap::Zombie {
                kind: ZombieKind::IrqHandler,
                ..
            } => crate::irq::handler::finish(cap),
            // An ITS device's object: its device is unmapped from the ITS,
            // and its handlers lose it, before its memory goes back (C13b;
            // ADR 0055, rule 4). 1 unit and one per event, at most 65.
            Cap::ItsDevice { .. } => crate::irq::its::finish_device(cap),
            // The ITS's shared tables live in a kernel page that no lookup
            // reaches and no object's slots hold, and a revocation steps
            // past them, so no deletion reaches one (C13b; K40).
            Cap::ItsTable { .. } => panic!("deletion reached an ITS table, {cap:x?}"),
            _ => 1,
        }
    }

    fn zombify(&mut self, cap: &Cap) -> u32 {
        match cap {
            // A wait set's wait ends, and its entries leave their trees
            // (C14).
            Cap::WaitSet { .. } => crate::ipc::zombify(cap),
            // An interrupt handler's interrupt is masked before its slots
            // are cleared (C13b).
            Cap::IrqHandler { .. } => crate::irq::handler::zombify(cap),
            // A thread stops for good before its zombie clears its slots:
            // the units of the waits that ends (K23).
            _ => crate::sched::zombify(cap),
        }
    }

    fn drain(&mut self, zombie: &Cap) -> bool {
        // C15: an address space's zombie drains its mapping records, then
        // its tables; a memory object's, its teardown: its readers' entries,
        // its snapshot clones, killed, its pending pages and its pages
        // (`kvm::hooks::drain`).
        // An endpoint's or an eventcount's queue zombie releases one waiter
        // a step (C14).
        kvm::hooks::drain(&mut KStore, zombie).unwrap_or_else(|| crate::ipc::drain(zombie))
    }

    fn unbind_step(&mut self, slot: SlotRef, cap: &Cap) -> Unbound {
        #[cfg(aspis_test_build)]
        UNBOUND.fetch_add(1, Ordering::Relaxed);
        // C15: a mapping record's copy clears its range's entries in steps
        // (`kvm::mapping::unbind_step`), a memory object's pager endpoint
        // drops its unreceived requests (`kvm::pager::unbind_step`), and a
        // read-through clone's copy of its root's capability cuts the
        // read-through (`kvm::reader::unbind_step`; K78).
        if let Some(u) = kvm::hooks::unbind_step(&mut KStore, slot, cap) {
            return u;
        }
        Unbound::Done(match cap.binding() {
            // A wait-set entry (C14): it lies in its set, not a thread. Its
            // one node leaves its tree.
            Some(Binding::WaitSetEntry) => {
                crate::ipc::unbind_entry(slot, cap);
                1
            }
            // A memory object's pager endpoint and a read-through clone's
            // copy of its root's capability unbind in steps, through
            // `kvm::hooks::unbind_step` above (C15; K78), so they never come
            // here.
            Some(Binding::PagerEndpoint | Binding::ReadThrough) => {
                panic!("unbind of {cap:x?} at {:#x} past kvm", slot.0)
            }
            // A thread's binding (C12, C14, C15's IPC buffer): its role says
            // what to undo.
            Some(_) => crate::sched::unbind(slot, cap),
            // A frame's mapping: nothing has made one since C15's memory
            // objects.
            None => panic!("unbind of {cap:x?} at {:#x}, which isn't a binding", slot.0),
        })
    }

    /// Nothing calls this: `kcap`'s removal takes [`Self::unbind_step`]
    /// until it is done. A binding that unbinds in steps, a mapping's or a
    /// pager endpoint's, can't be removed in one call, so a step left to do
    /// here would leave it half unbound.
    fn unbind(&mut self, slot: SlotRef, cap: &Cap) -> u32 {
        let r = self.unbind_step(slot, cap);
        debug_assert!(
            matches!(r, Unbound::Done(_)),
            "unbind of {cap:x?} at {:#x} has steps left",
            slot.0
        );
        match r {
            Unbound::Done(n) | Unbound::More(n) => n,
        }
    }
}

pub use crate::irq::IrqPending;

/// A budget that checks for a pending interrupt every
/// [`kcap::UNITS_PER_CHECK`] units (kernel specification K22): `ISR_EL1.I`,
/// which sees an interrupt while the kernel runs with interrupts masked
/// (kernel specification, "The kernel lock and long operations"). A call
/// under it returns [`Preempted`] or [`Error::Preempted`] once one waits,
/// having made progress first.
pub fn budget() -> Budget<IrqPending> {
    Budget::new(IrqPending)
}

/// The capability in a slot.
pub fn cap(slot: SlotRef) -> Cap {
    slot::cap(&DirectSlots, slot)
}

/// The slot that `addr` names at exactly `depth` bits from the boot root
/// CNode, for a CNode operation. C12: from the calling thread's root.
pub fn lookup_slot(addr: u64, depth: u32) -> Result<SlotRef, LookupError> {
    lookup::lookup_slot(&DirectSlots, boot::root(), addr, depth)
}

/// The capability that `addr` names from the boot root CNode, for an
/// invocation, with its slot. C12: from the calling thread's root.
pub fn lookup_cap(addr: u64) -> Result<(SlotRef, Cap), LookupError> {
    lookup::lookup_cap(&DirectSlots, boot::root(), addr)
}

/// Copies the capability in `src` into the empty slot `dst`, as its child.
pub fn copy(src: SlotRef, dst: SlotRef) -> Result<(), Error> {
    ops::copy(&mut DirectSlots, src, dst)
}

/// Copies with rights dropped to `rights`, and a badge or a guard set.
pub fn mint(src: SlotRef, dst: SlotRef, rights: Rights, data: MintData) -> Result<(), Error> {
    ops::mint(&mut DirectSlots, src, dst, rights, data)
}

/// Moves a CNode capability with a new guard.
pub fn mutate(src: SlotRef, dst: SlotRef, guard: Guard) -> Result<(), Error> {
    ops::mutate(&mut DirectSlots, src, dst, guard)
}

/// Moves a capability, keeping its place in the tree.
pub fn move_cap(src: SlotRef, dst: SlotRef) -> Result<(), Error> {
    ops::move_cap(&mut DirectSlots, src, dst)
}

/// The kind and rights of the capability in a slot (ADR 0047, rule 3): no
/// badge, no ID.
pub fn identify(slot: SlotRef) -> (Kind, Rights) {
    ops::identify(&cap(slot))
}

/// Makes `count` objects of type `ty` from the untyped capability in `ut`,
/// into slots `first` onward of the CNode whose capability is in `dest`.
/// Under `budget`; on [`Error::Preempted`], call again to go on.
///
/// A memory object is made only by C15's calls, which give it its size
/// (`crate::vm::syscall::mo_create`): its type is refused here. A new
/// address space is the job's of its untyped memory, which pays for its
/// tables and mapping records (C15; until C16, the root job).
pub fn retype_with<P: Pending>(
    ut: SlotRef,
    ty: ObjectType,
    dest: SlotRef,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<(), Error> {
    if matches!(ty, ObjectType::MemoryObject | ObjectType::PagerObject) {
        return Err(Error::BadType);
    }
    let dest = cap(dest);
    ops::retype(&mut DirectSlots, ut, ty, &dest, first, count, budget)?;
    if matches!(ty, ObjectType::AddressSpace)
        && let Cap::CNode { ptr, .. } = dest
    {
        let job = kvm::job::JobMem::job_of_untyped(&KStore, &cap(ut));
        for i in first..first + count {
            if let Cap::AddressSpace { base, .. } = cap(SlotRef(ptr).offset(i)) {
                kvm::space::init(&mut KStore, base, job);
            }
        }
    }
    Ok(())
}

/// [`retype_with`], run to the end: a preempted call is made again, and
/// resumes the reset where the watermark records it. Each call clears at
/// least one chunk before it checks, so the loop ends.
pub fn retype(
    ut: SlotRef,
    ty: ObjectType,
    dest: SlotRef,
    first: u64,
    count: u64,
) -> Result<(), Error> {
    loop {
        match retype_with(ut, ty, dest, first, count, &mut budget()) {
            Err(Error::Preempted) => continue,
            r => return r,
        }
    }
}

/// Resets the piece of the untyped capability in `ut`, which nothing may
/// derive from (`kcap::ops::reset`). Under `budget`.
pub fn reset_with<P: Pending>(ut: SlotRef, budget: &mut Budget<P>) -> Result<(), Error> {
    ops::reset(&mut DirectSlots, ut, budget)
}

/// [`reset_with`], run to the end, as [`retype`].
pub fn reset(ut: SlotRef) -> Result<(), Error> {
    loop {
        match reset_with(ut, &mut budget()) {
            Err(Error::Preempted) => continue,
            r => return r,
        }
    }
}

/// Deletes the capability in `slot`, with everything only it reaches. On
/// [`Preempted`], call again with the same slot to go on.
pub fn delete_with<P: Pending>(slot: SlotRef, budget: &mut Budget<P>) -> Result<(), Preempted> {
    let r = delete::delete(&mut DirectSlots, &mut KernelHooks, slot, budget);
    // Mapping records whose copies went (C15).
    crate::vm::reap();
    r
}

/// Deletes every descendant of the capability in `slot`. On [`Preempted`],
/// call again with the same slot to go on.
pub fn revoke_with<P: Pending>(slot: SlotRef, budget: &mut Budget<P>) -> Result<(), Preempted> {
    let r = delete::revoke(&mut DirectSlots, &mut KernelHooks, slot, budget);
    // Mapping records whose copies went (C15).
    crate::vm::reap();
    r
}

/// [`delete_with`], run to the end: a preempted call is made again, and
/// resumes from the zombies it left. Each call makes progress first.
pub fn delete(slot: SlotRef) {
    while delete_with(slot, &mut budget()).is_err() {}
}

/// [`revoke_with`], run to the end, as [`delete`].
pub fn revoke(slot: SlotRef) {
    while revoke_with(slot, &mut budget()).is_err() {}
}

/// Transfers up to three capabilities from the sender's space into the
/// receive slots (ADR 0049, rule 6): the IPC path's (`crate::ipc::message`).
pub fn transfer(send: &Send<'_>, recv: &[SlotRef]) -> Transferred {
    transfer::transfer(&mut DirectSlots, send, recv)
}
