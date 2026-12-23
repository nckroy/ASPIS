// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's capability layer (ADR 0049; kernel specification,
//! "Capabilities"): the capability system of the `kcap` crate, run on real
//! memory.
//!
//! `kcap` holds the logic, tested on the host. This module gives it what it
//! needs from the kernel:
//!
//! - [`DirectSlots`]: slot memory, and threads' and jobs' anchor words
//!   (C16), through the direct map;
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
//! The system calls (`crate::syscall`; C12 to C17a) look capabilities up
//! from the calling thread's root CNode and call these; [`lookup_slot`]
//! and [`lookup_cap`] start at the boot root CNode, for the in-QEMU tests.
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
//!   C16 took `kcap`'s frame binding, and the address space's binding
//!   slots, which nothing filled any more, out: its record keeps only its
//!   park slot (kernel specification K07).
//!   The boot memory objects are in root slots 8 to 12 ([`boot`]).
//! - **C16:** the job kinds are in `kcap`: a job and its job-memory
//!   capability are one object, whose zombie drains first, and only
//!   `kcap::ops::retype_job` makes one; an untyped capability names its job;
//!   [`DirectSlots`] keeps each thread's and each job's anchor word, which
//!   a job's listing inserts its thread and child-job capabilities before
//!   (`kcap::ops::list_thread`, `kcap::ops::list_job`).
//!   [`KernelHooks`] passes a job's zombie's drain, its end, to
//!   [`crate::job`], with "park" when the drain is nested inside that end,
//!   and the unbinds of a job's memory endpoint copy and of its pieces'
//!   bindings, of every role.
//!   A retype from untyped memory of a dying job, or from inside a piece
//!   being taken back, is refused ([`retype_with`]); a new thread joins the
//!   job of its untyped memory, and a new scheduling context counts against
//!   that job's share (K14).
//! - **C17a:** the capability-table copy, a library operation built on the
//!   CNode invocations (K09; `kinterface::copy`); the ABI numbers for kinds
//!   and errors (K28, K30); identify (K75). The CNode invocations are
//!   `crate::syscall::cnode`'s.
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

use kcap::delete::{self, Drain, Hooks, Unbound};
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
        // That needs a start on a page: from inside one, it would clear what
        // follows the piece.
        assert!(
            pa.is_multiple_of(PAGE_SIZE),
            "a clear from {pa:#x}, inside a page"
        );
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

    fn read_word(&self, pa: u64) -> u64 {
        assert!(pa.is_multiple_of(8), "record word {pa:#x} is misaligned");
        // SAFETY: a word of a kernel record (C16): a thread's or a job's
        // anchor word, which kcap keeps, or, through `crate::job::KJobs`, a
        // word of a job record, a thread's job words, a piece record or
        // the link word of a free page in the node's store. Each is RAM
        // made by retype, a slab page, or a boot page, in the direct map,
        // read-write, aligned to 8, which only the kernel writes, under the
        // kernel lock.
        unsafe { core::ptr::read_volatile(DirectMem.va(pa) as *const u64) }
    }

    fn write_word(&mut self, pa: u64, value: u64) {
        assert!(pa.is_multiple_of(8), "record word {pa:#x} is misaligned");
        // SAFETY: as for `read_word`.
        unsafe { core::ptr::write_volatile(DirectMem.va(pa) as *mut u64, value) }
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
            // So do the SMMUv3's (C20a; K85).
            Cap::ItsTable { .. } | Cap::SmmuTable { .. } => {
                panic!("deletion reached a hardware table, {cap:x?}")
            }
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
            // A device stops reaching memory before any of its mappings
            // ends (C20a).
            Cap::Device { ptr, .. } => crate::smmu::device::stop(*ptr),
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
        // C16: a job's zombie drains its end, through `drain_step`, which
        // kcap calls for every kind that drains first; this is only the
        // queue zombies' and C15's.
        if let Cap::Zombie {
            kind: ZombieKind::Job,
            ptr,
            ..
        } = *zombie
        {
            return crate::job::drain(ptr).0 == Drain::Done;
        }
        kvm::hooks::drain(&mut KStore, zombie).unwrap_or_else(|| crate::ipc::drain(zombie))
    }

    fn drain_step(&mut self, zombie: &Cap) -> (Drain, u32) {
        // C16: a job's zombie drains its end, one unit a step, with the
        // units the unit took; a step nested inside a job unit parks the
        // zombie in the job's park slot, and the end goes on from the
        // node's list of deferred ends (kernel specification, "Ending a
        // job").
        if let Cap::Zombie {
            kind: ZombieKind::Job,
            ptr,
            ..
        } = *zombie
        {
            return crate::job::drain(ptr);
        }
        if self.drain(zombie) {
            (Drain::Done, 1)
        } else {
            (Drain::More, 1)
        }
    }

    fn unbind_step(&mut self, slot: SlotRef, cap: &Cap) -> Unbound {
        #[cfg(aspis_test_build)]
        UNBOUND.fetch_add(1, Ordering::Relaxed);
        // C15: a mapping record's copy clears its range's entries in steps
        // (`kvm::mapping::unbind_step`), a memory object's pager endpoint
        // drops its unreceived requests (`kvm::pager::unbind_step`), and a
        // read-through clone's copy of its root's capability cuts the
        // read-through (`kvm::reader::unbind_step`; K78). A device's copy of
        // memory it reaches takes it out of the device's reach, and unpins
        // it (`kvm::dma::unbind_step`; C20a).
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
            // A memory object's pager endpoint, a read-through clone's copy
            // of its root's capability and a device's DMA mapping unbind in
            // steps, through `kvm::hooks::unbind_step` above (C15; K78;
            // C20a), so they never come here.
            Some(Binding::PagerEndpoint | Binding::ReadThrough | Binding::Dma) => {
                panic!("unbind of {cap:x?} at {:#x} past kvm", slot.0)
            }
            // A job's memory endpoint (C16): its request, received or not,
            // ends, and its waiters repeat their access.
            Some(Binding::MemoryEndpoint) => {
                crate::job::unbind_memory_endpoint(slot);
                1
            }
            // A thread's binding (C12, C14, C15's IPC buffer): its role says
            // what to undo.
            Some(_) => crate::sched::unbind(slot, cap),
            // A job's piece binding, of any role (C16): it leaves its job.
            // Every role is a binding, so a revoke of its giver, or of
            // anything above, runs this too (`kcap::cap::Piece`).
            None if matches!(cap, Cap::Untyped { .. }) => {
                crate::job::unbind_piece(slot, cap);
                1
            }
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
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub fn lookup_slot(addr: u64, depth: u32) -> Result<SlotRef, LookupError> {
    lookup::lookup_slot(&DirectSlots, boot::root(), addr, depth)
}

/// The capability that `addr` names from the boot root CNode, for an
/// invocation, with its slot. C12: from the calling thread's root.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub fn lookup_cap(addr: u64) -> Result<(SlotRef, Cap), LookupError> {
    lookup::lookup_cap(&DirectSlots, boot::root(), addr)
}

/// Copies the capability in `src` into the empty slot `dst`, as its child.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub fn copy(src: SlotRef, dst: SlotRef) -> Result<(), Error> {
    check_job(src)?;
    ops::copy(&mut DirectSlots, src, dst)
}

/// Copies with rights dropped to `rights`, and a badge or a guard set.
pub fn mint(src: SlotRef, dst: SlotRef, rights: Rights, data: MintData) -> Result<(), Error> {
    check_job(src)?;
    ops::mint(&mut DirectSlots, src, dst, rights, data)
}

/// C16: an untyped capability of a dying job, or inside a piece being taken
/// back, is neither copied nor retyped (kernel specification, "Job
/// memory"). `kcap`'s errors have no job statuses, so the kernel's own
/// callers see "bad region" for a dying job and "in use" for a piece being
/// taken back; the system calls check first, with their statuses
/// (`crate::job::check_untyped`).
fn check_job(src: SlotRef) -> Result<(), Error> {
    match crate::job::check_untyped(&cap(src)) {
        Ok(()) => Ok(()),
        Err(kipc::msg::Status::Busy) => Err(Error::InUse),
        Err(_) => Err(Error::BadRegion),
    }
}

/// Moves a CNode capability with a new guard.
pub fn mutate(src: SlotRef, dst: SlotRef, guard: Guard) -> Result<(), Error> {
    ops::mutate(&mut DirectSlots, src, dst, guard)
}

/// Moves a capability, keeping its place in the tree. C16: an untyped
/// capability of a dying job, or inside a piece being taken back, doesn't
/// move, so no untyped capability appears in a slot a take-back's walk or
/// an end's revocation has passed ([`check_job`]). Other capabilities move
/// freely (kernel specification, "Job memory", "Retype and copy check the
/// job").
pub fn move_cap(src: SlotRef, dst: SlotRef) -> Result<(), Error> {
    check_job(src)?;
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
/// (`crate::vm::syscall::mo_create`): its type is refused here, as a job's
/// is, which only JOB_CHILD makes (`crate::job::ops::make_child`). A new
/// address space is the job's of its untyped memory, which pays for its
/// tables and mapping records (C15); a new thread joins that job, and a new
/// scheduling context counts against its share (C16; K14).
pub fn retype_with<P: Pending>(
    ut: SlotRef,
    ty: ObjectType,
    dest: SlotRef,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<(), Error> {
    if matches!(
        ty,
        ObjectType::MemoryObject | ObjectType::PagerObject | ObjectType::Job
    ) {
        return Err(Error::BadType);
    }
    check_job(ut)?;
    let dest = cap(dest);
    ops::retype(&mut DirectSlots, ut, ty, &dest, first, count, budget)?;
    let Cap::CNode { ptr, .. } = dest else {
        return Ok(());
    };
    let job = crate::job::of_untyped(&cap(ut));
    for i in first..first + count {
        match cap(SlotRef(ptr).offset(i)) {
            Cap::AddressSpace { base, .. } if matches!(ty, ObjectType::AddressSpace) => {
                kvm::space::init(&mut KStore, base, kvm::Job(job.0));
            }
            Cap::Thread { ptr: t, .. } if matches!(ty, ObjectType::Thread) => {
                crate::job::thread_made(crate::sched::object::Tcb(t), job);
            }
            Cap::SchedContext { ptr: c, .. } if matches!(ty, ObjectType::SchedContext(_)) => {
                crate::sched::object::Sc(c).with(|h| h.job = job.0);
            }
            _ => {}
        }
    }
    Ok(())
}

/// [`retype_with`], run to the end: a preempted call is made again, and
/// resumes the reset where the watermark records it. Each call clears at
/// least one chunk before it checks, so the loop ends.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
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
/// derive from (`kcap::ops::reset`). Under `budget`. A give to the store
/// uses it (C19a; `crate::vm::pool::give_piece`).
pub fn reset_with<P: Pending>(ut: SlotRef, budget: &mut Budget<P>) -> Result<(), Error> {
    ops::reset(&mut DirectSlots, ut, budget)
}

/// [`reset_with`], run to the end, as [`retype`].
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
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

/// Deletes every descendant of the capability in `slot`. Revoking a device
/// then ends every mapping of it too, as ADR 0075, rule 2 asks (C20a). On
/// [`Preempted`], call again with the same slot to go on.
pub fn revoke_with<P: Pending>(slot: SlotRef, budget: &mut Budget<P>) -> Result<(), Preempted> {
    let mut r = delete::revoke(&mut DirectSlots, &mut KernelHooks, slot, budget);
    if r.is_ok()
        && let Cap::Device { ptr, .. } = cap(slot)
    {
        r = kvm::dma::end_mappings(&mut KStore, kvm::dma::Dev(ptr), budget);
    }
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
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub fn revoke(slot: SlotRef) {
    while revoke_with(slot, &mut budget()).is_err() {}
}

/// Transfers up to three capabilities from the sender's space into the
/// receive slots (ADR 0049, rule 6): the IPC path's (`crate::ipc::message`).
/// C16: an untyped capability of a dying job, or inside a piece being
/// taken back, is a copy the kernel refuses, so the transfer stops there,
/// as at any capability it can't derive (kernel specification, "Job
/// memory").
pub fn transfer(send: &Send<'_>, recv: &[SlotRef]) -> Transferred {
    transfer::transfer_checked(&mut DirectSlots, send, recv, |c| {
        crate::job::check_untyped(c).is_ok()
    })
}
