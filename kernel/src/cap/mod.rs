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
//!   object does to the hardware: unmapping a frame, releasing an ASID,
//!   masking and resetting an interrupt (C13b);
//! - [`IrqPending`]: the pending-interrupt check at preemption points,
//!   `ISR_EL1.I` (C13a).
//!
//! and the kernel-internal operations on top: lookup, copy, mint, mutate,
//! move, delete, revoke, retype, reset, identify, transfer, and Map and
//! Unmap of frames through capabilities. The boot capability space is in
//! [`boot`].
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
//! - **C15:** memory objects replace frame mapping ([`map`], [`unmap`] and
//!   the frame binding in [`KernelHooks::unbind`]), and mapping records
//!   replace the address space's binding slots (K02). Listing (K42). Boot
//!   memory objects get root slots 2 to 15.
//! - **C16:** a [`TableSource`](crate::mm::space::TableSource) that takes
//!   tables from the job's pieces instead of [`UntypedTables`]; the job
//!   kinds; ending a job by revoking its pieces; taking an empty piece back
//!   with [`reset_with`].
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
use crate::mm::space::{AddressSpace, Frame, UntypedTables};
#[cfg(aspis_test_build)]
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::{Binding, Cap, Kind, Mapping, SlotArray, ZombieKind};

use kcap::delete::{self, Hooks};
use kcap::lookup::{self, LookupError};
use kcap::mdb;
use kcap::ops::{self, Error, Guard, MintData};
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;
use kcap::slot::{self, Mem};
use kcap::transfer::{self, Send, Transferred};
use kmem::desc::UserPerm;
use kmem::table::MapError;
use kmem::untyped::{ADDRESS_SPACE_BITS, ObjectType};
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
        // An address space: every binding slot of its record is clear, so no
        // mapping is left. Deactivate it and release its ASID.
        //
        // C12's kinds: a thread, a scheduling context, scheduling control
        // and a reply object ([`crate::sched::finish`]).
        //
        // C14's kinds: an endpoint's or an eventcount's queue zombie, once
        // its queue is drained, and a wait set's zombie ([`crate::ipc`]).
        //
        // Nothing else needs work. A CNode's slots are clear. A frame is
        // unmapped everywhere, since each of its mappings held a copy of it.
        // Untyped memory goes back at its parent's next reset.
        //
        // The units: 1, but for a reply object or a scheduling context,
        // whose take-back ends its holder's wait (K23), and an ITS device,
        // which counts its events (C13b).
        match *cap {
            Cap::Zombie {
                kind: ZombieKind::AddressSpace,
                ptr,
                ..
            } => {
                AddressSpace::from_object(ptr).finish();
                1
            }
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
        // An endpoint's or an eventcount's queue zombie releases one waiter
        // a step (C14).
        crate::ipc::drain(zombie)
    }

    fn unbind(&mut self, slot: SlotRef, cap: &Cap) -> u32 {
        #[cfg(aspis_test_build)]
        UNBOUND.fetch_add(1, Ordering::Relaxed);
        match cap.binding() {
            // A wait-set entry (C14): it lies in its set, not a thread. Its
            // one node leaves its tree.
            Some(Binding::WaitSetEntry) => {
                crate::ipc::unbind_entry(slot, cap);
                return 1;
            }
            // A thread's binding (C12, C14): its role says what to undo.
            Some(_) => return crate::sched::unbind(slot, cap),
            None => {}
        }
        // A frame's mapping, in a binding slot of an address space's
        // record. The binding depends only on the capability's own
        // encoding, and binding slots never move, so the space is the
        // object that holds the slot: its address rounded down to the
        // space's 8 KiB.
        let Cap::Frame {
            size,
            mapping: Some(m),
            ..
        } = *cap
        else {
            panic!("unbind of {cap:x?}, which isn't a binding");
        };
        let space = AddressSpace::from_object(slot.0 & !((1 << ADDRESS_SPACE_BITS) - 1));
        // One leaf, since Map needs the address aligned to the frame's
        // size; the unmap invalidates it in the TLB under the space's ASID.
        match space.unmap(m.va, size.bytes()) {
            Ok(1) => 1,
            r => panic!(
                "the binding at {:#x} for {:#x} unmapped {r:?}, not one leaf",
                slot.0, m.va
            ),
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
pub fn retype_with<P: Pending>(
    ut: SlotRef,
    ty: ObjectType,
    dest: SlotRef,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<(), Error> {
    let dest = cap(dest);
    ops::retype(&mut DirectSlots, ut, ty, &dest, first, count, budget)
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
    delete::delete(&mut DirectSlots, &mut KernelHooks, slot, budget)
}

/// Deletes every descendant of the capability in `slot`. On [`Preempted`],
/// call again with the same slot to go on.
pub fn revoke_with<P: Pending>(slot: SlotRef, budget: &mut Budget<P>) -> Result<(), Preempted> {
    delete::revoke(&mut DirectSlots, &mut KernelHooks, slot, budget)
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

/// Why Map or Unmap through capabilities failed. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapFailure {
    /// A capability was missing, of the wrong kind, without a right the
    /// call needs, or the mapping itself was refused (`kcap::ops::Error`).
    Cap(Error),
    /// The tables refused it: the range is occupied, or there was no memory
    /// for a table.
    Table(MapError),
    /// An unmap's range isn't whole pages, or leaves the lower half.
    Misaligned,
    /// An unmap's range would cut a mapping in two.
    CutsMapping,
}

/// Maps the frame capability in `frame` into the address space whose
/// capability is in `space`, at `va` with `perm`, taking any page tables it
/// needs from the untyped capability in `tables` (kernel specification,
/// "Mapping and unmapping"; C11, until C15's memory objects):
///
/// 1. `tables` must be RAM untyped memory whose piece contains the space,
///    so the tables come from the memory of whoever made it (ADR 0048,
///    rule 1);
/// 2. `kcap::ops::bind_mapping` checks the rights (read on the frame, write
///    on the frame for a writable mapping, write on the space), that `va`
///    is aligned to the frame's size, and W^X, and keeps a copy of the
///    frame capability in a binding slot of the space's record, as the
///    frame capability's child (ADR 0049, rule 4);
/// 3. the encoder writes the one leaf. If it can't, the binding is unlinked
///    again, with no hook, since nothing was mapped.
///
/// Deleting the binding, directly, by [`unmap`], by revoking the frame or
/// its untyped memory, or by destroying the space, unmaps it
/// ([`KernelHooks`]). Only [`unmap`] and a revoke reach capabilities derived
/// from the binding; a plain delete leaves them under the frame capability.
pub fn map(
    frame: SlotRef,
    space: SlotRef,
    va: u64,
    perm: UserPerm,
    tables: SlotRef,
) -> Result<(), MapFailure> {
    let mem = &mut DirectSlots;
    let base = match slot::cap(mem, space) {
        Cap::AddressSpace { base, .. } => base,
        Cap::Null => return Err(MapFailure::Cap(Error::Empty)),
        _ => return Err(MapFailure::Cap(Error::WrongKind)),
    };
    // Checked first, so that a wrong piece changes nothing, whether or not
    // this mapping needs a new table.
    match slot::cap(mem, tables) {
        Cap::Untyped {
            base: ub,
            bits,
            device: false,
            ..
        } if base >= ub && base - ub < 1 << bits => {}
        Cap::Untyped { .. } => return Err(MapFailure::Cap(Error::BadRegion)),
        Cap::Null => return Err(MapFailure::Cap(Error::Empty)),
        _ => return Err(MapFailure::Cap(Error::WrongKind)),
    }
    let mapping = Mapping {
        va,
        write: perm.write,
        exec: perm.exec,
    };
    let (binding, copy) = ops::bind_mapping(mem, frame, space, mapping).map_err(MapFailure::Cap)?;
    let Cap::Frame {
        base: pa,
        size,
        device,
        ..
    } = copy
    else {
        panic!("a frame's binding isn't a frame: {copy:x?}");
    };
    let r = AddressSpace::from_object(base).map(
        va,
        Frame::new(pa, size.bytes(), device),
        perm,
        &mut UntypedTables {
            slot: tables,
            space: base,
        },
    );
    if let Err(e) = r {
        // Nothing is mapped: `map` maps nothing over an occupied range, and
        // unmaps what it made before it ran out of tables.
        mdb::unlink(mem, binding);
        return Err(MapFailure::Table(e));
    }
    Ok(())
}

/// Unmaps every frame mapped through capabilities inside `[va, va + len)`
/// of the address space whose capability is in `space`, which needs the
/// write right, and returns how many there were. It revokes each binding,
/// so every capability derived from it goes with the mapping (kernel
/// specification K42), then deletes it; the binding's unbind step clears
/// the leaf and invalidates the TLB. A range that would cut a mapping in two
/// is refused before anything changes.
pub fn unmap(space: SlotRef, va: u64, len: u64) -> Result<u64, MapFailure> {
    let base = match cap(space) {
        Cap::AddressSpace { base, rights } if rights.contains(Rights::WRITE) => base,
        Cap::AddressSpace { .. } => return Err(MapFailure::Cap(Error::MissingRight)),
        Cap::Null => return Err(MapFailure::Cap(Error::Empty)),
        _ => return Err(MapFailure::Cap(Error::WrongKind)),
    };
    let end = va
        .checked_add(len)
        .filter(|&e| (va | len) & (PAGE_SIZE - 1) == 0 && e <= kmem::layout::USER_TOP)
        .ok_or(MapFailure::Misaligned)?;
    let array = SlotArray::of_address_space(base);
    // The binding slots whose mapping lies in the range; any that only
    // overlaps it refuses the whole call.
    let inside = |i: u64| -> Result<bool, MapFailure> {
        let Cap::Frame {
            size,
            mapping: Some(m),
            ..
        } = cap(array.slot(i))
        else {
            return Ok(false);
        };
        let (s, e) = (m.va, m.va + size.bytes());
        match (s < end && va < e, va <= s && e <= end) {
            (false, _) => Ok(false),
            (true, true) => Ok(true),
            (true, false) => Err(MapFailure::CutsMapping),
        }
    };
    let mut n = 0;
    for i in 1..array.count {
        if inside(i)? {
            n += 1;
        }
    }
    for i in 1..array.count {
        if inside(i)? {
            revoke(array.slot(i));
            delete(array.slot(i));
        }
    }
    Ok(n)
}
