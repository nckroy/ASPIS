// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! IPC buffers: registration, and its undoing (ADR 0054, rule 3; ADR 0048,
//! rule 5; kernel specification, "IPC buffers"; K29).
//!
//! A thread's IPC buffer is one page of its address space, which the kernel
//! reaches only through the direct map, at the frame it found when the
//! buffer was registered. Registration presents the memory object's
//! capability, with the write right, and the thread keeps a copy of it in
//! slot 7, a binding with the IPC-buffer role whose second word is the
//! page's offset in the object, as seL4's `tcbBuffer` holds a frame
//! capability. The page is found through the address space's mapping
//! records, never its page tables, and must be resident in the object
//! (`kvm::buffer::check`); a page the object shares with a snapshot clone,
//! or reads through from its root, is first copied into a frame of its own
//! (`kvm::buffer::prepare`). Registration pins the page in the object's
//! index, so eviction, decommit and clones leave or copy it, and links the
//! thread into the object's list of registrations, so destroying the
//! object can unregister each buffer first. The copy keeps the object
//! alive, so the kernel never writes to a freed frame: deleting it, by
//! registering another buffer, by revoking the object's capability, or by
//! destroying the thread or the object, unregisters the buffer
//! ([`unbind`]).
//!
//! The kernel's writes into a buffer mark its page dirty ([`written`]), so
//! a pager's Clean and Query see them.
//!
//! **The job check** (ADR 0054, rule 3; K29): the object's job must be the
//! thread's or an ancestor's, so the buffer's page outlives the thread's
//! job (`kvm::buffer::check`, through `crate::job`'s relations since C16).

use crate::cap::{self, DirectSlots};
use crate::mm::phys::{DirectMem, Window};
use crate::sched::object::Tcb;
use crate::vm::KStore;
use kcap::SlotRef;
use kcap::cap::{Binding, Cap};
use kcap::ops;
use kcap::preempt::{Budget, Pending, Preempted};
use kipc::msg::Status;
use kmem::PAGE_SIZE;
use kvm::buffer::Registration;

/// Every check of registering `va` of `t`'s address space, backed by the
/// capability in `mo`, before anything changes.
fn check(t: Tcb, mo: SlotRef, va: u64) -> Result<Registration, Status> {
    let c = cap::cap(mo);
    // The capability's kind and rights come first, then the address's
    // alignment, as C14's did, before the thread's address space.
    kvm::buffer::check_cap(&c)?;
    if !va.is_multiple_of(PAGE_SIZE) {
        return Err(Status::InvalidArgument);
    }
    let Cap::AddressSpace { base, .. } = t.slot_cap(2) else {
        return Err(Status::NotMapped);
    };
    let reg = kvm::buffer::check(&KStore, base, t.0, va, &c)?;
    // Defense in depth: the frame is RAM the direct map covers read-write.
    if !crate::mm::direct_map_covers(reg.frame, PAGE_SIZE, true) {
        return Err(Status::NotRam);
    }
    Ok(reg)
}

/// Refuses a source whose copy couldn't be made: the copy in slot 7 is a
/// child of `f`, one level deeper, and a slot at the deepest level has no
/// room for one. Checked before the old copy is deleted, so a refusal
/// changes nothing, as `super::waitset::add` does.
fn deep_enough(f: SlotRef) -> Result<(), Status> {
    if kcap::slot::read(&DirectSlots, f).depth == kcap::slot::MAX_DEPTH {
        return Err(Status::InvalidArgument);
    }
    Ok(())
}

/// Registers the page at `va` of thread `t`'s address space as its IPC
/// buffer, backed by the memory object whose capability is in `mo`; `None`
/// unregisters it (K29). The thread capability's write right was checked.
/// Every check comes first; then the old buffer's copy in slot 7 is
/// deleted, under `budget`, which unregisters it; then the page is pinned
/// and the thread linked into the object's registrations, and the new copy
/// kept. A deletion stopped at a preemption point is made again from the
/// `SVC`, as every operation that deletes a capability is (kernel
/// specification, "The kernel lock and long operations").
pub fn set<P: Pending>(
    t: Tcb,
    mo: Option<SlotRef>,
    va: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let new = match mo {
        None => None,
        Some(f) => {
            // A page the object shares or reads through is made its own
            // first, since a pinned page is never shared (K29): only once
            // every other check has passed, so a refusal copies nothing.
            if deep_enough(f).is_ok()
                && let Cap::AddressSpace { base, .. } = t.slot_cap(2)
                && let Err(e) =
                    kvm::buffer::prepare(&mut KStore, base, t.0, va, &cap::cap(f), budget)?
            {
                return Ok(Err(e));
            }
            match check(t, f, va).and_then(|r| deep_enough(f).map(|()| r)) {
                Ok(r) => Some((f, r)),
                Err(e) => return Ok(Err(e)),
            }
        }
    };
    crate::smp::remote::stall(t);
    let slot = t.slot(Binding::IpcBuffer.thread_slot());
    if !cap::cap(slot).is_null() {
        let r = cap::delete_with(slot, budget);
        r?;
    }
    let Some((f, reg)) = new else {
        return Ok(Ok(()));
    };
    // Pinned and linked before the copy is kept, so the copy's unbind always
    // finds both.
    if let Err(e) = kvm::buffer::attach(&mut KStore, t.0, &reg) {
        return Ok(Err(e));
    }
    if let Err(e) = ops::bind_ipc_buffer(&mut DirectSlots, f, slot, reg.page) {
        kvm::buffer::detach(
            &mut KStore,
            t.0,
            &Cap::MemoryObject {
                ptr: reg.obj.0,
                rights: kcap::rights::Rights::WRITE,
                binding: Some(Binding::IpcBuffer),
                page: reg.page,
            },
        );
        return Ok(Err(match e {
            ops::Error::Empty => Status::InvalidCapability,
            ops::Error::WrongKind => Status::WrongKind,
            _ => Status::InvalidArgument,
        }));
    }
    super::object::with_ipc(t, |s| {
        s.buf_va = va;
        s.buf_pa = reg.frame;
    });
    Ok(Ok(()))
}

/// Thread `t`'s copy in slot 7, `cap`, is being deleted (its unbind step):
/// the page is unpinned, the thread leaves its object's registrations, and
/// messages to and from the thread are cut to their register words, with
/// no capabilities, until another is registered.
pub fn unbind(t: Tcb, cap: &Cap) {
    kvm::buffer::detach(&mut KStore, t.0, cap);
    super::object::with_ipc(t, |s| {
        s.buf_va = 0;
        s.buf_pa = 0;
    });
}

/// The kernel wrote into `t`'s IPC buffer: its page is marked dirty in its
/// object (K29).
pub fn written(t: Tcb) {
    let c = t.slot_cap(Binding::IpcBuffer.thread_slot());
    kvm::buffer::written(&mut KStore, &c);
}

/// Writes the word at offset `off` of the buffer page at `pa`, for a call
/// that returns more than its registers hold (C15's listing).
pub fn write_word(pa: u64, off: u64, v: u64) {
    debug_assert!(off.is_multiple_of(8) && off < kipc::msg::buffer::SIZE);
    let p = DirectMem.va(pa + off) as *mut u64;
    // SAFETY: a registered buffer's page, RAM that registration found in
    // the direct map read-write, kept alive by the thread's copy in slot 7
    // (K29).
    unsafe { core::ptr::write_volatile(p, v) }
}

/// Reads the word at offset `off` of the buffer page at `pa`, for a call
/// that takes more than its registers hold (C16's listings' paths).
pub fn read_word(pa: u64, off: u64) -> u64 {
    debug_assert!(off.is_multiple_of(8) && off < kipc::msg::buffer::SIZE);
    let p = DirectMem.va(pa + off) as *const u64;
    // SAFETY: a registered buffer's page, RAM that registration found in
    // the direct map read-write, kept alive by the thread's copy in slot 7
    // (K29).
    unsafe { core::ptr::read_volatile(p) }
}
