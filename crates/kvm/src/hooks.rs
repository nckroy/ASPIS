// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `kcap`'s deletion does to C15's kinds and bindings (kernel
//! specification, "Derivation and revocation", "Kernel bindings that hold
//! capabilities"): the kernel's hooks, and the host model's, call these for
//! the cases that are C15's and handle the rest themselves.
//!
//! - A mapping record's copy unbinds in steps, clearing its range's
//!   entries ([`crate::mapping::unbind_step`]).
//! - A memory object's copy of its pager's endpoint unbinds in steps,
//!   dropping the page requests the pager hasn't received
//!   ([`crate::pager::unbind_step`]).
//! - A read-through clone's copy of its root's capability unbinds in
//!   steps, cutting the read-through: the mark, the walk of its mappings,
//!   then leaving the root's readers ([`crate::reader::unbind_step`];
//!   K78).
//! - A device's copy of a memory object it reaches by DMA unbinds in steps:
//!   entries cleared, invalidated, then the pages unpinned
//!   ([`crate::dma::unbind_step`]; C20a).
//! - A thread's copy of its IPC buffer's memory object unpins the page and
//!   leaves its object's registrations ([`crate::buffer::detach`]): the
//!   hooks call it from their thread-binding case, which also unregisters
//!   the buffer in the thread.
//! - An address space's zombie drains its mapping records, then its tables
//!   ([`crate::space::drain_step`]).
//! - A memory object's zombie drains its teardown: its own entries, a
//!   clone's copy of its root's capability, its snapshot clones, killed,
//!   its pending pages, then its pages ([`crate::destroy::drain_step`]).

use kcap::SlotRef;
use kcap::cap::{Binding, Cap, ZombieKind};
use kcap::delete::Unbound;

use crate::store::VmStore;
use crate::{Obj, dma, mapping, object, pager, reader, space};

/// One step of unbinding `cap` from `slot`, if it is a mapping record's
/// copy of a memory object or a device memory object, a memory object's
/// copy of its pager's endpoint, a read-through clone's copy of its root's
/// capability, or a device's copy of a memory object. `None` for every other binding.
pub fn unbind_step<S: VmStore>(s: &mut S, slot: SlotRef, cap: &Cap) -> Option<Unbound> {
    match (cap, cap.binding()) {
        (Cap::MemoryObject { .. } | Cap::DeviceMemory { .. }, Some(Binding::Mapping)) => {
            Some(mapping::unbind_step(s, slot))
        }
        (Cap::Endpoint { .. }, Some(Binding::PagerEndpoint)) => Some(pager::unbind_step(s, slot)),
        (Cap::MemoryObject { .. }, Some(Binding::ReadThrough)) => {
            Some(reader::unbind_step(s, slot, cap))
        }
        (Cap::MemoryObject { .. }, Some(Binding::Dma)) => Some(dma::unbind_step(s, slot)),
        _ => None,
    }
}

/// One step of draining `zombie`, if it is an address space's or a memory
/// object's: true when nothing is left. `None` for every other zombie.
pub fn drain<S: VmStore>(s: &mut S, zombie: &Cap) -> Option<bool> {
    match *zombie {
        Cap::Zombie {
            kind: ZombieKind::AddressSpace,
            ptr,
            ..
        } => Some(space::drain_step(s, ptr)),
        Cap::Zombie {
            kind: ZombieKind::MemoryObject,
            ptr,
            ..
        } => Some(object::drain_step(s, Obj(ptr))),
        _ => None,
    }
}

/// Frees the mapping records whose copies other deletions removed
/// ([`crate::mapping::reap`]): the kernel calls it after each capability
/// operation.
pub fn after_delete<S: VmStore>(s: &mut S) {
    mapping::reap(s);
}
