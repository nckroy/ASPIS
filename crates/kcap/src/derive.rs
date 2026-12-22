// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a copy may be: seL4's `deriveCap` (kernel specification,
//! "Derivation and revocation"). Copy, mint, transfer and the kernel's
//! bindings all derive before they insert.

use crate::cap::Cap;

/// Why a capability can't be derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeriveError {
    /// The slot is empty.
    Empty,
    /// The capability can't be copied: a zombie, or an untyped capability
    /// that has children, which must be revoked first, as in seL4. A
    /// scheduling-control capability copies like any other, as in seL4
    /// 17.0.0's `deriveCap`, whose default case returns the capability
    /// unchanged (C12). Interrupt control doesn't, as seL4's `deriveCap`
    /// nulls `IRQControl`, nor does the power capability (C72; ADR 0081,
    /// rule 1), and nor does an ITS table or an SMMU table, which only the
    /// kernel holds (C13b, K40; C20a, K85).
    NotDerivable,
}

/// The capability a copy of `cap` gets, before any rights are dropped.
/// `has_children` says whether anything derives from `cap`.
///
/// A binding's copy is the plain capability, without its role, as seL4's
/// `Arch_deriveCap` clears a frame capability's mapped address: a thread's
/// copy of an endpoint or a scheduling context (C12), of an eventcount or
/// of its IPC buffer's frame (C14), a wait-set entry's copy of its
/// eventcount (C14), and a mapping record's copy of its memory object, a
/// thread's copy of its IPC buffer's memory object, a memory object's copy
/// of its pager's endpoint and a read-through clone's copy of its root's
/// capability (C15). The copy is a child of the binding, so revoking the
/// binding, or anything it derives from, reaches it. Deleting the binding
/// alone doesn't: the copy stays under the capability the binding was made
/// from. The kernel's Unmap revokes each mapping's copy before it deletes
/// it, so unmapping reaches the copy too (kernel specification K42). A copy of a
/// mapping's copy is the memory-object capability without its role; a copy
/// of a read-through clone's is a plain read-only one; a clone of the clone
/// keeps its own copy beside it, made by
/// [`crate::ops::bind_read_through_beside`] (K78). A pager capability
/// copies as a pager capability; the memory-object capabilities it yields
/// are made by [`crate::ops::derive_memory_object`].
///
/// An interrupt handler and an ITS device copy unchanged, as seL4's
/// `IRQHandler` does (C13b). The copy a handler keeps of its eventcount is
/// a plain eventcount capability, made as any copy is.
///
/// C16: a job's copy of its memory endpoint is a binding like the others.
/// An object piece's untyped capability copies as a plain untyped
/// capability of the same job, without its role: that copy is the one its
/// process retypes from ([`crate::cap::Piece`]). Every untyped copy keeps
/// its job. A job and a job-memory capability copy unchanged.
///
/// C17a: a log-ring capability copies unchanged, as scheduling control
/// does; with its badge, since C19a.
///
/// C20a: a device and a device-control capability copy unchanged; a
/// narrower device control is made by
/// [`crate::ops::narrow_device_control`]. A copy of a DMA mapping's binding
/// is a plain memory-object capability, as a mapping's is.
pub const fn derive(cap: &Cap, has_children: bool) -> Result<Cap, DeriveError> {
    match *cap {
        Cap::Null => Err(DeriveError::Empty),
        Cap::Zombie { .. }
        | Cap::IrqControl
        | Cap::Power
        | Cap::ItsTable { .. }
        | Cap::SmmuTable { .. } => Err(DeriveError::NotDerivable),
        Cap::Untyped { .. } if has_children => Err(DeriveError::NotDerivable),
        Cap::Untyped {
            base,
            bits,
            device,
            watermark,
            job,
            piece: Some(_),
        } => Ok(Cap::Untyped {
            base,
            bits,
            device,
            watermark,
            job,
            piece: None,
        }),
        Cap::Frame {
            base,
            size,
            device,
            rights,
            binding: Some(_),
        } => Ok(Cap::Frame {
            base,
            size,
            device,
            rights,
            binding: None,
        }),
        Cap::Eventcount {
            ptr,
            rights,
            binding: Some(_),
            ..
        } => Ok(Cap::Eventcount {
            ptr,
            rights,
            binding: None,
            set_bits: 0,
        }),

        Cap::Endpoint {
            ptr,
            rights,
            badge,
            binding: Some(_),
        } => Ok(Cap::Endpoint {
            ptr,
            rights,
            badge,
            binding: None,
        }),
        Cap::SchedContext {
            ptr,
            bits,
            binding: Some(_),
        } => Ok(Cap::SchedContext {
            ptr,
            bits,
            binding: None,
        }),
        Cap::MemoryObject {
            ptr,
            rights,
            binding: Some(_),
            ..
        } => Ok(Cap::MemoryObject {
            ptr,
            rights,
            binding: None,
            page: 0,
        }),
        Cap::DeviceMemory {
            base,
            bits,
            rights,
            non_cacheable,
            pages,
            binding: Some(_),
        } => Ok(Cap::DeviceMemory {
            base,
            bits,
            rights,
            non_cacheable,
            pages,
            binding: None,
        }),
        other => Ok(other),
    }
}
