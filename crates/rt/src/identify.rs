// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a capability is, for a capability type's check (kernel
//! specification K75; ADR 0066, rule 1;
//! docs/design/call-language.md, "Capability types").
//!
//! `cnode/identify` reports a capability's kind as the ADR 0070 number of
//! its kind's interface, 0 for an empty slot, a zombie, or a kind with no
//! interface yet (a frame, until C20), and its rights; never its badge.
//! [`identify`] turns that into idl-rt's [`Identity`]: an endpoint is a
//! session capability, and every other kind a kernel object named by its
//! interface. Identify can't say whether a memory object is immutable, so
//! for a memory object the runtime asks `memory/info`, whose flags carry
//! it. A capability type's check is then idl-rt's ([`check_cap`]).
//!
//! This is the seam C18's dispatchers use to check a received
//! capability's type (`Responder::identify`).
//!
//! **Which slot.** `cnode/identify` is a CNode operation: it takes a slot
//! at exactly its depth (`kcap::lookup::lookup_slot`), while an
//! invocation resolves all 64 bits and stops at the first capability that
//! isn't a CNode (`kcap::lookup::lookup_cap`). Both walk the same CNodes,
//! so where identify at depth 64 names a slot it is the one the
//! invocation reaches; it fails where the walk meets a capability that
//! isn't a CNode with bits left, and where a CNode's guard doesn't fit the
//! bits left, where the invocation fails too. So [`reached`] asks at the depth the
//! record of the process's CNodes gives (`crate::cspace::resolve`), and
//! when that is short of 64 it asks at depth 64 first: so it names a slot
//! through a CNode the record doesn't hold, such as the root server's
//! bridge and untyped CNodes, which the record can't hold all of
//! (`crate::cspace::MAX`). A CNode the fallback finds short of 64 bits is
//! one the invocation would have walked into, and failed in, as depth 64
//! did: [`identify`] reports no capability there.

use aspis_interfaces::aspis::kernel::{cnode::v1 as cnode, memory::v1 as memory};
use aspis_object_id::well_known;
use idl_rt::cap::Rights;
use idl_rt::error::CallError;
use idl_rt::meta::{CapType, Identity, Kind};

use crate::cspace;
use crate::kernel::{CNode, Local, Memory, local};

/// What `cnode/identify` says of a slot.
pub type Identified = cnode::methods::identify::Results;

/// The memory object's flag that it is immutable: bit 8 of
/// `memory/info`'s flags (kvm's `Flags::encode`).
pub const IMMUTABLE: u64 = 1 << 8;

/// An identify's error: the capability's address didn't resolve, or no
/// root CNode is recorded (`crate::cspace::install_root`).
pub type IdentifyError = CallError<'static, cnode::errors::Error<'static>>;

/// The idl-rt kind of a public kind (module docs): None for 0, or for a
/// number that names no kernel interface.
pub fn kind_of(public: u16) -> Option<Kind<'static>> {
    if public == well_known::KERNEL_ENDPOINT {
        return Some(Kind::Endpoint);
    }
    let name = well_known::name_of(public)?;
    name.starts_with("aspis.kernel.")
        .then_some(Kind::Object(name))
}

/// `cnode/identify` of the slot an invocation of `address` reaches, and
/// the depth it named the slot at (module docs, "Which slot"): one call
/// when the record resolves all 64 bits, else depth 64 first and the
/// record's depth when that fails.
pub fn reached(address: u64) -> Result<(Identified, u8), IdentifyError> {
    let root = CNode::from(cspace::root().ok_or_else(|| local(Local::NoRoot))?);
    let (index, depth) = cspace::resolve(address).ok_or_else(|| local(Local::NoRoot))?;
    if depth < 64
        && let Ok(r) = cnode::Calls::identify(&root, address, 64)
    {
        return Ok((r, 64));
    }
    Ok((cnode::Calls::identify(&root, index, depth)?, depth))
}

/// What the capability at `address` in the caller's space is: None for no
/// capability, a zombie, or a kind with no interface. It names the slot an
/// invocation of the address reaches ([`reached`]).
pub fn identify(address: u64) -> Result<Option<Identity<'static>>, IdentifyError> {
    let (r, depth) = reached(address)?;
    // A CNode short of 64 bits: the invocation walks into it and fails
    // (module docs, "Which slot").
    if depth < 64 && r.kind.0 == well_known::KERNEL_CNODE {
        return Ok(None);
    }
    let Some(kind) = kind_of(r.kind.0) else {
        return Ok(None);
    };
    let immutable = r.kind.0 == well_known::KERNEL_MEMORY
        // A failed info leaves it false: a check that needs immutable
        // then refuses, never accepts.
        && memory::Calls::info(&Memory::from(idl_rt::kernel::Slot(address)))
            .is_ok_and(|i| i.flags & IMMUTABLE != 0);
    Ok(Some(Identity {
        kind,
        rights: Rights(r.rights.0 & 0xf),
        immutable,
    }))
}

/// Why [`check_cap`] refused.
#[derive(Clone, Debug, PartialEq)]
pub enum CheckError {
    /// Identify failed.
    Identify(IdentifyError),
    /// The capability isn't of the type, or lacks these rights (all the
    /// type needs, when its kind is wrong).
    Mismatch(Rights),
}

/// Checks that the capability at `address` is of type `t`
/// (`idl_rt::meta::CapType::check`).
pub fn check_cap(t: &CapType, address: u64) -> Result<(), CheckError> {
    let id = identify(address).map_err(CheckError::Identify)?;
    t.check(id).map_err(CheckError::Mismatch)
}
