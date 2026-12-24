// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who this node is to the others: nobody, until C36 enrolls nodes. This
//! is the one place that says so. The engine takes [`credentials`] once, when
//! it is made, and the asker asks [`node`] for signatures and [`tree`] what
//! the authorization tree says.
//!
//! A test build has `test_identity.rs` in this module's place.

use alloc::vec::Vec;

use aspis_driver::{Calls, Process};
use aspis_net::locator::Location;
use aspis_network_server::serving::{ASKER, Share};
use aspis_object_id::Uuid;
use aspis_rpc::calls::Served;
use aspis_rpc::peers::{Credentials, Identity, Nobody, Tree};
use aspis_rt::slots::CSlot;

/// The asker's stack. Its deepest call is a bind, as the network thread's is,
/// which has used 41 KB. Its own isn't measured: the test's asker signs too.
pub const STACK: u64 = 64 << 10;
/// Its heap. It has as much as each other thread that calls.
pub const HEAP: usize = 64 << 10;
/// Its share of the core.
pub const SHARE: Share = ASKER;

/// Whoever has this node's key.
pub fn node() -> impl Identity {
    Nobody
}

/// Whoever knows the authorization tree: none is there before C30a's replica
/// is joined to this program, and so every peer is refused.
pub fn tree(_: &Calls<'_>) -> impl Tree + use<> {
    Nobody
}

pub fn credentials() -> Option<Credentials> {
    node().credentials()
}

pub fn is_there() -> bool {
    credentials().is_some()
}

/// Another node, by its authority, and where it is, that the program knows
/// from its start: none.
pub fn place(_: &Process<'_, '_>) -> Option<(Uuid, Location)> {
    None
}

/// What other nodes may bind here. Production has nothing for them yet: each
/// interface comes with the chunk whose peers need it, and with its grants in
/// the boot manifest, which are marked `remote`.
pub fn served(_: &Process<'_, '_>) -> Vec<Served<CSlot>> {
    Vec::new()
}
