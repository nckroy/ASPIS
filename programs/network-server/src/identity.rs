// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who this node is to the others: nobody, until C36 enrolls nodes. This
//! is the one place that says so. The engine takes [`credentials`] once, when
//! it is made, and the asker asks [`node`] for signatures and [`tree`] what
//! the authorization tree says.

use aspis_rpc::peers::{Credentials, Identity, Nobody, Tree};

/// Whoever has this node's key.
pub fn node() -> impl Identity {
    Nobody
}

/// Whoever knows the authorization tree: none is there before C30a's replica
/// is joined to this program, and so every peer is refused.
pub fn tree() -> impl Tree {
    Nobody
}

pub fn credentials() -> Option<Credentials> {
    node().credentials()
}

pub fn is_there() -> bool {
    credentials().is_some()
}
