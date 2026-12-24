// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A modeled realm and a modeled node, for the tests.

#![allow(dead_code)]

pub mod machine;
pub mod realm;

use super::common;

/// The disk, the entropy service and the storage server around the real key
/// service.
#[allow(clippy::duplicate_mod)]
#[path = "../../../keys/tests/common/model.rs"]
pub mod model;

/// The realm that the ceremony founded, with the real registry and CA. **It has
/// its own copies of the two modules below,** so its open keys and its power
/// aren't the machine's.
#[allow(clippy::duplicate_mod)]
#[path = "../../../registry/tests/world/mod.rs"]
pub mod world;

/// The committed TEST keys with signatures that are remembered.
#[allow(clippy::duplicate_mod)]
#[path = "../../../ceremony/tests/node/scheme.rs"]
pub mod scheme;

/// `n` runs per change, times the environment variable `name` if it is set.
pub fn runs(name: &str, n: u64) -> u64 {
    let scale = std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
    n.saturating_mul(scale.unwrap_or(1).max(1))
}

/// What a node knows of its realm.
pub type Known = aspis_node_identity::stored::Realm;
