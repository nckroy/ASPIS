// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's UUID, under which its record is stored. **This is the only
//! place that says where it comes from.**
//!
//! A production node has none yet, so its record has no place, and the time
//! service says `no_identity`. A test build has the storage server's test
//! authority. Once the key service is there (C25), it is asked here, and the
//! eventcount of its changes is what [`Identity::changes`] reads. The
//! keeper's thread must then wait for that one too (`crate::keeping`).

use aspis_object_id::Uuid;
use aspis_time::keeper::{Failure, Identity};

/// The storage server's own of test builds
/// (`aspis_storage::test_start::AUTHORITY`). A test of that crate compares
/// the two.
#[cfg(aspis_test_build)]
const NODE: Option<Uuid> = Some(Uuid::from_octets(*b"aspis-\x80t\x80est-aut"));
#[cfg(not(aspis_test_build))]
const NODE: Option<Uuid> = None;

/// What this build knows of the node. It never changes.
pub struct Node;

impl Identity for Node {
    fn changes(&mut self) -> u64 {
        0
    }

    fn node(&mut self, _: u64) -> Result<Option<Uuid>, Failure> {
        Ok(NODE)
    }
}
