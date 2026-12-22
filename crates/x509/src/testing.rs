// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What this crate's tests and the fuzz gate share (feature `testing`): a
//! realm that isn't real. No product crate turns the feature on.
//!
//! Its enterprise number is [`EnterpriseNumber::example`], 32473, which RFC
//! 5612 reserves for documentation. Whether ASPIS registers a number of its
//! own is an open question for the project owner (ADR 0083, rule 9).

use aspis_object_id::{Class, ObjectId, Random, Uuid};

use crate::{EnterpriseNumber, RealmPolicy};

/// The test realm's domain, under a name reserved for tests (RFC 6761).
pub const REALM: &str = "realm.test";

/// The test realm's object ID.
pub fn realm_id() -> ObjectId {
    ObjectId::from_parts(
        Uuid::v8_from_hash(&[0x5a; Uuid::LEN]),
        ObjectId::FIRST_MINTED,
        ObjectId::VERSION_1,
        Class::REALM,
        Random::from_octets([1, 2, 3, 4, 5]),
    )
}

/// The test realm's policies.
pub fn realm_policy() -> Option<RealmPolicy> {
    RealmPolicy::derive(EnterpriseNumber::example(), &realm_id()).ok()
}
