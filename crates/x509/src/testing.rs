// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What this crate's tests and the fuzz gate share (feature `testing`): a
//! realm that isn't real. No product crate turns the feature on.
//!
//! Its enterprise number is [`EnterpriseNumber::example`], 32473, which RFC
//! 5612 reserves for documentation. The project owner registers a number of
//! ASPIS's own, which doesn't exist yet (ADR 0083, rule 9).

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_object_id::{Class, ObjectId, Random, Uuid};

use crate::genesis::{self, GenesisStatement};
use crate::path::{self, NeedsCrl, NeedsTree, Purpose, Undated};
use crate::{
    Certificate, EnterpriseNumber, PathError, ProfileError, RealmDomain, RealmPolicy, TrustAnchor,
    UnixTime,
};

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

/// [`path::validate`], with `check` in place of [`Certificate::verify`]: it
/// says whether a key signed a certificate. A test counts the calls, or
/// needs no signature.
pub fn validate_with(
    check: impl FnMut(&Certificate, &CompositeVerifyingKey) -> Result<(), ProfileError>,
    leaf: &Certificate,
    candidates: &[&[u8]],
    anchor: &TrustAnchor,
    peer_realm: &RealmDomain,
    purpose: Purpose<'_>,
    now: UnixTime,
) -> Result<NeedsTree, PathError> {
    path::validate_with(check, leaf, candidates, anchor, peer_realm, purpose, now)
}

/// [`path::validate_undated`], with `check` in place of
/// [`Certificate::verify`].
pub fn validate_undated_with(
    check: impl FnMut(&Certificate, &CompositeVerifyingKey) -> Result<(), ProfileError>,
    leaf: &Certificate,
    candidates: &[&[u8]],
    anchor: &TrustAnchor,
    peer_realm: &RealmDomain,
    purpose: Purpose<'_>,
) -> Result<Undated, PathError> {
    path::validate_undated_with(check, leaf, candidates, anchor, peer_realm, purpose)
}

/// [`path::validate_tree_signer`], with `check` in place of
/// [`Certificate::verify`].
pub fn validate_tree_signer_with(
    check: impl FnMut(&Certificate, &CompositeVerifyingKey) -> Result<(), ProfileError>,
    certificate: &Certificate,
    anchor: &TrustAnchor,
    number: EnterpriseNumber,
    now: UnixTime,
) -> Result<NeedsCrl, PathError> {
    path::validate_tree_signer_with(check, certificate, anchor, number, now)
}

/// [`genesis::verify_genesis`], with `check` in place of
/// [`Certificate::verify`].
pub fn verify_genesis_with(
    check: impl FnMut(&Certificate, &CompositeVerifyingKey) -> Result<(), ProfileError>,
    certificate: &Certificate,
    genesis_key: &CompositeVerifyingKey,
    realm: &RealmDomain,
    now: UnixTime,
) -> Result<GenesisStatement, PathError> {
    genesis::verify_genesis_with(check, certificate, genesis_key, realm, now)
}
