// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Deriving authorities (ADR 0070, rules 8 and 9), with the `authority`
//! feature.
//!
//! Every authority is a version 8 UUID cut from a SHA3-256 hash over a
//! tagged frame of core-rule fields (ADR 0062, rule 3), each a `len32`
//! length and then its octets:
//!
//! ```text
//! h = SHA3-256( text("aspis.authority/1") ‖ text(kind) ‖ octets(…) … )
//! ```
//!
//! - A node's ([`node`]): kind `node`, then the genesis key's algorithm
//!   identifier and its public key. Only the composite signature key is
//!   hashed; the key-encapsulation keys are operational (ADR 0001, rule
//!   3; ADR 0003, rule 2).
//! - A deploy's ([`deploy`]) and an external issuer's ([`issuer`]): kind
//!   `deploy` or `issuer`, then the 32-octet ID of the object that owns
//!   the authority. Object IDs are never reused, so a recreated deploy or
//!   a re-trusted issuer gets a new authority, and a revoked branch never
//!   comes back (ADR 0017, rule 5; ADR 0026, rule 11).
//! - Kind [`KIND_PUBLISHER`] is reserved and not defined (D110).
//!
//! The UUID is h's first 16 octets with RFC 9562's version 8 and variant
//! set ([`Uuid::v8_from_hash`]). The registry still enrolls each
//! authority and refuses one it already knows (ADR 0001, rule 6).

use aspis_crypto::hash::Sha3_256;

use crate::{Class, ObjectId, Uuid};

/// The frame's tag, which names this derivation and its version.
pub const TAG: &str = "aspis.authority/1";

/// The kind of a node's authority (rule 8).
pub const KIND_NODE: &str = "node";
/// The kind of a deploy's authority (rule 9).
pub const KIND_DEPLOY: &str = "deploy";
/// The kind of an external issuer's authority (rule 9).
pub const KIND_ISSUER: &str = "issuer";
/// Reserved for a publisher's authority, whose input D110 decides. No
/// function here derives one.
pub const KIND_PUBLISHER: &str = "publisher";

/// The complete DER encoding of the genesis key's algorithm identifier,
/// `id-MLDSA65-RSA3072-PSS-SHA512` (1.3.6.1.5.5.7.6.41), with its tag
/// `0x06` and length included (rule 8). A later genesis algorithm hashes its own
/// OID, so its keys can't collide with these (ADR 0003, rule 5).
pub const COMPOSITE_OID_DER: [u8; 10] =
    [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x29];

/// The length of the genesis key's public key: RFC 10073's composite
/// public key, ML-DSA-65's 1,952 octets and then RSA-3072's 398 in DER.
pub const COMPOSITE_PUBLIC_KEY_LEN: usize = 2350;

/// The authority of a node whose genesis public key is `public_key`
/// (ADR 0070, rule 8), as `aspis-crypto` encodes it
/// (`CompositeVerifyingKey::to_bytes`).
pub fn node(public_key: &[u8; COMPOSITE_PUBLIC_KEY_LEN]) -> Uuid {
    derive(KIND_NODE, &[&COMPOSITE_OID_DER, public_key])
}

/// The authority of the deploy whose object ID is `deploy` (ADR 0070,
/// rule 9). `None` unless the ID is a minted one ([`is_minted`]) of
/// class deploy.
pub fn deploy(deploy: &ObjectId) -> Option<Uuid> {
    if deploy.class() != Class::DEPLOY || !is_minted(deploy) {
        return None;
    }
    Some(derive(KIND_DEPLOY, &[deploy.as_octets()]))
}

/// The authority of the external issuer whose trust registration in the
/// registry has the ID `registration` (ADR 0070, rule 9). `None` unless
/// the ID is a minted one ([`is_minted`]). The registration's class is
/// C36's, so it isn't checked here.
pub fn issuer(registration: &ObjectId) -> Option<Uuid> {
    if !is_minted(registration) {
        return None;
    }
    Some(derive(KIND_ISSUER, &[registration.as_octets()]))
}

/// Whether `owner` could be a minted ID, as every owner of a derived
/// authority is: format version 1, a version 8 authority (so never the
/// reserved one), and a sequence number at or above 2^16 (rules 4, 6
/// and 7).
fn is_minted(owner: &ObjectId) -> bool {
    owner.version() == ObjectId::VERSION_1 && owner.authority().is_v8() && !owner.is_well_known()
}

/// Absorbs a core-rule `text` or `octets` field: a `len32` length, then
/// the value.
fn field(h: &mut Sha3_256, value: &[u8]) {
    // Every field here is far shorter than 2^32 octets.
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    h.update(&len.to_be_bytes());
    h.update(value);
}

/// The version 8 UUID of text(TAG) ‖ text(kind) ‖ octets(part) ….
fn derive(kind: &str, parts: &[&[u8]]) -> Uuid {
    let mut h = Sha3_256::new();
    field(&mut h, TAG.as_bytes());
    field(&mut h, kind.as_bytes());
    for part in parts {
        field(&mut h, part);
    }
    let digest = h.finalize();
    let mut first = [0; Uuid::LEN];
    for (out, b) in first.iter_mut().zip(digest) {
        *out = b;
    }
    Uuid::v8_from_hash(&first)
}
