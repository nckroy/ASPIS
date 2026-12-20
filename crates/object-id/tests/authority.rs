// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Authority derivation (ADR 0070, rules 8 and 9).
//!
//! The known answers were computed apart from this crate, by a Python
//! script that builds each frame by hand and hashes it with
//! `hashlib.sha3_256` (run with `python3 -I`, 2026-11-29, and the nodes'
//! again on 2026-12-19, when the genesis key's algorithm changed):
//!
//! - a node's frame is text("aspis.authority/1") ‖ text("node") ‖
//!   octets(the 10 DER octets of the OID) ‖ octets(the 2,350-octet key):
//!   (4 + 17) + (4 + 4) + (4 + 10) + (4 + 2350) = 2,397 octets;
//! - a deploy's or issuer's is text("aspis.authority/1") ‖ text(kind) ‖
//!   octets(the owner's 32-octet ID): 67 octets for a deploy;
//! - each `len32` is four octets, big-endian;
//! - the UUID is the hash's first 16 octets with octet 6 set to
//!   0x80 | (octet 6 & 0x0f) and octet 8 to 0x80 | (octet 8 & 0x3f).
//!
//! The synthetic key is octet i = (7i + 3) mod 256. The real one is RFC
//! 10073's, Appendix E, from aspis-crypto's vectors.

mod common;
#[path = "../../crypto/tests/common/mod.rs"]
mod vectors;

use aspis_crypto::{algorithm::Algorithm, composite, hash::sha3_256};
use aspis_object_id::{
    Class, ObjectId, Random, Uuid,
    authority::{self, COMPOSITE_OID_DER, COMPOSITE_PUBLIC_KEY_LEN, TAG},
};
use common::Rng;

fn synthetic_key() -> [u8; COMPOSITE_PUBLIC_KEY_LEN] {
    core::array::from_fn(|i| ((i * 7 + 3) % 256) as u8)
}

/// The owners of the known answers, under an example version 8
/// authority.
fn owner(sequence: u64, class: Class, random: [u8; 5]) -> ObjectId {
    let auth: Uuid = "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90".parse().unwrap();
    ObjectId::from_parts(auth, sequence, 1, class, Random::from_octets(random))
}

fn deploy_owner() -> ObjectId {
    owner(0x10000, Class::DEPLOY, [1, 2, 3, 4, 5])
}

fn issuer_owner() -> ObjectId {
    owner(0x10001, Class::GENERAL, [0x0a, 0x0b, 0x0c, 0x0d, 0x0e])
}

#[test]
fn known_answers() {
    assert_eq!(
        authority::node(&synthetic_key()).to_string(),
        "12528448-fb6f-8569-aeda-2c27e0385b35"
    );
    assert_eq!(
        deploy_owner().to_string(),
        "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010000-01-0101-0102030405"
    );
    assert_eq!(
        authority::deploy(&deploy_owner()).unwrap().to_string(),
        "0680697e-4eb6-8c54-a01c-3e35244ee16d"
    );
    assert_eq!(
        authority::issuer(&issuer_owner()).unwrap().to_string(),
        "fb486008-ed37-8476-8b1e-f4941a99374f"
    );
}

/// The frame of rule 8, built by hand and hashed in one shot.
fn node_by_hand(pk: &[u8]) -> Uuid {
    let mut frame = Vec::new();
    for field in [TAG.as_bytes(), b"node", &COMPOSITE_OID_DER, pk] {
        frame.extend_from_slice(&(field.len() as u32).to_be_bytes());
        frame.extend_from_slice(field);
    }
    assert_eq!(frame.len(), 2397);
    Uuid::v8_from_hash(&sha3_256(&frame)[..16].try_into().unwrap())
}

#[test]
fn the_oid_is_the_composites() {
    // The full TLV: tag 0x06, length 8, then aspis-crypto's content
    // octets for id-MLDSA65-RSA3072-PSS-SHA512.
    assert_eq!(COMPOSITE_OID_DER[..2], [0x06, 0x08]);
    assert_eq!(
        Some(&COMPOSITE_OID_DER[2..]),
        Algorithm::MlDsa65Rsa3072PssSha512.oid_der()
    );
    assert_eq!(
        Algorithm::MlDsa65Rsa3072PssSha512.oid(),
        Some("1.3.6.1.5.5.7.6.41")
    );
    assert_eq!(COMPOSITE_PUBLIC_KEY_LEN, composite::PUBLIC_KEY_LEN);
}

#[test]
fn a_real_genesis_key() {
    // RFC 10073's composite public key. A real one's private key is
    // generated from 80 fresh octets of the entropy service (ADR 0069,
    // rule 3).
    let file = include_str!("../../crypto/tests/data/rfc10073.json");
    let file = vectors::vectors(file);
    let tests = file.get("appendixE").get("tests").as_array();
    let pk = vectors::base64(tests[0].get("pk").as_str());
    let pk = composite::CompositeVerifyingKey::from_bytes(&pk)
        .unwrap()
        .to_bytes();
    let auth = authority::node(&pk);
    assert!(auth.is_v8());
    assert_eq!(auth.to_string(), "96983f3e-8856-8cc2-b436-24923e4e0794");
    assert_eq!(auth, node_by_hand(&pk));
    assert_eq!(auth, authority::node(&pk), "stable");
}

#[test]
fn kinds_are_kept_apart() {
    // The same 32 owner octets under each kind give different
    // authorities.
    let mut o = deploy_owner();
    assert_ne!(
        authority::deploy(&o).unwrap(),
        authority::issuer(&o).unwrap()
    );
    // And a different owner gives a different authority.
    let first = authority::deploy(&o).unwrap();
    o = owner(0x10002, Class::DEPLOY, [1, 2, 3, 4, 5]);
    assert_ne!(authority::deploy(&o).unwrap(), first);
}

#[test]
fn deploy_takes_only_a_deploy() {
    assert_eq!(authority::deploy(&owner(0x10000, Class::APP, [0; 5])), None);
    // A deploy ID of another format version isn't one this record knows.
    let auth: Uuid = "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90".parse().unwrap();
    let v2 = ObjectId::from_parts(auth, 0x10000, 2, Class::DEPLOY, Random::ZERO);
    assert_eq!(authority::deploy(&v2), None);
}

#[test]
fn owners_are_minted_ids() {
    // Every owner of a derived authority is a minted ID: version 1, a
    // version 8 authority and a number from 2^16 up (rules 4, 6, 7 and
    // 9). Anything else is a mistake, and both derivations refuse it.
    let v8: Uuid = "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90".parse().unwrap();
    let v4: Uuid = "0e8a3c1f-5b7d-4e2a-9c4f-6d1b3a5e7c90".parse().unwrap();
    for class in [Class::DEPLOY, Class::GENERAL] {
        let refused = [
            // A reserved ID: the Max UUID, which isn't version 8.
            ObjectId::from_parts(Uuid::MAX, 0x10000, 1, class, Random::ZERO),
            // A well-known number under a version 8 authority.
            ObjectId::from_parts(v8, 0xffff, 1, class, Random::ZERO),
            // An authority that isn't version 8.
            ObjectId::from_parts(v4, 0x10000, 1, class, Random::ZERO),
            ObjectId::from_parts(Uuid::NIL, 0x10000, 1, class, Random::ZERO),
            // Another format version.
            ObjectId::from_parts(v8, 0x10000, 2, class, Random::ZERO),
        ];
        for id in refused {
            assert_eq!(authority::issuer(&id), None, "{id}");
            assert_eq!(authority::deploy(&id), None, "{id}");
        }
        let minted = ObjectId::from_parts(v8, 0x10000, 1, class, Random::ZERO);
        assert!(authority::issuer(&minted).is_some());
        assert_eq!(authority::deploy(&minted).is_some(), class == Class::DEPLOY);
    }
    // The well-known IDs are never owners.
    assert_eq!(authority::issuer(&aspis_object_id::well_known::rpc()), None);
}

#[test]
fn no_derivation_gives_a_reserved_or_nil_uuid() {
    let mut rng = Rng(0x6175_7468);
    let mut key = [0; COMPOSITE_PUBLIC_KEY_LEN];
    for i in 0..10_000 {
        // A random minted ID: a version 8 authority, a number from 2^16
        // up, version 1.
        let random = rng.id();
        let id = ObjectId::from_parts(
            Uuid::v8_from_hash(&rng.octets()),
            random.sequence().max(1 << 16),
            ObjectId::VERSION_1,
            random.class(),
            random.random(),
        );
        let derived = if i % 100 == 0 {
            rng.fill(&mut key);
            authority::node(&key)
        } else {
            authority::issuer(&id).unwrap()
        };
        assert!(derived.is_v8());
        assert_ne!(derived, Uuid::MAX);
        assert_ne!(derived, Uuid::NIL);
    }
}
