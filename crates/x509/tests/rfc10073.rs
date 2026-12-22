// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! RFC 10073's own certificate (appendix E), the library's first vector
//! (ADR 0083, rule 12): made by another implementation, self-signed with
//! our algorithm.

mod common;

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_crypto::hash::sha3_256;
use aspis_x509::ext::KeyUsage;
use aspis_x509::{CaName, Certificate, KeyId, NameError, ProfileError, UnixTime};
use common::rfc10073;

#[test]
fn it_decodes() {
    let der = rfc10073("x5c");
    let certificate = Certificate::decode(&der).unwrap();
    // Decoding wrote it again and compared, so these are the only octets it
    // has.
    assert_eq!(certificate.as_der(), der);
    assert_eq!(certificate.serial().as_octets().len(), 20);
    assert_eq!(
        certificate.serial().to_string(),
        "169853e129214121 66f63fb6201430376485b585".replace(' ', "")
    );
    assert_eq!(certificate.issuer(), certificate.subject());
    assert!(!certificate.subject().is_empty());
    // 2026-01-06 and 2036-01-07, 11:08:00Z.
    let validity = certificate.validity();
    assert_eq!(validity.not_before().seconds(), 1_767_697_680);
    assert_eq!(validity.not_after().seconds(), 2_083_316_880);
    assert!(validity.contains(UnixTime::new(1_800_000_000).unwrap()));

    let extensions = certificate.extensions();
    let usage = extensions.key_usage.as_ref().unwrap();
    assert!(usage.is_critical());
    assert_eq!(*usage.value(), KeyUsage::DIGITAL_SIGNATURE);
    assert_eq!(usage.as_der(), [3, 2, 7, 0x80]);
    assert!(extensions.basic_constraints.is_none());
    assert!(extensions.unknown.is_empty());
}

#[test]
fn it_verifies_with_an_empty_context() {
    let der = rfc10073("x5c");
    let certificate = Certificate::decode(&der).unwrap();
    let octets = rfc10073("pk");
    assert_eq!(certificate.public_key_octets()[..], octets[..]);
    let key = CompositeVerifyingKey::from_bytes(&octets).unwrap();
    assert_eq!(certificate.public_key(), Ok(key.clone()));
    assert_eq!(certificate.verify(&key), Ok(()));

    // The signed part is the input's own octets: after the outer header, up
    // to the algorithm and the signature, which end the certificate.
    let tail = 12 + 5 + 3693;
    assert_eq!(certificate.tbs(), &der[4..der.len() - tail]);
    assert_eq!(certificate.tbs_hash(), sha3_256(certificate.tbs()));
    assert_eq!(
        certificate.key_id().as_octets()[..],
        sha3_256(&octets)[..20]
    );
    assert_eq!(
        certificate.key_id(),
        KeyId::of(certificate.public_key_octets())
    );
}

#[test]
fn a_changed_octet_breaks_the_signature() {
    let der = rfc10073("x5c");
    let key = CompositeVerifyingKey::from_bytes(&rfc10073("pk")).unwrap();
    let name = der.windows(4).position(|w| w == b"IETF").unwrap();
    let not_after = der.windows(6).position(|w| w == b"360107").unwrap();
    // In the issuer's name, a date, and each half of the signature.
    for at in [name, not_after + 5, der.len() - 3000, der.len() - 1] {
        let mut changed = der.clone();
        changed[at] ^= 1;
        let certificate = Certificate::decode(&changed).unwrap();
        assert_eq!(
            certificate.verify(&key),
            Err(ProfileError::Signature),
            "octet {at}"
        );
    }
}

#[test]
fn it_is_no_name_of_ours() {
    let certificate = Certificate::decode(&rfc10073("x5c")).unwrap();
    assert_eq!(CaName::parse(certificate.subject()), Err(NameError::CaName));
}

#[test]
fn a_malformed_key_is_found_when_it_is_used() {
    // The right length, and no key: the RSA half isn't DER.
    let certificate = Certificate::decode(&common::Parts::default().build()).unwrap();
    assert_eq!(certificate.public_key(), Err(ProfileError::Key));
    // Nor is the signature one.
    let key = CompositeVerifyingKey::from_bytes(&rfc10073("pk")).unwrap();
    assert_eq!(certificate.verify(&key), Err(ProfileError::Signature));
}
