// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Known answers for X-Wing, from draft-connolly-cfrg-xwing-kem-11's
//! Appendix C (ADR 0069, rule 7), and the checks of rule 5.

mod common;

use aspis_crypto::Error;
use aspis_crypto::xwing::{
    CIPHERTEXT_LEN, PUBLIC_KEY_LEN, RANDOMNESS_LEN, XWingCiphertext, XWingPublicKey, XWingSecretKey,
};
use common::{Value, array, field, vectors};

const VECTORS: &str = include_str!("data/xwing-11.json");

fn tests() -> Vec<Value> {
    let tests = vectors(VECTORS).get("tests").as_array().to_vec();
    assert_eq!(tests.len(), 3);
    tests
}

/// A key of our own, and what is made for it.
fn pair() -> (XWingSecretKey, XWingPublicKey) {
    let key = XWingSecretKey::from_bytes(&[0x21; 32]).unwrap();
    let public = key.public_key();
    (key, public)
}

/// `public` with its X25519 half replaced.
fn with_x25519(public: &XWingPublicKey, x25519: &[u8; 32]) -> XWingPublicKey {
    let mut octets = public.to_bytes();
    octets[1184..].copy_from_slice(x25519);
    XWingPublicKey::from_bytes(&octets).unwrap()
}

/// Every value of the draft's vectors comes out, octet for octet.
#[test]
fn the_drafts_vectors() {
    for t in &tests() {
        let id = t.get("tcId").as_str();
        // The draft's seed is the secret key itself (section 5.2.1).
        assert_eq!(field(t, "seed"), field(t, "sk"), "{id}");
        let key = XWingSecretKey::from_bytes(&array(t, "sk")).unwrap();
        let public = XWingPublicKey::from_bytes(&field(t, "pk")).unwrap();
        assert_eq!(key.public_key(), public, "{id}");
        assert_eq!(public.to_bytes().as_slice(), field(t, "pk"), "{id}");
        let (ct, secret) = public.encapsulate(&array(t, "eseed")).unwrap();
        assert_eq!(ct.to_bytes().as_slice(), field(t, "ct"), "{id}");
        assert_eq!(secret.as_bytes(), &array::<32>(t, "ss"), "{id}");
        let read = XWingCiphertext::from_bytes(&field(t, "ct")).unwrap();
        assert_eq!(key.decapsulate(&read).unwrap(), secret, "{id}");
    }
}

#[test]
fn lengths() {
    let public = pair().1.to_bytes().to_vec();
    for n in [0, 32, 1184, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
        let mut octets = public.clone();
        octets.resize(n, 0);
        assert_eq!(XWingPublicKey::from_bytes(&octets), Err(Error::Length));
    }
    for n in [0, 32, 1088, CIPHERTEXT_LEN - 1, CIPHERTEXT_LEN + 1] {
        let octets = vec![0; n];
        assert_eq!(XWingCiphertext::from_bytes(&octets), Err(Error::Length));
    }
}

/// FIPS 203's modulus check: the first coefficient of the ML-KEM half is
/// set to q, 3329.
#[test]
fn a_public_key_that_fails_the_modulus_check_is_refused() {
    let mut octets = pair().1.to_bytes();
    octets[0] = 0x01;
    octets[1] = octets[1] & 0xf0 | 0x0d;
    assert_eq!(XWingPublicKey::from_bytes(&octets), Err(Error::Modulus));
    octets[0] = 0x00;
    assert!(XWingPublicKey::from_bytes(&octets).is_ok());
}

/// Zeros are what nobody drew: as the secret key, and as either half of an
/// encapsulation's random octets.
#[test]
fn zeros_are_refused() {
    assert_eq!(
        XWingSecretKey::from_bytes(&[0; 32]).err(),
        Some(Error::KeyGeneration)
    );
    let mut one = [0; 32];
    one[31] = 1;
    assert!(XWingSecretKey::from_bytes(&one).is_ok());
    let (_, public) = pair();
    let zero_halves = [0..RANDOMNESS_LEN, 0..32, 32..RANDOMNESS_LEN];
    for zero in zero_halves {
        let mut randomness = [7; RANDOMNESS_LEN];
        randomness[zero.clone()].fill(0);
        assert_eq!(
            public.encapsulate(&randomness).err(),
            Some(Error::KeyGeneration),
            "{zero:?}"
        );
        randomness[zero.end - 1] = 1;
        randomness[zero.start] = 1;
        assert!(public.encapsulate(&randomness).is_ok(), "{zero:?}");
    }
}

/// A public key or a ciphertext whose X25519 half is of small order gives an
/// all-zero secret, on which the draft is silent and ADR 0069, rule 5 isn't.
#[test]
fn an_all_zero_x25519_secret_is_refused() {
    let (key, public) = pair();
    let mut one = [0; 32];
    one[0] = 1;
    for point in [[0; 32], one] {
        assert_eq!(
            with_x25519(&public, &point).encapsulate(&[7; 64]).err(),
            Some(Error::NonContributory)
        );
        let (ct, _) = public.encapsulate(&[7; 64]).unwrap();
        let mut octets = ct.to_bytes();
        octets[1088..].copy_from_slice(&point);
        let ct = XWingCiphertext::from_bytes(&octets).unwrap();
        assert_eq!(key.decapsulate(&ct).err(), Some(Error::NonContributory));
    }
}

/// A changed ciphertext, one for another key, and other random octets each
/// give another secret. None is refused, since ML-KEM rejects implicitly.
#[test]
fn whatever_is_changed_changes_the_secret() {
    let (key, public) = pair();
    let (ct, secret) = public.encapsulate(&[7; 64]).unwrap();
    assert_eq!(key.decapsulate(&ct).unwrap(), secret);
    for at in [0, 500, 1087, 1088, 1100] {
        let mut octets = ct.to_bytes();
        octets[at] ^= 4;
        let changed = XWingCiphertext::from_bytes(&octets).unwrap();
        assert_ne!(key.decapsulate(&changed).unwrap(), secret, "octet {at}");
    }
    let other = XWingSecretKey::from_bytes(&[0x22; 32]).unwrap();
    assert_ne!(other.decapsulate(&ct).unwrap(), secret);
    for at in [0, 31, 32, 63] {
        let mut randomness = [7; RANDOMNESS_LEN];
        // Not a bit that X25519 clamps away.
        randomness[at] ^= 8;
        let (other_ct, other) = public.encapsulate(&randomness).unwrap();
        assert_ne!(other, secret, "octet {at}");
        assert_ne!(other_ct, ct, "octet {at}");
    }
}

/// The recipient's X25519 key is in the combiner. ML-KEM's binding alone
/// would let two keys that share the ML-KEM half share a secret too, if their
/// X25519 halves were made to give the same one.
#[test]
fn the_combiner_takes_both_public_keys() {
    let (_, public) = pair();
    let mut top = public.to_bytes();
    // RFC 7748 masks this bit, so both keys give one X25519 secret.
    top[1215] ^= 0x80;
    let twin = XWingPublicKey::from_bytes(&top).unwrap();
    let (a, b) = (
        public.encapsulate(&[7; 64]).unwrap(),
        twin.encapsulate(&[7; 64]).unwrap(),
    );
    assert_eq!(a.0.to_bytes()[1088..], b.0.to_bytes()[1088..]);
    assert_ne!(a.1, b.1);
}
