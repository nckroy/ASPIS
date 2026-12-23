// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The secret types' guarantees that can be checked from outside (ADR 0069,
//! rule 5): each clears itself on drop, those with equality compare in
//! constant time, and none prints its octets. That none is `Clone` or
//! `Copy` is checked by review of their definitions. The crate-private
//! signing keys and X25519 secret key are checked in `src/kat.rs`. AES-128-GCM's key and the
//! header-protection keys exist only with the `quic` feature, and are
//! checked only there. The hybrid key exchange's key and secret are
//! checked with the `hybrid` feature, and X-Wing's secret key with `sealed`.

use aspis_crypto::SharedSecret;
#[cfg(feature = "quic")]
use aspis_crypto::aead::Aes128GcmKey;
use aspis_crypto::aead::{Aes256GcmKey, ChaCha20Poly1305Key};
use aspis_crypto::composite::{CompositeSigningKey, SEED_LEN};
#[cfg(feature = "hybrid")]
use aspis_crypto::hybrid::{X25519MlKem768DecapsulationKey, X25519MlKem768SharedSecret};
use aspis_crypto::mac::{HmacSha256, HmacSha384, HmacSha512, Prk256, Prk384};
use aspis_crypto::ml_kem::MlKem768DecapsulationKey;
#[cfg(feature = "quic")]
use aspis_crypto::quic::{
    Aes128HeaderProtectionKey, Aes256HeaderProtectionKey, ChaCha20HeaderProtectionKey,
};
#[cfg(feature = "sealed")]
use aspis_crypto::xwing::XWingSecretKey;
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

/// Compiles only for types that clear themselves on drop.
fn zod<T: ZeroizeOnDrop>() {}
/// Compiles only for types with constant-time equality.
fn ct<T: ConstantTimeEq + Eq>() {}

/// Every secret type clears itself on drop. The shared secrets, the
/// pseudorandom keys, and the ML-KEM-768 decapsulation key and composite
/// signing key (through the octets they are stored as) have constant-time
/// equality, and `==` goes through it. The AEAD keys, the header-protection keys, the
/// HMAC states and the hybrid decapsulation key have no equality at all:
/// nothing needs to compare them.
#[test]
fn secret_types() {
    zod::<SharedSecret>();
    zod::<Prk256>();
    zod::<Prk384>();
    zod::<ChaCha20Poly1305Key>();
    zod::<Aes256GcmKey>();
    #[cfg(feature = "quic")]
    {
        zod::<Aes128GcmKey>();
        zod::<Aes128HeaderProtectionKey>();
        zod::<Aes256HeaderProtectionKey>();
        zod::<ChaCha20HeaderProtectionKey>();
    }
    zod::<HmacSha256>();
    zod::<HmacSha384>();
    zod::<HmacSha512>();
    zod::<MlKem768DecapsulationKey>();
    zod::<CompositeSigningKey>();
    #[cfg(feature = "hybrid")]
    {
        zod::<X25519MlKem768DecapsulationKey>();
        zod::<X25519MlKem768SharedSecret>();
        ct::<X25519MlKem768SharedSecret>();
    }
    #[cfg(feature = "sealed")]
    {
        zod::<XWingSecretKey>();
        ct::<XWingSecretKey>();
    }

    ct::<SharedSecret>();
    ct::<Prk256>();
    ct::<Prk384>();
    ct::<MlKem768DecapsulationKey>();
    ct::<CompositeSigningKey>();
}

/// The QUIC keys as `Debug` prints them, with the `quic` feature.
#[cfg(feature = "quic")]
fn quic_printed() -> Vec<String> {
    vec![
        format!("{:?}", Aes128GcmKey::from_bytes(&[0x5A; 16])),
        format!("{:?}", Aes128HeaderProtectionKey::from_bytes(&[0x5A; 16])),
        format!("{:?}", Aes256HeaderProtectionKey::from_bytes(&[0x5A; 32])),
        format!("{:?}", ChaCha20HeaderProtectionKey::from_bytes(&[0x5A; 32])),
    ]
}

/// Without `quic` there are no QUIC keys.
#[cfg(not(feature = "quic"))]
fn quic_printed() -> Vec<String> {
    Vec::new()
}

/// The hybrid key exchange's key and secret as `Debug` prints them, with
/// the `hybrid` feature. The secret comes from an exchange, since the type
/// has no constructor from octets.
#[cfg(feature = "hybrid")]
fn hybrid_printed() -> Vec<String> {
    let key = X25519MlKem768DecapsulationKey::from_seed(&[0x5A; 64], &[0x5A; 32]);
    let (_, secret) = key
        .client_share()
        .encapsulate(&[0x5A; 32], &[0x5A; 32])
        .unwrap();
    // The secret's octets aren't 0x5A, so debug_redacts's checks can't see
    // them: look for its own octets here, in hex and as `{:?}` prints them.
    let printed = format!("{secret:?}");
    let own = &secret.as_bytes()[..8];
    let hex: String = own.iter().map(|b| format!("{b:02x}")).collect();
    let decimal = format!("{own:?}");
    let decimal = decimal.trim_start_matches('[').trim_end_matches(']');
    assert!(!printed.contains(&hex), "{printed}");
    assert!(!printed.contains(decimal), "{printed}");
    assert_eq!(printed, "X25519MlKem768SharedSecret(..)");
    vec![format!("{key:?}"), printed]
}

/// Without `hybrid` there is no hybrid key.
#[cfg(not(feature = "hybrid"))]
fn hybrid_printed() -> Vec<String> {
    Vec::new()
}

/// X-Wing's secret key as `Debug` prints it, with the `sealed` feature. Its
/// shared secret is a [`SharedSecret`].
#[cfg(feature = "sealed")]
fn sealed_printed() -> Vec<String> {
    vec![format!(
        "{:?}",
        XWingSecretKey::from_bytes(&[0x5A; 32]).unwrap()
    )]
}

/// Without `sealed` there is no X-Wing key.
#[cfg(not(feature = "sealed"))]
fn sealed_printed() -> Vec<String> {
    Vec::new()
}

/// A composite key whose ξ is 32 octets of 0x5A, and whose primes are the
/// search's for the first pinned seed. No stored form loads without its
/// public key, so it is generated.
fn composite_key() -> CompositeSigningKey {
    let mut seed = [0x5A; SEED_LEN];
    seed[32..].copy_from_slice(&aspis_crypto::fuzz::RSA_KEY_SEEDS[0]);
    CompositeSigningKey::generate(&seed).unwrap()
}

#[test]
fn debug_redacts() {
    let composite = composite_key();
    let bytes = [0x5Au8; 48];
    let hex: String = bytes[..8].iter().map(|b| format!("{b:02x}")).collect();
    // A composite key's octets can't all be 0x5A, so the checks below see
    // only ξ's: look for the first octets of p here.
    let own = &composite.to_bytes()[32..40];
    let p: String = own.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!format!("{composite:?}").contains(&p));
    assert!(!format!("{composite:?}").contains(&format!("{}, {}", own[0], own[1])));
    let printed: Vec<String> = [
        format!("{:?}", SharedSecret::from_bytes(&[0x5A; 32])),
        format!("{:?}", Prk256::from_bytes(&[0x5A; 32])),
        format!("{:?}", Prk384::from_bytes(&bytes)),
        format!("{:?}", ChaCha20Poly1305Key::from_bytes(&[0x5A; 32])),
        format!("{:?}", Aes256GcmKey::from_bytes(&[0x5A; 32])),
        format!("{:?}", HmacSha256::new(&bytes)),
        format!("{:?}", HmacSha384::new(&bytes)),
        format!("{:?}", HmacSha512::new(&bytes)),
        format!("{:?}", MlKem768DecapsulationKey::from_seed(&[0x5A; 64])),
        format!("{composite:?}"),
    ]
    .into_iter()
    .chain(quic_printed())
    .chain(hybrid_printed())
    .chain(sealed_printed())
    .collect();
    for p in &printed {
        assert!(!p.contains(&hex), "{p}");
        assert!(!p.contains("90, 90"), "{p}");
        assert!(!p.contains("0x5a") && !p.contains("0x5A"), "{p}");
        assert!(p.contains(".."), "{p}");
    }
}

#[test]
fn shared_secret_eq() {
    let a = SharedSecret::from_bytes(&[1; 32]);
    let b = SharedSecret::from_bytes(&[1; 32]);
    let mut other = [1; 32];
    other[31] = 2;
    let c = SharedSecret::from_bytes(&other);
    assert!(bool::from(a.ct_eq(&b)));
    assert!(!bool::from(a.ct_eq(&c)));
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(a.as_bytes(), &[1; 32]);

    let p = Prk384::from_bytes(&[3; 48]);
    let mut q = [3; 48];
    q[0] = 4;
    assert_eq!(p, Prk384::from_bytes(&[3; 48]));
    assert_ne!(p, Prk384::from_bytes(&q));
}

#[test]
fn decapsulation_key_eq() {
    let a = MlKem768DecapsulationKey::from_seed(&[1; 64]);
    let mut other = [1; 64];
    other[63] = 2;
    assert_eq!(a, MlKem768DecapsulationKey::from_seed(&[1; 64]));
    assert_ne!(a, MlKem768DecapsulationKey::from_seed(&other));
    assert!(bool::from(
        a.ct_eq(&MlKem768DecapsulationKey::from_seed(&[1; 64]))
    ));
}

/// The hybrid secret compares in constant time: the same exchange gives an
/// equal secret, and another m another one.
#[cfg(feature = "hybrid")]
#[test]
fn hybrid_secret_eq() {
    let key = X25519MlKem768DecapsulationKey::from_seed(&[1; 64], &[2; 32]);
    let share = key.client_share();
    let (_, a) = share.encapsulate(&[3; 32], &[4; 32]).unwrap();
    let (_, b) = share.encapsulate(&[3; 32], &[4; 32]).unwrap();
    let (_, c) = share.encapsulate(&[5; 32], &[4; 32]).unwrap();
    assert!(bool::from(a.ct_eq(&b)));
    assert!(!bool::from(a.ct_eq(&c)));
    assert_eq!(a, b);
    assert_ne!(a, c);
}

/// X-Wing's secret key compares its 32 octets in constant time.
#[cfg(feature = "sealed")]
#[test]
fn xwing_key_eq() {
    let key = |last: u8| {
        let mut octets = [1; 32];
        octets[31] = last;
        XWingSecretKey::from_bytes(&octets).unwrap()
    };
    assert!(bool::from(key(1).ct_eq(&key(1))));
    assert!(!bool::from(key(1).ct_eq(&key(2))));
    assert_eq!(key(1), key(1));
    assert_ne!(key(1), key(2));
}
