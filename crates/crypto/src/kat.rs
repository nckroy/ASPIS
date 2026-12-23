// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Known answers that need what the public API doesn't give (ADR 0069,
//! rule 7):
//!
//! - the standalone Ed25519 and ML-DSA-65 signing keys, which are
//!   crate-private, because only the composite signs (ADR 0020, rule 2);
//! - X25519, which is crate-private, because only the hybrid key exchange
//!   uses it (ADR 0069, rule 2);
//! - RSA-3072, which is crate-private, because only the composite signs
//!   and verifies with it (ADR 0069, rule 2);
//! - AES-SIV with RFC 5297's vector of associated data, of which the
//!   public API gives the form with one element and a nonce;
//! - the DRBG's request counter, which can't reach its limit in a test;
//! - the libraries' expanded key forms, which NIST's ACVP vectors use for
//!   signing and decapsulation. ASPIS keys come only from seeds, so the
//!   public API never takes them. Both crates deprecate those forms, so
//!   the tests that use them allow it.
//!
//! The vector files and their reader are the integration tests' own, in
//! `tests/`.

#[path = "../tests/common/mod.rs"]
mod common;

/// Compiles only for types that clear themselves on drop.
#[cfg(any(feature = "x25519", feature = "ed25519", feature = "ml-dsa"))]
fn zod<T: zeroize::ZeroizeOnDrop>() {}

/// HMAC_DRBG refuses to generate once it has served 2^48 requests (NIST SP
/// 800-90A, Table 2), leaving the buffer as it was, until it is reseeded.
/// Its known answers are in `tests/drbg.rs`.
#[cfg(feature = "sha2")]
#[test]
fn drbg_reseed_interval() {
    use crate::Error;
    use crate::drbg::HmacDrbg;

    let mut drbg = HmacDrbg::new(&[1; 32], &[2; 16], b"").unwrap();
    let mut out = [0; 8];
    drbg.reseed_counter = HmacDrbg::RESEED_INTERVAL;
    assert_eq!(drbg.generate(&mut out, b""), Ok(()));
    let served = out;
    assert_eq!(drbg.generate(&mut out, b""), Err(Error::ReseedRequired));
    assert_eq!(out, served);
    drbg.reseed(&[3; 32], b"").unwrap();
    assert_eq!(drbg.generate(&mut out, b""), Ok(()));
}

/// Known answers for X25519 (RFC 7748, sections 5.2 and 6.1), and the
/// refusal of an all-zero shared secret (ADR 0069, rules 5 and 7).
#[cfg(feature = "x25519")]
mod x25519 {
    use std::{format, vec};

    use super::common::{array, hex, vectors};
    use super::zod;
    use crate::Error;
    use crate::x25519::{X25519PublicKey, X25519SecretKey};

    const RFC7748: &str = include_str!("../tests/data/rfc7748.json");

    /// RFC 7748's X25519(k, u), through the wrapper.
    fn x25519(k: &[u8; 32], u: &[u8; 32]) -> Result<[u8; 32], Error> {
        let peer = X25519PublicKey::from_bytes(u)?;
        X25519SecretKey::from_seed(k)
            .diffie_hellman(&peer)
            .map(|s| *s.as_bytes())
    }

    #[test]
    fn rfc7748_5_2() {
        let v = vectors(RFC7748);
        let mut n = 0;
        for t in v.get("tests").as_array() {
            if t.try_get("inputScalar").is_none() {
                continue;
            }
            n += 1;
            let k = array::<32>(t, "inputScalar");
            let u = array::<32>(t, "inputUCoordinate");
            assert_eq!(
                x25519(&k, &u).unwrap(),
                array::<32>(t, "outputUCoordinate"),
                "{}",
                t.get("tcId").as_str()
            );
        }
        assert_eq!(n, 2);
    }

    /// RFC 7748, section 5.2's iterated test: k and u start at 9; each round
    /// sets k to X25519(k, u) and u to the old k. The 1,000,000-round result is
    /// in the file but not run per change: it takes minutes.
    #[test]
    fn rfc7748_iterated_1_and_1000() {
        let v = vectors(RFC7748);
        let mut ran = 0;
        for t in v.get("tests").as_array() {
            let Some(rounds) = t.try_get("iterations").map(|n| n.as_u64()) else {
                continue;
            };
            if rounds > 1000 {
                continue;
            }
            let mut k = array::<32>(t, "initialK");
            let mut u = array::<32>(t, "initialU");
            for _ in 0..rounds {
                let next = x25519(&k, &u).unwrap();
                u = k;
                k = next;
            }
            assert_eq!(k, array::<32>(t, "result"), "{}", t.get("tcId").as_str());
            ran += 1;
        }
        assert_eq!(ran, 2);
    }

    #[test]
    fn rfc7748_6_1() {
        let v = vectors(RFC7748);
        let t = v
            .get("tests")
            .as_array()
            .iter()
            .find(|t| t.get("tcId").as_str() == "Section 6.1")
            .unwrap();
        let alice = X25519SecretKey::from_seed(&array(t, "alicePrivateKey"));
        let bob = X25519SecretKey::from_seed(&array(t, "bobPrivateKey"));
        assert_eq!(
            alice.public_key().to_bytes(),
            array::<32>(t, "alicePublicKey")
        );
        assert_eq!(bob.public_key().to_bytes(), array::<32>(t, "bobPublicKey"));
        let k = array::<32>(t, "sharedSecret");
        let alice_bob = X25519PublicKey::from_bytes(&array::<32>(t, "bobPublicKey")).unwrap();
        let bob_alice = X25519PublicKey::from_bytes(&array::<32>(t, "alicePublicKey")).unwrap();
        assert_eq!(alice.diffie_hellman(&alice_bob).unwrap().as_bytes(), &k);
        assert_eq!(bob.diffie_hellman(&bob_alice).unwrap().as_bytes(), &k);
    }

    /// The u-coordinates of small order, and their forms with the top bit set
    /// (which RFC 7748, section 5 masks): 0, 1, the two points of order 8,
    /// and p − 1, p and p + 1. X25519 of each is zero for every scalar, so the
    /// exchange is refused (RFC 7748, section 6.1; ADR 0069, rule 5). These are
    /// the values of libsodium's and Wycheproof's lists; that each gives zero
    /// is checked here, not taken on trust.
    #[test]
    fn all_zero_refused() {
        let small = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        let v = vectors(RFC7748);
        let t = &v.get("tests").as_array()[0];
        let k = array::<32>(t, "inputScalar");
        for u in small {
            let mut u: [u8; 32] = hex(u).try_into().unwrap();
            assert_eq!(x25519(&k, &u), Err(Error::NonContributory), "{u:02x?}");
            u[31] |= 0x80;
            assert_eq!(x25519(&k, &u), Err(Error::NonContributory), "{u:02x?}");
        }
    }

    #[test]
    fn public_key_lengths() {
        for n in [0, 31, 33, 64] {
            assert_eq!(
                X25519PublicKey::from_bytes(&vec![9; n]),
                Err(Error::Length),
                "{n}"
            );
        }
        // Every 32 octets are a key, kept as given, top bit and all.
        let mut b = [0xff; 32];
        b[0] = 9;
        let key = X25519PublicKey::from_bytes(&b).unwrap();
        assert_eq!(key.to_bytes(), b);
    }

    /// The secret key clears itself on drop, and `Debug` prints none of it
    /// (ADR 0069, rule 5).
    #[test]
    fn secret_key_is_secret() {
        zod::<X25519SecretKey>();
        let printed = format!("{:?}", X25519SecretKey::from_seed(&[0x5A; 32]));
        assert_eq!(printed, "X25519SecretKey(..)");
    }
}

#[cfg(feature = "ed25519")]
mod ed25519 {
    use std::format;

    use super::common::{array, field, vectors};
    use super::zod;
    use crate::COMPOSITE_PREFIX;
    use crate::Error;
    use crate::ed25519::Ed25519SigningKey;

    const RFC8032: &str = include_str!("../tests/data/rfc8032.json");

    /// RFC 8032, section 7.1: the seed gives the public key, and signing
    /// gives the published signature, since Ed25519 is deterministic.
    #[test]
    fn rfc8032_sign() {
        let v = vectors(RFC8032);
        for t in v.get("tests").as_array() {
            let id = t.get("tcId").as_str();
            let key = Ed25519SigningKey::from_seed(&array(t, "secretKey"));
            let vk = key.verifying_key();
            assert_eq!(vk.to_bytes(), array::<32>(t, "publicKey"), "{id}");
            let msg = field(t, "message");
            let sig = key.sign(&msg);
            assert_eq!(sig.to_bytes(), array::<64>(t, "signature"), "{id}");
            assert_eq!(vk.verify(&msg, &sig), Ok(()), "{id}");
        }
    }

    /// A standalone verifier refuses a message that starts with the
    /// composites' prefix, even under a good signature (RFC 10073, section
    /// 9.4; ADR 0020, rule 2), such as a half of the RFC's composite with
    /// Ed25519, which ASPIS doesn't use. Without the guard it verifies.
    /// A message that starts with less than the whole prefix is ordinary.
    #[test]
    fn composite_prefix_refused() {
        let key = Ed25519SigningKey::from_seed(&[3; 32]);
        let vk = key.verifying_key();
        let mut msg = COMPOSITE_PREFIX.to_vec();
        msg.extend_from_slice(b"COMPSIG-MLDSA65-Ed25519-SHA512");
        let sig = key.sign(&msg);
        assert_eq!(vk.verify(&msg, &sig), Err(Error::Verification));
        assert_eq!(vk.verify_any(&msg, &sig), Ok(()));

        let short = &COMPOSITE_PREFIX[..31];
        let sig = key.sign(short);
        assert_eq!(vk.verify(short, &sig), Ok(()));
    }

    #[test]
    fn signing_key_is_secret() {
        zod::<Ed25519SigningKey>();
        let printed = format!("{:?}", Ed25519SigningKey::from_seed(&[0x5A; 32]));
        assert_eq!(printed, "Ed25519SigningKey(..)");
    }
}

#[cfg(feature = "ml-dsa")]
mod ml_dsa {
    use std::{format, vec::Vec};

    use ml_dsa::{ExpandedSigningKey, KeyExport, MlDsa65};

    use super::common::{Value, array, field, vectors};
    use super::zod;
    use crate::Error;
    use crate::ml_dsa::{MAX_CONTEXT, MlDsa65SigningKey, sign_with};
    use crate::rng::OneShot;

    const KEYGEN: &str = include_str!("../tests/data/acvp/ml-dsa-65-keygen.json");
    const SIGGEN: &str = include_str!("../tests/data/acvp/ml-dsa-65-siggen.json");

    /// Every group, with its tests.
    fn groups(v: &Value) -> Vec<(Value, Vec<Value>)> {
        v.get("testGroups")
            .as_array()
            .iter()
            .map(|g| (g.clone(), g.get("tests").as_array().to_vec()))
            .collect()
    }

    /// FIPS 204, Algorithm 6 (ML-DSA.KeyGen_internal): ξ gives the
    /// verifying key, and the expanded signing key.
    #[test]
    #[allow(deprecated)]
    fn acvp_keygen() {
        let v = vectors(KEYGEN);
        let (_, tests) = &groups(&v)[0];
        assert_eq!(tests.len(), 5);
        for t in tests {
            let seed = array::<32>(t, "seed");
            let id = t.get("tcId").as_u64();
            let key = MlDsa65SigningKey::from_seed(&seed);
            assert_eq!(
                key.verifying_key().to_bytes().as_slice(),
                field(t, "pk").as_slice(),
                "tcId {id}"
            );
            let esk = ExpandedSigningKey::<MlDsa65>::from_seed((&seed).into());
            assert_eq!(
                esk.to_expanded().as_slice(),
                field(t, "sk").as_slice(),
                "tcId {id}"
            );
            assert_eq!(esk.verifying_key().to_bytes().as_slice(), field(t, "pk"));
        }
    }

    /// FIPS 204, Algorithm 2 (ML-DSA.Sign), from the vectors' expanded keys:
    /// group 3 is the deterministic variant, which is rnd = 32 zero octets,
    /// and group 15 is hedged with the vector's rnd. Both reproduce the
    /// published signatures through the one signing path.
    #[test]
    #[allow(deprecated)]
    fn acvp_siggen() {
        let v = vectors(SIGGEN);
        let mut n = 0;
        for (g, tests) in groups(&v) {
            let deterministic = g.get("deterministic").as_bool();
            for t in &tests {
                let sk = field(t, "sk");
                let esk =
                    ExpandedSigningKey::<MlDsa65>::from_expanded(sk.as_slice().try_into().unwrap());
                let rnd = if deterministic {
                    [0; 32]
                } else {
                    array(t, "rnd")
                };
                let sig =
                    sign_with(&esk, &field(t, "message"), &field(t, "context"), &rnd).unwrap();
                assert_eq!(
                    sig.to_bytes().as_slice(),
                    field(t, "signature").as_slice(),
                    "tcId {}",
                    t.get("tcId").as_u64()
                );
                n += 1;
            }
        }
        assert_eq!(n, 10);
    }

    /// Different hedges give different signatures, and both verify.
    #[test]
    fn hedged_round_trip() {
        let key = MlDsa65SigningKey::from_seed(&[1; 32]);
        let (msg, ctx) = (b"a message", b"a context");
        let a = key.sign(msg, ctx, &[2; 32]).unwrap();
        let b = key.sign(msg, ctx, &[3; 32]).unwrap();
        assert_ne!(a, b);
        let vk = key.verifying_key();
        assert_eq!(vk.verify(msg, ctx, &a), Ok(()));
        assert_eq!(vk.verify(msg, ctx, &b), Ok(()));
        // The same hedge gives the same signature.
        assert_eq!(key.sign(msg, ctx, &[2; 32]).unwrap(), a);
    }

    #[test]
    fn context_limit() {
        let key = MlDsa65SigningKey::from_seed(&[1; 32]);
        let long = [7; MAX_CONTEXT + 1];
        let sig = key.sign(b"m", &long[..MAX_CONTEXT], &[0; 32]).unwrap();
        assert_eq!(
            key.verifying_key().verify(b"m", &long[..MAX_CONTEXT], &sig),
            Ok(())
        );
        assert_eq!(key.sign(b"m", &long, &[0; 32]), Err(Error::ContextTooLong));
    }

    /// The hedge adapter gives the caller's 32 octets once, and refuses any
    /// other request.
    #[test]
    fn one_shot() {
        use ml_dsa::signature::rand_core::TryRng;
        let mut r = OneShot::new(&[9; 32]);
        assert!(r.try_next_u32().is_err());
        assert!(r.try_next_u64().is_err());
        assert!(r.try_fill_bytes(&mut [0; 16]).is_err());
        let mut out = [0; 32];
        assert!(r.try_fill_bytes(&mut out).is_ok());
        assert_eq!(out, [9; 32]);
        assert!(r.try_fill_bytes(&mut out).is_err());
    }

    #[test]
    fn signing_key_is_secret() {
        zod::<MlDsa65SigningKey>();
        let printed = format!("{:?}", MlDsa65SigningKey::from_seed(&[0x5A; 32]));
        assert_eq!(printed, "MlDsa65SigningKey(..)");
    }
}

#[cfg(feature = "ml-kem")]
mod ml_kem {
    use std::vec::Vec;

    #[allow(deprecated)]
    use ml_kem::{DecapsulationKey, ExpandedKeyEncoding, MlKem768};

    use super::common::{Value, array, field, vectors};
    use crate::ml_kem::{MlKem768Ciphertext, decapsulate_with};

    const KEYGEN: &str = include_str!("../tests/data/acvp/ml-kem-768-keygen.json");
    const ENCAP_DECAP: &str = include_str!("../tests/data/acvp/ml-kem-768-encapdecap.json");

    /// The tests of the groups whose `function` is `function`, or of every
    /// group if it is `None`.
    fn tests(v: &Value, function: Option<&str>) -> Vec<Value> {
        v.get("testGroups")
            .as_array()
            .iter()
            .filter(|g| function.is_none_or(|f| g.get("function").as_str() == f))
            .flat_map(|g| g.get("tests").as_array().to_vec())
            .collect()
    }

    /// FIPS 203, Algorithm 16 (ML-KEM.KeyGen_internal): d ‖ z gives the
    /// vector's expanded decapsulation key.
    #[test]
    #[allow(deprecated)]
    fn acvp_keygen_expanded() {
        let v = vectors(KEYGEN);
        for t in tests(&v, None) {
            let mut seed = field(&t, "d");
            seed.extend(field(&t, "z"));
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed.as_slice().try_into().unwrap());
            assert_eq!(
                dk.to_expanded_bytes().as_slice(),
                field(&t, "dk").as_slice(),
                "tcId {}",
                t.get("tcId").as_u64()
            );
        }
    }

    /// FIPS 203, Algorithm 18 (ML-KEM.Decaps_internal), from the vectors'
    /// expanded keys, including the modified ciphertexts that implicit
    /// rejection answers with J(z ‖ c).
    #[test]
    #[allow(deprecated)]
    fn acvp_decapsulation() {
        let v = vectors(ENCAP_DECAP);
        let tests = tests(&v, Some("decapsulation"));
        assert_eq!(tests.len(), 10);
        let mut modified = 0;
        for t in &tests {
            let dk = DecapsulationKey::<MlKem768>::from_expanded_bytes(
                field(t, "dk").as_slice().try_into().unwrap(),
            )
            .unwrap();
            let ct = MlKem768Ciphertext::from_bytes(&field(t, "c")).unwrap();
            assert_eq!(
                decapsulate_with(&dk, &ct).as_bytes(),
                &array::<32>(t, "k"),
                "tcId {}",
                t.get("tcId").as_u64()
            );
            modified += usize::from(t.get("reason").as_str() == "modified ciphertext");
        }
        assert_eq!(modified, 5);
    }
}

#[cfg(feature = "composite")]
mod composite {
    use super::common::{field, vectors};
    use crate::composite::{LABEL, MAX_CONTEXT, PREFIX, prehash, representative};
    use crate::{COMPOSITE_PREFIX, Error};

    const RFC10073: &str = include_str!("../tests/data/rfc10073.json");

    /// RFC 10073, Appendix D: M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖
    /// PH(M). The appendix's examples are for another composite, so its M′
    /// with that label taken out is ours with our label taken out.
    #[test]
    fn rfc10073_appendix_d_representative() {
        let v = vectors(RFC10073);
        for t in v.get("appendixD").get("tests").as_array() {
            let m = field(t, "message");
            let ctx = field(t, "context");
            let their = field(t, "messageRepresentative");
            let their_label = t.get("label").as_str().as_bytes();
            let ours = representative(&prehash(&m), &ctx).unwrap();
            let ours = ours.as_bytes();
            assert_eq!(&ours[..32], &their[..32]);
            assert_eq!(&ours[32..32 + LABEL.len()], LABEL);
            assert_eq!(&ours[32 + LABEL.len()..], &their[32 + their_label.len()..]);
        }
        assert_eq!(PREFIX, COMPOSITE_PREFIX);
    }

    /// The longest context fills the buffer exactly; a longer one is
    /// refused.
    #[test]
    fn representative_bounds() {
        let ph = [0x11; 64];
        let ctx = [0x22; MAX_CONTEXT + 1];
        let m = representative(&ph, &ctx[..MAX_CONTEXT]).unwrap();
        assert_eq!(m.as_bytes().len(), 32 + 34 + 1 + 255 + 64);
        assert_eq!(m.as_bytes()[66], 255);
        assert!(representative(&ph, &ctx).is_err_and(|e| e == Error::ContextTooLong));
        assert_eq!(
            representative(&ph, b"").unwrap().as_bytes().len(),
            32 + 34 + 1 + 64
        );
    }
}

/// RSA-3072 with PSS (ADR 0069, rules 3 to 5 and 7).
#[cfg(feature = "composite")]
mod rsa {
    use std::{format, vec::Vec};

    use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
    use crypto_bigint::{BoxedUint, Odd, U1536};
    use rsa::PrivateKey;
    use rsa::pss::SigningKey;
    use rsa::rand_core::TryRng;
    use rsa::signature::RandomizedSigner;
    use sha2::Sha256;

    use super::common::{base64, der_integers, field, hex, vectors};
    use super::zod;
    use crate::drbg::HmacDrbg;
    use crate::fuzz::{RSA_KEY_SEEDS, RSA_KEYS};
    use crate::hash::{sha256, sha512};
    use crate::rng::{Expand, OneShot, SaltThenBlinding};
    use crate::rsa::{
        P_CANDIDATES, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, Q_CANDIDATES, RsaPublicKey, RsaSigningKey,
        SIGNATURE_LEN, close, eligible, large, remainder, signing_octets,
    };
    use crate::{COMPOSITE_PREFIX, Error};

    const WYCHEPROOF: &str =
        include_str!("../tests/data/wycheproof/rsa_pss_3072_sha256_mgf1_32.json");
    const RFC10073: &str = include_str!("../tests/data/rfc10073.json");

    /// The pinned key's seed, the octets 0x0f to 0x3e, and the key it
    /// gives, p then q. A separate implementation of the search, in Python
    /// and from the standards, gave the same octets
    /// (`tests/data/README.md`). It finds p at candidate 90, and q 69
    /// candidates later.
    const SEED: [u8; 48] = RSA_KEY_SEEDS[0];
    const PRIMES: [u8; PRIVATE_KEY_LEN] = RSA_KEYS[0];
    const P_FOUND_AT: usize = 90;
    const Q_FOUND_AT: usize = 69;

    /// The least integer not below √2 × 2^1535, from Python's
    /// `math.isqrt(2**3071) + 1`.
    const LEAST_PRIME: &str = concat!(
        "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84ced17ac8583339915",
        "4afc83043ab8a2c3a8b1fe6fdc83db390f74a85e439c7b4a780487363dfa2768",
        "d2202e8742af1f4e53059c6011bc337bcab1bc911688458a460abc722f7c4e33",
        "c6d5a8a38bb7e9dccb2a634331f3c84df52f120f836e582eeaa4a0899040ca4a",
        "81394ab6d8fd0efdf4d3a02cebc93e0c4264dabcd528b651b8cf341b6f8236c7",
        "0104dc01fe32352f332a5e9f7bda1ebff6a1be3fca221307dea06241f7aa81c3",
    );

    fn pinned() -> RsaSigningKey {
        RsaSigningKey::from_primes(&PRIMES).unwrap()
    }

    /// p ‖ q.
    fn join(p: &U1536, q: &U1536) -> [u8; PRIVATE_KEY_LEN] {
        [p.to_be_bytes().as_slice(), q.to_be_bytes().as_slice()]
            .concat()
            .try_into()
            .unwrap()
    }

    /// The pinned key's p and q.
    fn pinned_primes() -> (U1536, U1536) {
        (
            U1536::from_be_slice(&PRIMES[..192]),
            U1536::from_be_slice(&PRIMES[192..]),
        )
    }

    /// The modulus of a key's DER.
    fn modulus(key: &RsaPublicKey) -> BoxedUint {
        BoxedUint::from_be_slice(&key.modulus(), 3072).unwrap()
    }

    /// s^65537 mod n, as octets: the encoded message EM of a signature.
    fn encoded_message(key: &RsaPublicKey, s: &BoxedUint) -> Vec<u8> {
        let params = BoxedMontyParams::new(Odd::new(modulus(key)).unwrap());
        BoxedMontyForm::new(s.clone(), &params)
            .pow(&BoxedUint::from(65537u32))
            .retrieve()
            .to_be_bytes()
            .to_vec()
    }

    /// The salt of a good signature, from the public key alone (RFC 8017,
    /// section 9.1.2, steps 6 to 11, with MGF1 of appendix B.2.1).
    fn salt_of(key: &RsaPublicKey, sig: &[u8; SIGNATURE_LEN]) -> [u8; 32] {
        let em = encoded_message(key, &BoxedUint::from_be_slice(sig, 3072).unwrap());
        assert_eq!(em[383], 0xbc);
        let (db, h) = (&em[..351], &em[351..383]);
        let mask = (0u32..11).flat_map(|i| sha256(&[h, &i.to_be_bytes()[..]].concat()));
        let mut db: Vec<u8> = db.iter().zip(mask).map(|(a, b)| a ^ b).collect();
        db[0] &= 0x7f;
        assert!(db[..318].iter().all(|&o| o == 0));
        assert_eq!(db[318], 1);
        db[319..].try_into().unwrap()
    }

    /// Every case of Wycheproof's file for these parameters: 63 good
    /// signatures and 45 bad ones. A signature of another length is
    /// refused before RSA sees it, since the composite takes only its own
    /// length.
    #[test]
    fn wycheproof() {
        let v = vectors(WYCHEPROOF);
        let groups = v.get("testGroups").as_array();
        assert_eq!(groups.len(), 1);
        let g = &groups[0];
        assert_eq!(g.get("sha").as_str(), "SHA-256");
        assert_eq!(g.get("mgfSha").as_str(), "SHA-256");
        assert_eq!(g.get("sLen").as_u64(), 32);
        let der = field(g, "publicKeyAsn");
        let key = RsaPublicKey::from_der(&der).unwrap();
        assert_eq!(key.to_der(), der.as_slice());
        let (mut good, mut bad, mut wrong_length) = (0, 0, 0);
        for t in g.get("tests").as_array() {
            let id = t.get("tcId").as_u64();
            let valid = match t.get("result").as_str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("tcId {id}: {other}"),
            };
            let Ok(sig) = field(t, "sig").try_into() else {
                assert!(!valid, "tcId {id}");
                wrong_length += 1;
                continue;
            };
            let got = key.verify(&field(t, "msg"), &sig);
            if valid {
                assert_eq!(got, Ok(()), "tcId {id}");
                good += 1;
            } else {
                assert_eq!(got, Err(Error::Verification), "tcId {id}");
                bad += 1;
            }
        }
        assert_eq!((good, bad, wrong_length), (63, 40, 5));
    }

    /// RFC 10073, Appendix E: signing again with the key's two primes and
    /// the salts recovered from the published signatures gives their RSA
    /// halves, octet for octet.
    #[test]
    fn rfc10073_signs_again() {
        let v = vectors(RFC10073);
        let e = v.get("appendixE");
        let t = e
            .get("tests")
            .as_array()
            .iter()
            .find(|t| t.get("tcId").as_str() == "id-MLDSA65-RSA3072-PSS-SHA512")
            .unwrap();
        let b = |key: &str| base64(t.get(key).as_str());
        // sk is ML-DSA's seed, then an RSAPrivateKey: version, n, e, d, p,
        // q, and the CRT values.
        let ints = der_integers(&b("sk")[32..]);
        let pq = [ints[4].as_slice(), &ints[5]].concat();
        let key = RsaSigningKey::from_primes(pq.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(key.to_bytes().as_slice(), pq);
        let pk = b("pk");
        assert_eq!(key.public_key().to_der(), &pk[1952..]);
        assert_eq!(
            RsaPublicKey::from_der(&pk[1952..]).as_ref(),
            Ok(key.public_key())
        );

        let m = base64(e.get("m").as_str());
        let ctx = base64(e.get("ctx").as_str());
        let cases = [
            (
                "s",
                &b""[..],
                "60f8b3fe8f7888969c7b07007cf063e0f4a3ad8bb6fac1a57437c880f003b111",
            ),
            (
                "sWithContext",
                &ctx,
                "d0ea5916d05bf0f6c8601ae983b5edd20cd3aa6e97701c86b974bdf702f82b40",
            ),
        ];
        for (name, ctx, salt) in cases {
            // M′ (RFC 10073, section 2.2).
            let mp = [
                &COMPOSITE_PREFIX[..],
                b"COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
                &[u8::try_from(ctx.len()).unwrap()],
                ctx,
                &sha512(&m),
            ]
            .concat();
            let published: [u8; SIGNATURE_LEN] = b(name)[3309..].try_into().unwrap();
            assert_eq!(key.public_key().verify(&mp, &published), Ok(()), "{name}");
            let salt: [u8; 32] = hex(salt).try_into().unwrap();
            assert_eq!(salt_of(key.public_key(), &published), salt, "{name}");
            assert_eq!(key.sign(&mp, &salt, &[7; 48]), Ok(published), "{name}");
        }
    }

    /// The salt recovered from a new signature is the one passed in, so
    /// rsa still asks its generator for the salt first. The blinding
    /// cancels out: another seed for it gives the same signature.
    #[test]
    fn salt_comes_first_and_blinding_cancels() {
        let key = pinned();
        let sig = key.sign(b"a message", &[3; 32], &[4; 48]).unwrap();
        assert_eq!(key.public_key().verify(b"a message", &sig), Ok(()));
        assert_eq!(salt_of(key.public_key(), &sig), [3; 32]);
        assert_eq!(key.sign(b"a message", &[3; 32], &[5; 48]), Ok(sig));
        let other = key.sign(b"a message", &[6; 32], &[4; 48]).unwrap();
        assert_ne!(other, sig);
        assert_eq!(key.public_key().verify(b"a message", &other), Ok(()));
        assert_eq!(
            key.public_key().verify(b"another message", &sig),
            Err(Error::Verification)
        );
    }

    /// With a generator that has the salt and nothing more, signing fails.
    /// So rsa does ask for octets to blind with, and never signs without
    /// them.
    #[test]
    fn blinding_is_on() {
        let sig = pinned().sign_with(b"a message", &mut OneShot::new(&[3; 32]));
        assert_eq!(sig, Err(Error::SigningFailed));
    }

    /// The octets a signature draws are the caller's salt, then HMAC_DRBG's
    /// output for the caller's blinding seed, 32 octets of entropy and a
    /// 16-octet nonce. The signature can't show this, since blinding
    /// cancels out of it.
    #[test]
    fn blinding_comes_from_the_callers_seed() {
        let seed: [u8; 48] = core::array::from_fn(|i| i as u8);
        let drawn = |seed: &[u8; 48]| {
            let mut r = signing_octets(&[9; 32], seed);
            let (mut salt, mut rest) = ([0; 32], [0; 384]);
            r.try_fill_bytes(&mut salt).unwrap();
            assert_eq!(salt, [9; 32]);
            r.try_fill_bytes(&mut rest).unwrap();
            rest
        };
        let mut want = [0; 384];
        HmacDrbg::new(
            &seed[..32],
            &seed[32..],
            b"aspis-crypto rsa-3072 blinding 1",
        )
        .unwrap()
        .generate(&mut want, b"")
        .unwrap();
        assert_eq!(drawn(&seed), want);
        for i in [0, 31, 32, 47] {
            let mut other = seed;
            other[i] ^= 1;
            assert_ne!(drawn(&other), want, "octet {i}");
        }
    }

    /// The adapter refuses any first request but 32 octets, then gives the
    /// blinding generator's output.
    #[test]
    fn salt_adapter() {
        let drbg = || HmacDrbg::new(&[1; 32], &[2; 16], b"").unwrap();
        let mut r = SaltThenBlinding::new(&[9; 32], drbg());
        assert!(r.try_next_u32().is_err());
        assert!(r.try_next_u64().is_err());
        assert!(r.try_fill_bytes(&mut [0; 16]).is_err());
        assert!(r.try_fill_bytes(&mut [0; 384]).is_err());
        let mut salt = [0; 32];
        assert!(r.try_fill_bytes(&mut salt).is_ok());
        assert_eq!(salt, [9; 32]);
        let (mut got, mut want) = ([0; 32], [0; 32]);
        assert!(r.try_fill_bytes(&mut got).is_ok());
        drbg().generate(&mut want, b"").unwrap();
        assert_eq!(got, want);
        assert!(r.try_next_u32().is_err());
    }

    /// A good signature with a salt of another length is refused.
    #[test]
    fn salt_lengths_refused() {
        let key = pinned();
        let (p, q) = pinned_primes();
        let lib = PrivateKey::from_p_q(p.into(), q.into(), 65537u32.into()).unwrap();
        let mut rng = Expand(HmacDrbg::new(&[1; 32], &[2; 16], b"").unwrap());
        let mut sign = |salt_len| -> [u8; SIGNATURE_LEN] {
            let signer = SigningKey::<Sha256>::new_with_salt_len(lib.clone(), salt_len);
            let sig: std::boxed::Box<[u8]> = signer.sign_with_rng(&mut rng, b"m").into();
            (*sig).try_into().unwrap()
        };
        assert_eq!(key.public_key().verify(b"m", &sign(32)), Ok(()));
        for salt_len in [0, 20, 31, 33] {
            assert_eq!(
                key.public_key().verify(b"m", &sign(salt_len)),
                Err(Error::Verification),
                "{salt_len}"
            );
        }
    }

    /// A signature must be below the modulus (RFC 8017, section 5.2.2,
    /// step 1). n itself is refused, and so is s + n, which stands for the
    /// same residue as a good s.
    #[test]
    fn unreduced_signatures_refused() {
        let key = pinned();
        let vk = key.public_key();
        let n = modulus(vk);
        let octets = |x: &BoxedUint| <[u8; SIGNATURE_LEN]>::try_from(&*x.to_be_bytes()).unwrap();
        assert_eq!(vk.verify(b"m", &octets(&n)), Err(Error::Verification));

        // s + n fits in 384 octets for some signatures only: find one.
        let (s, sum) = (0..64)
            .find_map(|i| {
                let sig = key.sign(b"m", &[i; 32], &[4; 48]).unwrap();
                let s = BoxedUint::from_be_slice(&sig, 3072).unwrap();
                let sum = s.wrapping_add(&n);
                (sum > s).then_some((s, sum))
            })
            .unwrap();
        assert_eq!(vk.verify(b"m", &octets(&s)), Ok(()));
        assert_eq!(encoded_message(vk, &sum), encoded_message(vk, &s));
        assert_eq!(vk.verify(b"m", &octets(&sum)), Err(Error::Verification));
    }

    /// Only RFC 10073's DER of a 3,072-bit odd modulus and the exponent
    /// 65537 is a public key.
    #[test]
    fn public_key_strictness() {
        let der = pinned().public_key().to_der();
        let key = RsaPublicKey::from_der(&der).unwrap();
        assert_eq!(key.to_der(), der);
        assert_eq!(&key, pinned().public_key());
        assert_eq!(format!("{key:?}"), "RsaPublicKey(398 octets)");

        // Every bit of every fixed octet, e = 3 among them.
        for i in (0..9).chain(393..398) {
            for bit in 0..8 {
                let mut bad = der;
                bad[i] ^= 1 << bit;
                assert_eq!(
                    RsaPublicKey::from_der(&bad).err(),
                    Some(Error::Encoding),
                    "octet {i}, bit {bit}"
                );
            }
        }
        let mut e3 = der;
        e3[393..].copy_from_slice(&[0x02, 0x03, 0x00, 0x00, 0x03]);
        assert_eq!(RsaPublicKey::from_der(&e3).err(), Some(Error::Encoding));
        // A modulus of 3,071 bits, and an even one.
        let mut short = der;
        short[9] &= 0x7f;
        assert_eq!(RsaPublicKey::from_der(&short).err(), Some(Error::Encoding));
        let mut even = der;
        even[392] &= 0xfe;
        assert_eq!(RsaPublicKey::from_der(&even).err(), Some(Error::Encoding));

        let long = [&der[..], &[0]].concat();
        for bad in [&b""[..], &der[..PUBLIC_KEY_LEN - 1], &long] {
            assert_eq!(RsaPublicKey::from_der(bad).err(), Some(Error::Length));
        }
    }

    /// The bounds on the primes are FIPS 186-5's (appendix A.1.1): at least
    /// √2 × 2^1535, and more than 2^1436 apart.
    #[test]
    fn prime_bounds() {
        let least = U1536::from_be_hex(LEAST_PRIME);
        // The bound itself, apart from Python: 2^3071 lies between the
        // squares of it and of the integer below it.
        let square_is_large = |x: &U1536| x.widening_square().1.bit_vartime(1535);
        assert!(square_is_large(&least));
        assert!(!square_is_large(&least.wrapping_sub(&U1536::ONE)));
        assert!(large(&least));
        assert!(large(&U1536::MAX));
        assert!(!large(&least.wrapping_sub(&U1536::ONE)));
        assert!(!large(&U1536::ZERO));

        let bound = U1536::ONE.shl_vartime(1436);
        let near = least.wrapping_add(&bound);
        let far = near.wrapping_add(&U1536::ONE);
        for (p, q, want) in [
            (least, least, true),
            (least, near, true),
            (least, far, false),
            (least, U1536::MAX, false),
        ] {
            assert_eq!(close(&p, &q), want);
            assert_eq!(close(&q, &p), want);
        }
    }

    /// Primes that are even, too small, equal or too close are refused,
    /// and so is a p for which 65537 has no inverse.
    #[test]
    fn private_key_strictness() {
        let (p, q) = pinned_primes();
        assert!(RsaSigningKey::from_primes(&join(&p, &q)).is_ok());
        let two = U1536::from(2u32);
        let small = U1536::from_be_hex(LEAST_PRIME)
            .wrapping_sub(&two)
            .bitor(&U1536::ONE);
        // p' = 1 mod 65537, odd and large: p less (p − 1) mod 65537, then
        // less 65537 if that is even.
        let e = U1536::from(65537u32);
        let rem = p.wrapping_sub(&U1536::ONE).rem_vartime(&e.to_nz().unwrap());
        let mut uninvertible = p.wrapping_sub(&rem);
        if !bool::from(uninvertible.is_odd()) {
            uninvertible = uninvertible.wrapping_sub(&e);
        }
        let octets = |x: &U1536| x.to_be_bytes().as_slice().try_into().unwrap();
        assert_eq!(remainder(&octets(&uninvertible)), 1);
        // The search passes over such a candidate before it tests whether
        // it is prime, and over one the caller doesn't want.
        let passes = |x: &U1536, wanted: bool| eligible(x, &octets(x), |_| wanted);
        assert!(!passes(&uninvertible, true));
        assert!(passes(&p, true));
        assert!(!passes(&p, false));
        assert_eq!(
            U1536::from(remainder(&octets(&p))),
            rem.wrapping_add(&U1536::ONE)
        );
        for (name, bad) in [
            ("even", p.wrapping_sub(&U1536::ONE)),
            ("small", small),
            ("zero", U1536::ZERO),
            ("one", U1536::ONE),
            ("equal", q),
            ("close", q.wrapping_add(&two)),
            ("no inverse", uninvertible),
        ] {
            for pq in [join(&bad, &q), join(&q, &bad)] {
                assert_eq!(
                    RsaSigningKey::from_primes(&pq).err(),
                    Some(Error::Encoding),
                    "{name}"
                );
            }
        }
    }

    /// Each pinned seed gives its pinned key, which a separate
    /// implementation of the search also found. A change here means a
    /// library or this crate changed the search, which keys already stored
    /// survive, but the standard may not.
    #[test]
    fn pinned_key_generation() {
        for (seed, primes) in RSA_KEY_SEEDS.iter().zip(&RSA_KEYS) {
            let key = RsaSigningKey::generate(seed).unwrap();
            assert_eq!(&*key.to_bytes(), primes);
            let loaded = RsaSigningKey::from_primes(primes).unwrap();
            assert_eq!(key.public_key(), loaded.public_key());
        }
    }

    /// A search that reaches its limit fails, rather than loop: one
    /// candidate short of p, and one short of q. With just enough it
    /// succeeds, so the limits count as FIPS 186-5 does.
    #[test]
    fn search_limits() {
        let run = |p, q| RsaSigningKey::generate_within(&SEED, p, q).err();
        assert_eq!(run(0, Q_CANDIDATES), Some(Error::KeyGeneration));
        assert_eq!(
            run(P_FOUND_AT - 1, Q_CANDIDATES),
            Some(Error::KeyGeneration)
        );
        assert_eq!(
            run(P_CANDIDATES, Q_FOUND_AT - 1),
            Some(Error::KeyGeneration)
        );
        assert_eq!(run(P_FOUND_AT, Q_FOUND_AT), None);
        assert_eq!((P_CANDIDATES, Q_CANDIDATES), (15_360, 30_720));
    }

    /// The modulus and the private exponent that the differential's oracle
    /// takes are RFC 10073's: Appendix E's `sk` holds n and d.
    #[test]
    fn oracle_inputs() {
        let v = vectors(RFC10073);
        let t = &v.get("appendixE").get("tests").as_array()[0];
        let ints = der_integers(&base64(t.get("sk").as_str())[32..]);
        let pq = [ints[4].as_slice(), &ints[5]].concat();
        let key = RsaSigningKey::from_primes(pq.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(key.public_key().modulus(), ints[1].as_slice());
        // The RFC's d may be mod lcm(p − 1, q − 1) or mod their product, so
        // it is checked by what it does: both undo the exponent 65537.
        let n = BoxedMontyParams::new(Odd::new(modulus(key.public_key())).unwrap());
        let sig = key.sign(b"m", &[3; 32], &[4; 48]).unwrap();
        let em = encoded_message(
            key.public_key(),
            &BoxedUint::from_be_slice(&sig, 3072).unwrap(),
        );
        let em = BoxedMontyForm::new(BoxedUint::from_be_slice(&em, 3072).unwrap(), &n);
        let mut theirs = [0; 384];
        theirs[384 - ints[3].len()..].copy_from_slice(&ints[3]);
        for d in [&*key.private_exponent(), &theirs] {
            let s = em.pow(&BoxedUint::from_be_slice(d, 3072).unwrap());
            assert_eq!(*s.retrieve().to_be_bytes(), sig);
        }
    }

    #[test]
    fn signing_key_is_secret() {
        zod::<RsaSigningKey>();
        assert_eq!(format!("{:?}", pinned()), "RsaSigningKey(..)");
    }
}

/// Known answers for Argon2id with what the public API doesn't take: RFC
/// 9106's vector has four lanes, a secret and associated data, and the
/// reference program's published tag a salt of 8 octets (ADR 0069, rule 7).
/// Those for the public API are in `tests/argon2.rs`.
#[cfg(feature = "argon2")]
mod argon2 {
    use super::common::{Value, array, field, vectors};
    use crate::argon2::{Cost, Extra, Memory, derive_with};

    fn number(t: &Value, key: &str) -> u32 {
        t.get(key).as_u64().try_into().unwrap()
    }

    fn cost(t: &Value) -> Cost {
        Cost::new(number(t, "memoryKiB"), number(t, "passes")).unwrap()
    }

    #[test]
    fn rfc9106_5_3_at_its_small_cost() {
        let v = vectors(include_str!("../tests/data/rfc9106.json"));
        let t = &v.get("tests").as_array()[0];
        let extra = Extra {
            lanes: number(t, "lanes"),
            secret: &field(t, "secret"),
            data: &field(t, "associatedData"),
        };
        assert_eq!((extra.lanes, extra.data.len()), (4, 12));
        let mut memory = Memory::new(cost(t)).unwrap();
        let key = derive_with(
            &field(t, "password"),
            &field(t, "salt"),
            cost(t),
            &extra,
            &mut memory,
        );
        assert_eq!(key.unwrap().as_bytes(), &array::<32>(t, "tag"));
    }

    #[test]
    fn the_reference_programs_tag() {
        let v = vectors(include_str!("../tests/data/argon2id-openssl.json"));
        let t = &v.get("tests").as_array()[0];
        assert_eq!(field(t, "passphrase"), b"password");
        assert_eq!(field(t, "salt"), b"somesalt");
        let none = Extra {
            lanes: 1,
            secret: &[],
            data: &[],
        };
        let mut memory = Memory::new(cost(t)).unwrap();
        let key = derive_with(b"password", b"somesalt", cost(t), &none, &mut memory);
        assert_eq!(key.unwrap().as_bytes(), &array::<32>(t, "tag"));
    }
}

/// RFC 5297's examples, which take other vectors of associated data than
/// the public API's (feature `outside`).
#[cfg(feature = "outside")]
mod siv {
    use super::common::{Value, array, field, vectors};
    use crate::outside::siv::{AesSivCmac256Key, TAG_LEN};

    const RFC5297: &str = include_str!("../tests/data/rfc5297.json");

    /// The tag and the ciphertext of a test's plaintext.
    fn sealed(t: &Value, vector: &[&[u8]]) -> ([u8; TAG_LEN], std::vec::Vec<u8>) {
        let mut text = field(t, "plaintext");
        let tag = AesSivCmac256Key::from_bytes(&array(t, "key"))
            .seal_vector(vector, &mut text)
            .unwrap();
        (tag, text)
    }

    /// Appendix A.1, with one element and no nonce, and A.2, with two
    /// elements and then the nonce. A.2 with its nonce in any other place
    /// gives another tag, so it is the last element that is the nonce.
    #[test]
    fn rfc5297_appendix_a() {
        let v = vectors(RFC5297);
        let [a1, a2] = v.get("tests").as_array() else {
            panic!("two examples");
        };
        let (tag, text) = sealed(a1, &[&field(a1, "ad")]);
        assert_eq!([&tag[..], &text].concat(), field(a1, "output"));

        let (ad1, ad2, nonce) = (field(a2, "ad1"), field(a2, "ad2"), field(a2, "nonce"));
        let (tag, text) = sealed(a2, &[&ad1, &ad2, &nonce]);
        assert_eq!([&tag[..], &text].concat(), field(a2, "output"));
        for wrong in [[&nonce, &ad1, &ad2], [&ad1, &nonce, &ad2]] {
            assert_ne!(sealed(a2, &wrong.map(|v| &v[..])).0, tag);
        }
    }

    /// The public form is the vector of the associated data and then the
    /// nonce, and an empty associated data counts as an element.
    #[test]
    fn the_nonce_is_last() {
        let key = AesSivCmac256Key::from_bytes(&[7; 32]);
        for aad in [&b"header"[..], b""] {
            let mut text = *b"text";
            let tag = key.seal_in_place(b"nonce", aad, &mut text).unwrap();
            let vector = |v: &[&[u8]]| key.seal_vector(v, &mut { *b"text" }).unwrap();
            assert_eq!(tag, vector(&[aad, b"nonce"]));
            assert_ne!(tag, vector(&[b"nonce", aad]));
            assert_ne!(tag, vector(&[b"nonce"]));
        }
    }
}
