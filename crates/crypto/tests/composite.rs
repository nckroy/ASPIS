// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The composite `id-MLDSA65-RSA3072-PSS-SHA512` against RFC 10073's
//! Appendices D and E (ADR 0069, rules 4 and 7), and its refusals (rules 3
//! and 5): one bad half, a half spliced from elsewhere, a malformed RSA
//! key, a stored key that isn't its public key's, randomness with an
//! all-zero part, a long context and wrong lengths.
//!
//! Some tests build halves apart from aspis-crypto, as an attacker could,
//! since it gives out no component signer.

mod common;
#[path = "common/pss.rs"]
mod pss;

use aspis_crypto::Error;
use aspis_crypto::composite::{
    CompositeSignature, CompositeSigningKey, CompositeVerifyingKey, LABEL, MAX_CONTEXT, PREFIX,
    PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, RANDOMNESS_LEN, SEED_LEN, SIGNATURE_LEN, prehash,
};
use aspis_crypto::fuzz::{RSA_KEY_SEEDS, RSA_KEYS};
use aspis_crypto::hash::sha512;
use aspis_crypto::ml_dsa::{MlDsa65Signature, MlDsa65VerifyingKey};
use common::{Value, base64, der_integers, field, hex, vectors};

const RFC10073: &str = include_str!("data/rfc10073.json");

/// ML-DSA-65's part of the composite octets.
const MLDSA_PK: usize = 1952;
const MLDSA_SIG: usize = 3309;

/// The modulus's place in the RSA half of a public key, after the DER
/// before it, and the octets after it.
const MODULUS: core::ops::Range<usize> = MLDSA_PK + 9..MLDSA_PK + 9 + 384;

/// Appendix E: the message, the context and the test object.
struct Vector {
    m: Vec<u8>,
    ctx: Vec<u8>,
    pk: Vec<u8>,
    /// The seed and the two primes of the RFC's `sk`, as ASPIS stores them.
    sk: [u8; PRIVATE_KEY_LEN],
    /// The RSA private exponent.
    d: [u8; 384],
    x5c: Vec<u8>,
    s: Vec<u8>,
    s_ctx: Vec<u8>,
}

impl Vector {
    fn key(&self) -> CompositeSigningKey {
        CompositeSigningKey::from_bytes(&self.sk, &self.public()).unwrap()
    }

    fn public(&self) -> CompositeVerifyingKey {
        CompositeVerifyingKey::from_bytes(&self.pk).unwrap()
    }

    fn modulus(&self) -> [u8; 384] {
        self.pk[MODULUS].try_into().unwrap()
    }
}

fn vector() -> Vector {
    let v = vectors(RFC10073);
    let e = v.get("appendixE");
    let tests = e.get("tests").as_array();
    assert_eq!(tests.len(), 1);
    let t = &tests[0];
    assert_eq!(t.get("tcId").as_str(), "id-MLDSA65-RSA3072-PSS-SHA512");
    let b = |v: &Value, k: &str| base64(v.get(k).as_str());
    // The RFC's private key is ξ, then an RSAPrivateKey in DER (section
    // 4.2): the version, n, e, d, p, q and the CRT values.
    let sk = b(t, "sk");
    let rsa = der_integers(&sk[32..]);
    assert_eq!(rsa.len(), 9);
    let mut d = [0; 384];
    d[384 - rsa[3].len()..].copy_from_slice(&rsa[3]);
    Vector {
        m: b(e, "m"),
        ctx: b(e, "ctx"),
        pk: b(t, "pk"),
        sk: [&sk[..32], &rsa[4], &rsa[5]].concat().try_into().unwrap(),
        d,
        x5c: b(t, "x5c"),
        s: b(t, "s"),
        s_ctx: b(t, "sWithContext"),
    }
}

/// Randomness with each part nonzero, and `n` in every octet.
fn rnd(n: u8) -> [u8; RANDOMNESS_LEN] {
    [n; RANDOMNESS_LEN]
}

/// M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M) (RFC 10073, section
/// 2.2), built independently of the crate.
fn m_prime(m: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut out = PREFIX.to_vec();
    out.extend_from_slice(LABEL);
    out.push(u8::try_from(ctx.len()).unwrap());
    out.extend_from_slice(ctx);
    out.extend_from_slice(&sha512(m));
    out
}

fn splice(mldsa: &[u8], rsa: &[u8]) -> Vec<u8> {
    let mut out = mldsa.to_vec();
    out.extend_from_slice(rsa);
    out
}

/// Verifies octets as a composite signature: decoding errors and
/// verification errors alike.
fn check(pk: &CompositeVerifyingKey, m: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
    pk.verify(m, ctx, &CompositeSignature::from_bytes(sig)?)
}

/// Appendix D: the pre-hash of 00…09, the prefix, and the layout of
/// len(ctx) ‖ ctx ‖ PH(M) after the label. Its examples are for another
/// composite, so only the label differs from ours.
#[test]
fn rfc10073_appendix_d() {
    let v = vectors(RFC10073);
    let tests = v.get("appendixD").get("tests").as_array();
    assert_eq!(tests.len(), 2);
    for t in tests {
        let m = field(t, "message");
        let ctx = field(t, "context");
        assert_eq!(prehash(&m).as_slice(), field(t, "preHash").as_slice());
        assert_eq!(PREFIX.as_slice(), field(t, "prefix").as_slice());
        let their = field(t, "messageRepresentative");
        let label = t.get("label").as_str().as_bytes();
        let tail = &their[PREFIX.len() + label.len()..];
        assert_eq!(&m_prime(&m, &ctx)[PREFIX.len() + LABEL.len()..], tail);
    }
    assert_eq!(
        PREFIX.as_slice(),
        hex("436F6D706F73697465416C676F726974686D5369676E61747572657332303235").as_slice()
    );
}

/// Appendix E: sk gives pk (RFC 10073, section 4.2), and decoding and
/// encoding keep every octet.
#[test]
fn rfc10073_keys() {
    let v = vector();
    let sk = v.key();
    assert_eq!(sk.verifying_key().to_bytes().as_slice(), v.pk.as_slice());
    assert_eq!(*sk.to_bytes(), v.sk);
    assert_eq!(&v.public(), sk.verifying_key());
    for s in [&v.s, &v.s_ctx] {
        let sig = CompositeSignature::from_bytes(s).unwrap();
        assert_eq!(sig.to_bytes().as_slice(), s.as_slice());
    }
}

/// Appendix E, test 2: the self-signed certificate verifies under pk, with
/// the empty context (RFC 10073, section 5.2), and carries pk and the OID.
#[test]
fn rfc10073_certificate() {
    /// The first DER element's octets, its header included, and the rest.
    fn element(der: &[u8]) -> (&[u8], &[u8]) {
        assert_eq!(der[1], 0x82, "a two-octet length");
        der.split_at(4 + usize::from(u16::from_be_bytes([der[2], der[3]])))
    }
    let v = vector();
    let (certificate, rest) = element(&v.x5c);
    assert!(rest.is_empty());
    let (tbs, rest) = element(&certificate[4..]);
    // The AlgorithmIdentifier: the composite's OID, without parameters.
    let alg = hex("300a06082b06010505070629");
    let (signed_with, signature) = rest.split_at(alg.len());
    assert_eq!(signed_with, alg);
    assert_eq!(signature[0], 0x03);
    let (signature, rest) = element(signature);
    assert!(rest.is_empty());
    assert_eq!(signature[4], 0, "unused bits");
    assert_eq!(check(&v.public(), tbs, b"", &signature[5..]), Ok(()));
    assert_eq!(
        check(&v.public(), tbs, b"x", &signature[5..]),
        Err(Error::Verification)
    );
    assert!(tbs.windows(v.pk.len()).any(|w| w == v.pk));
}

/// Appendix E, test 1: s verifies over m with the empty context, and
/// sWithContext with ctx; neither verifies under the other's context.
#[test]
fn rfc10073_verify() {
    let v = vector();
    let pk = CompositeVerifyingKey::from_bytes(&v.pk).unwrap();
    assert_eq!(check(&pk, &v.m, b"", &v.s), Ok(()));
    assert_eq!(check(&pk, &v.m, &v.ctx, &v.s_ctx), Ok(()));
    assert_eq!(check(&pk, &v.m, &v.ctx, &v.s), Err(Error::Verification));
    assert_eq!(check(&pk, &v.m, b"", &v.s_ctx), Err(Error::Verification));
    assert_eq!(check(&pk, b"another", b"", &v.s), Err(Error::Verification));
    // The pre-hashed form agrees (RFC 10073, section 10.5).
    let s = CompositeSignature::from_bytes(&v.s).unwrap();
    assert_eq!(pk.verify_prehashed(&prehash(&v.m), b"", &s), Ok(()));
}

/// The RSA half of a signature is the RSASSA-PSS signature of M′ with the
/// caller's salt, as a separate implementation makes it, and the blinding
/// seed leaves no trace in it. `src/kat.rs` reproduces the RFC's own RSA
/// halves. Its ML-DSA halves were hedged with octets it doesn't give, so
/// they don't reproduce; ours verify instead.
#[test]
fn rsa_half_reproduces() {
    let v = vector();
    let sk = v.key();
    for ctx in [&b""[..], &v.ctx] {
        let mut random = rnd(0x5a);
        random[32..64].copy_from_slice(&[0xa5; 32]);
        let ours = sk.sign(&v.m, ctx, &random).unwrap().to_bytes();
        let theirs = pss::sign(&v.modulus(), &v.d, &[0xa5; 32], &m_prime(&v.m, ctx));
        assert_eq!(ours[MLDSA_SIG..], theirs);
        assert_eq!(check(sk.verifying_key(), &v.m, ctx, &ours), Ok(()));
        random[64..].fill(0x77);
        assert_eq!(sk.sign(&v.m, ctx, &random).unwrap().to_bytes(), ours);
    }
}

/// Appendix E, test 3: sign with sk and verify with pk, with two hedges
/// and salts.
#[test]
fn sign_then_verify() {
    let v = vector();
    let (sk, pk) = (v.key(), v.public());
    for random in [rnd(0x01), rnd(0x77)] {
        for ctx in [&b""[..], &v.ctx[..]] {
            let sig = sk.sign(&v.m, ctx, &random).unwrap();
            assert_eq!(pk.verify(&v.m, ctx, &sig), Ok(()));
        }
    }
}

/// A key generated from 80 octets: ξ is the first 32, and RSA's primes are
/// what the search gives for the other 48. It signs, and loads again from
/// its octets and its public key.
#[test]
fn generate() {
    let mut seed = [0x42; SEED_LEN];
    seed[32..].copy_from_slice(&RSA_KEY_SEEDS[1]);
    let key = CompositeSigningKey::generate(&seed).unwrap();
    let octets = key.to_bytes();
    assert_eq!(octets[..32], [0x42; 32]);
    assert_eq!(octets[32..], RSA_KEYS[1]);
    let pk = key.verifying_key();
    let sig = key.sign(b"hello", b"ctx", &rnd(1)).unwrap();
    assert_eq!(pk.verify(b"hello", b"ctx", &sig), Ok(()));
    assert_eq!(
        vector().public().verify(b"hello", b"ctx", &sig),
        Err(Error::Verification)
    );
    let loaded = CompositeSigningKey::from_bytes(&octets[..], pk).unwrap();
    assert_eq!(loaded, key);
    assert_eq!(loaded.sign(b"hello", b"ctx", &rnd(1)), Ok(sig));
}

/// A seed whose ξ or whose search octets are all zeros makes no key (ADR
/// 0069, rule 3). One nonzero octet in each is enough to pass this check,
/// which is no test of the seed's entropy.
#[test]
fn zero_seeds_refused() {
    let mut good = [0; SEED_LEN];
    good[31] = 1;
    good[32..].copy_from_slice(&RSA_KEY_SEEDS[1]);
    assert!(CompositeSigningKey::generate(&good).is_ok());
    for zeroed in [0..32, 32..SEED_LEN, 0..SEED_LEN] {
        let mut seed = good;
        seed[zeroed.clone()].fill(0);
        assert_eq!(
            CompositeSigningKey::generate(&seed).err(),
            Some(Error::KeyGeneration),
            "{zeroed:?}"
        );
    }
}

/// A stored key that isn't its public key's never loads: one octet changed
/// in ξ, p or q, or another key's public key, whole or in one half (ADR
/// 0069, rule 5).
#[test]
fn stored_key_must_match() {
    let v = vector();
    let pk = v.public();
    // ξ's ends, then each prime's second octet and the last but one. The
    // changed values are still odd, in range and apart, so only the public
    // key tells.
    for pos in [0, 31, 33, 222, 225, 414] {
        let mut sk = v.sk;
        sk[pos] ^= 0x04;
        assert_eq!(
            CompositeSigningKey::from_bytes(&sk, &pk),
            Err(Error::KeyMismatch),
            "octet {pos}"
        );
    }
    // An even p, an even q, a p below its range, and p = q.
    for (pos, xor) in [(223, 1), (415, 1), (32, 0x80)] {
        let mut sk = v.sk;
        sk[pos] ^= xor;
        assert_eq!(
            CompositeSigningKey::from_bytes(&sk, &pk),
            Err(Error::Encoding),
            "octet {pos}"
        );
    }
    let mut sk = v.sk;
    sk.copy_within(32..224, 224);
    assert_eq!(
        CompositeSigningKey::from_bytes(&sk, &pk),
        Err(Error::Encoding)
    );

    // Another public key, in its ML-DSA half, then its RSA half.
    for pos in [0, MODULUS.start + 100] {
        let mut other = v.pk.clone();
        other[pos] ^= 1;
        let other = CompositeVerifyingKey::from_bytes(&other).unwrap();
        assert_eq!(
            CompositeSigningKey::from_bytes(&v.sk, &other),
            Err(Error::KeyMismatch)
        );
    }
}

/// Signing a pre-hash gives the same octets as signing the message with
/// the same randomness (RFC 10073, section 10.5).
#[test]
fn prehashed_matches() {
    let v = vector();
    let sk = v.key();
    let a = sk.sign(&v.m, &v.ctx, &rnd(9)).unwrap();
    let b = sk.sign_prehashed(&prehash(&v.m), &v.ctx, &rnd(9)).unwrap();
    assert_eq!(a, b);
    let pk = sk.verifying_key();
    assert_eq!(pk.verify_prehashed(&prehash(&v.m), &v.ctx, &a), Ok(()));
    assert_eq!(
        pk.verify_prehashed(&prehash(b"x"), &v.ctx, &a),
        Err(Error::Verification)
    );
}

/// Flipped bits in either half are refused, at decoding or verification.
#[test]
fn flipped_bits_fail() {
    let v = vector();
    let pk = CompositeVerifyingKey::from_bytes(&v.pk).unwrap();
    // The ML-DSA half's first and last octets, and three of the RSA half's.
    let positions = [
        0,
        1000,
        MLDSA_SIG - 1,
        MLDSA_SIG,
        MLDSA_SIG + 200,
        SIGNATURE_LEN - 1,
    ];
    for pos in positions {
        for bit in [0, 7] {
            let mut s = v.s.clone();
            s[pos] ^= 1 << bit;
            let r = check(&pk, &v.m, b"", &s);
            assert!(
                matches!(r, Err(Error::Encoding | Error::Verification)),
                "octet {pos} bit {bit}: {r:?}"
            );
        }
    }
    // A flipped bit in either half of the public key.
    for pos in [0, MODULUS.start + 100] {
        let mut bad = v.pk.clone();
        bad[pos] ^= 1;
        let k = CompositeVerifyingKey::from_bytes(&bad).unwrap();
        assert_eq!(check(&k, &v.m, b"", &v.s), Err(Error::Verification));
    }
}

/// Each half valid for its own M′ isn't enough: the ML-DSA half of s with
/// the RSA half of sWithContext, and the reverse, are refused (RFC
/// 10073, section 3.3: both must verify over the same M′).
#[test]
fn one_half_valid_fails() {
    let v = vector();
    let pk = CompositeVerifyingKey::from_bytes(&v.pk).unwrap();
    let a = splice(&v.s[..MLDSA_SIG], &v.s_ctx[MLDSA_SIG..]);
    let b = splice(&v.s_ctx[..MLDSA_SIG], &v.s[MLDSA_SIG..]);
    for ctx in [&b""[..], &v.ctx[..]] {
        assert_eq!(check(&pk, &v.m, ctx, &a), Err(Error::Verification));
        assert_eq!(check(&pk, &v.m, ctx, &b), Err(Error::Verification));
    }
}

/// An RSA signature over M itself, not over M′, spliced in with a good
/// ML-DSA half, is refused. The same construction over M′ verifies.
#[test]
fn rsa_over_m_fails() {
    let v = vector();
    let pk = v.public();
    for (signed, result) in [
        (v.m.clone(), Err(Error::Verification)),
        (m_prime(&v.m, b""), Ok(())),
    ] {
        let rsa = pss::sign(&v.modulus(), &v.d, &[7; 32], &signed);
        let s = splice(&v.s[..MLDSA_SIG], &rsa);
        assert_eq!(check(&pk, &v.m, b"", &s), result);
    }
}

/// An RSA half that isn't below the modulus is refused at verification,
/// even when it is a good one plus the modulus (RFC 8017, section 5.2.2).
#[test]
fn unreduced_rsa_half_fails() {
    let v = vector();
    let n = v.modulus();
    // s + n, for a salt where it fits 384 octets.
    let mp = m_prime(&v.m, b"");
    let unreduced = (1u8..=255)
        .find_map(|salt| {
            let s = pss::sign(&n, &v.d, &[salt; 32], &mp);
            let mut sum = [0; 384];
            let mut carry = 0;
            for i in (0..384).rev() {
                let x = u16::from(s[i]) + u16::from(n[i]) + carry;
                (sum[i], carry) = (x as u8, x >> 8);
            }
            (carry == 0).then_some(sum)
        })
        .expect("some signature plus the modulus fits");
    for rsa in [n, unreduced, [0xff; 384], [0; 384]] {
        let s = splice(&v.s[..MLDSA_SIG], &rsa);
        assert_eq!(check(&v.public(), &v.m, b"", &s), Err(Error::Verification));
    }
}

/// The ML-DSA half must be made with the label as its context (RFC 10073,
/// section 3.2): a raw ML-DSA-65 signature over M′ with an empty context,
/// with a good RSA half, is refused.
#[test]
fn mldsa_half_without_label_fails() {
    let v = vector();
    let pk = CompositeVerifyingKey::from_bytes(&v.pk).unwrap();
    let esk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(
        (&<[u8; 32]>::try_from(&v.sk[..32]).unwrap()).into(),
    );
    let mp = m_prime(&v.m, b"");
    let no_label = esk.sign_deterministic(&mp, b"").unwrap();
    let with_label = esk.sign_deterministic(&mp, LABEL).unwrap();
    let rsa = &v.s[MLDSA_SIG..];
    let bad = splice(no_label.encode().as_slice(), rsa);
    assert_eq!(check(&pk, &v.m, b"", &bad), Err(Error::Verification));
    // The same construction with the label verifies.
    let good = splice(with_label.encode().as_slice(), rsa);
    assert_eq!(check(&pk, &v.m, b"", &good), Ok(()));
}

/// The ML-DSA half doesn't verify alone: the standalone verifier refuses
/// messages that start with the prefix (RFC 10073, section 9.4; ADR 0020,
/// rule 2), though the library alone would take it. aspis-crypto has no
/// standalone RSA verifier to try the other half with (ADR 0069, rule 2),
/// and one from elsewhere takes it.
#[test]
fn mldsa_half_refused_standalone() {
    let v = vector();
    let mp = m_prime(&v.m, b"");

    let ml_pk = MlDsa65VerifyingKey::from_bytes(&v.pk[..MLDSA_PK]).unwrap();
    let ml_sig = MlDsa65Signature::from_bytes(&v.s[..MLDSA_SIG]).unwrap();
    assert_eq!(ml_pk.verify(&mp, LABEL, &ml_sig), Err(Error::Verification));
    assert_eq!(ml_pk.verify(&mp, b"", &ml_sig), Err(Error::Verification));
    let raw = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(v.pk[..MLDSA_PK].try_into().unwrap());
    let raw_sig = ml_dsa::Signature::try_from(&v.s[..MLDSA_SIG]).unwrap();
    assert!(raw.verify_with_context(&mp, LABEL, &raw_sig));

    let rsa = v.s[MLDSA_SIG..].try_into().unwrap();
    assert!(pss::verify(&v.modulus(), &mp, &rsa));
    assert!(!pss::verify(&v.modulus(), &v.m, &rsa));
}

/// The composite isn't strongly unforgeable (RFC 10073, section 9.2.2).
/// Both halves are randomized, so one message has many valid signatures,
/// and anyone who holds two of them can exchange their halves and get two
/// more, without the key. Signature octets are therefore no identifier
/// (ADR 0069, rule 4; C25, C27, C37).
#[test]
fn exchanged_halves_verify() {
    let v = vector();
    let (sk, pk) = (v.key(), v.public());
    let a = sk.sign(&v.m, &v.ctx, &rnd(1)).unwrap().to_bytes();
    let b = sk.sign(&v.m, &v.ctx, &rnd(2)).unwrap().to_bytes();
    assert_ne!(a[..MLDSA_SIG], b[..MLDSA_SIG]);
    assert_ne!(a[MLDSA_SIG..], b[MLDSA_SIG..]);
    let mixed = [
        splice(&a[..MLDSA_SIG], &b[MLDSA_SIG..]),
        splice(&b[..MLDSA_SIG], &a[MLDSA_SIG..]),
        splice(&a[..MLDSA_SIG], &v.s_ctx[MLDSA_SIG..]),
    ];
    for s in &mixed {
        assert_ne!(s[..], a);
        assert_ne!(s[..], b);
        assert_eq!(check(&pk, &v.m, &v.ctx, s), Ok(()));
    }
}

#[test]
fn wrong_context_fails() {
    let v = vector();
    let pk = CompositeVerifyingKey::from_bytes(&v.pk).unwrap();
    let mut ctx = v.ctx.clone();
    ctx.pop();
    assert_eq!(check(&pk, &v.m, &ctx, &v.s_ctx), Err(Error::Verification));
    assert_eq!(check(&pk, &v.m, b"\0", &v.s), Err(Error::Verification));
}

/// A context of 255 octets is the most (RFC 10073, section 3.2, step 1).
#[test]
fn context_limit() {
    let sk = vector().key();
    let long = [0xc7; MAX_CONTEXT + 1];
    let sig = sk.sign(b"m", &long[..MAX_CONTEXT], &rnd(1)).unwrap();
    let pk = sk.verifying_key();
    assert_eq!(pk.verify(b"m", &long[..MAX_CONTEXT], &sig), Ok(()));
    assert_eq!(pk.verify(b"m", &long, &sig), Err(Error::ContextTooLong));
    assert_eq!(sk.sign(b"m", &long, &rnd(0)), Err(Error::ContextTooLong));
    let ph = prehash(b"m");
    assert_eq!(
        sk.sign_prehashed(&ph, &long, &rnd(0)),
        Err(Error::ContextTooLong)
    );
    assert_eq!(
        pk.verify_prehashed(&ph, &long, &sig),
        Err(Error::ContextTooLong)
    );
}

/// Randomness with an all-zero part is refused, whichever of the three it
/// is (ADR 0069, rule 3): a zero hedge would select FIPS 204's
/// deterministic variant, and a zero salt or blinding seed is as sure a
/// sign of an entropy read that failed. One nonzero octet in each part is
/// enough.
#[test]
fn zero_randomness_refused() {
    let sk = vector().key();
    for part in [0..RANDOMNESS_LEN, 0..32, 32..64, 64..RANDOMNESS_LEN] {
        let mut random = rnd(1);
        random[part.clone()].fill(0);
        let refused = Err(Error::SigningFailed);
        assert_eq!(sk.sign(b"m", b"", &random), refused, "{part:?}");
        let ph = prehash(b"m");
        assert_eq!(sk.sign_prehashed(&ph, b"", &random), refused, "{part:?}");
    }
    let mut random = rnd(0);
    for last in [31, 63, RANDOMNESS_LEN - 1] {
        assert_eq!(sk.sign(b"m", b"", &random), Err(Error::SigningFailed));
        random[last] = 1;
    }
    let sig = sk.sign(b"m", b"", &random).unwrap();
    assert_eq!(sk.verifying_key().verify(b"m", b"", &sig), Ok(()));
}

#[test]
fn lengths() {
    let v = vector();
    for n in [0, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
        let mut pk = v.pk.clone();
        pk.resize(n, 0);
        assert_eq!(
            CompositeVerifyingKey::from_bytes(&pk),
            Err(Error::Length),
            "{n}"
        );
    }
    for n in [0, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
        let mut s = v.s.clone();
        s.resize(n, 0);
        assert_eq!(
            CompositeSignature::from_bytes(&s),
            Err(Error::Length),
            "{n}"
        );
    }
    for n in [0, PRIVATE_KEY_LEN - 1, PRIVATE_KEY_LEN + 1] {
        let mut sk = v.sk.to_vec();
        sk.resize(n, 0);
        assert_eq!(
            CompositeSigningKey::from_bytes(&sk, &v.public()),
            Err(Error::Length),
            "{n}"
        );
    }
    assert_eq!(
        (PUBLIC_KEY_LEN, PRIVATE_KEY_LEN, SIGNATURE_LEN),
        (2350, 416, 3693)
    );
    assert_eq!((SEED_LEN, RANDOMNESS_LEN), (80, 112));
}

/// A public key whose RSA half isn't RFC 10073's DER for an odd 3,072-bit
/// modulus and the exponent 65537 is refused (ADR 0069, rule 5). The cases
/// are `src/kat.rs`'s; these show that the composite passes each on.
#[test]
fn malformed_rsa_half_refused() {
    let v = vector();
    let last = MODULUS.end - 1;
    for (pos, xor, what) in [
        (MLDSA_PK, 0x01, "the SEQUENCE's tag"),
        (MLDSA_PK + 3, 0x01, "the SEQUENCE's length"),
        (MODULUS.start - 1, 0x01, "the modulus's leading zero"),
        (MODULUS.start, 0x80, "a modulus below 2^3071"),
        (last, 0x01, "an even modulus"),
        (PUBLIC_KEY_LEN - 1, 0x02, "the exponent 65539"),
    ] {
        let mut pk = v.pk.clone();
        pk[pos] ^= xor;
        assert_eq!(
            CompositeVerifyingKey::from_bytes(&pk),
            Err(Error::Encoding),
            "{what}"
        );
    }
}

/// The private key's 416 octets are a secret: redacted, compared in
/// constant time.
#[test]
fn signing_key_secret() {
    let v = vector();
    let a = v.key();
    assert_eq!(a, v.key());
    // Another ξ with the same primes is another key.
    let mut octets = v.sk;
    octets[31] ^= 1;
    let mldsa = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(
        (&<[u8; 32]>::try_from(&octets[..32]).unwrap()).into(),
    );
    let mut pk = v.pk.clone();
    pk[..MLDSA_PK].copy_from_slice(mldsa.verifying_key().encode().as_slice());
    let pk = CompositeVerifyingKey::from_bytes(&pk).unwrap();
    assert_ne!(a, CompositeSigningKey::from_bytes(&octets, &pk).unwrap());
    assert_eq!(format!("{a:?}"), "CompositeSigningKey(..)");
    let pk = a.verifying_key();
    assert_eq!(format!("{pk:?}"), "CompositeVerifyingKey(2350 octets)");
    let sig = CompositeSignature::from_bytes(&v.s).unwrap();
    assert_eq!(format!("{sig:?}"), "CompositeSignature(3693 octets)");
}
