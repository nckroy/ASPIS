// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Replays the fuzz entry points of `aspis_crypto::fuzz` (ADR 0068, rule
//! 5; ADR 0069, rule 8) over every public key, ciphertext, signature,
//! QUIC packet and identifier in `tests/data/`, X-Wing's included,
//! X25519MLKEM768 key shares built from them, and mutations of each, so they run under `cargo test`
//! with no fuzz engine. C71's harness seeds its corpora from the same
//! files.
//!
//! The differential seam runs here against no oracle, and against one
//! built on the libraries' raw APIs, aspis-crypto's public API and, for
//! RSA, `common/pss.rs`, which must agree. C71's oracle is libcrux, inside `fuzz/`.
//!
//! AES-128-GCM and QUIC's header protection exist only with the crate's
//! `quic` feature, and what servers outside the realm need only with
//! `outside`. Without them, their seeds go through the entries too, and
//! the tests check that those selectors do nothing.

mod common;
#[path = "common/pss.rs"]
mod pss;

use aspis_crypto::Error;
#[cfg(feature = "quic")]
use aspis_crypto::aead::Aes128GcmKey;
use aspis_crypto::aead::{Aes256GcmKey, ChaCha20Poly1305Key};
use aspis_crypto::algorithm::{Algorithm, JoseName, TlsCodepoint};
#[cfg(feature = "quic")]
use aspis_crypto::fuzz::AEAD_128_KEY;
use aspis_crypto::fuzz::{
    self, AEAD_KEY, DIFFERENTIAL_PRIMITIVES, KEY_SHARE_M, ML_KEM_SEED, Oracle, X25519_SEED,
    XWING_RANDOMNESS, XWING_SECRET_KEY,
};
use aspis_crypto::hybrid::X25519MlKem768DecapsulationKey;
use aspis_crypto::xwing::{XWingCiphertext, XWingPublicKey, XWingSecretKey};
use common::{Value, array, base64, field, hex, vectors};

const RFC7748: &str = include_str!("data/rfc7748.json");
const RFC8032: &str = include_str!("data/rfc8032.json");
const RFC10073: &str = include_str!("data/rfc10073.json");
const RFC9001: &str = include_str!("data/rfc9001.json");
const XWING: &str = include_str!("data/xwing-11.json");
const KEM_KEYGEN: &str = include_str!("data/acvp/ml-kem-768-keygen.json");
const KEM_ENCAP_DECAP: &str = include_str!("data/acvp/ml-kem-768-encapdecap.json");
const DSA_KEYGEN: &str = include_str!("data/acvp/ml-dsa-65-keygen.json");
const DSA_SIGGEN: &str = include_str!("data/acvp/ml-dsa-65-siggen.json");
const DSA_SIGVER: &str = include_str!("data/acvp/ml-dsa-65-sigver.json");
const RSA_PSS: &str = include_str!("data/wycheproof/rsa_pss_3072_sha256_mgf1_32.json");
const RSA_PSS_2048: &str = include_str!("data/wycheproof/rsa_pss_2048_sha256_mgf1_32.json");
const RSA_PSS_4096: &str = include_str!("data/wycheproof/rsa_pss_4096_sha256_mgf1_32.json");

/// Every test of every group of an ACVP file.
fn acvp(text: &str) -> Vec<Value> {
    vectors(text)
        .get("testGroups")
        .as_array()
        .iter()
        .flat_map(|g| g.get("tests").as_array().to_vec())
        .collect()
}

/// The tests of an RFC file.
fn rfc(text: &str) -> Vec<Value> {
    vectors(text).get("tests").as_array().to_vec()
}

/// The RFC 10073 test object, and Appendix E's message and context.
fn rfc10073() -> (Value, Vec<u8>, Vec<u8>) {
    let v = vectors(RFC10073);
    let e = v.get("appendixE");
    let t = e.get("tests").as_array()[0].clone();
    (
        t,
        base64(e.get("m").as_str()),
        base64(e.get("ctx").as_str()),
    )
}

/// Mutations of `b`: every single-bit flip in its first and last 8
/// octets, truncation by one, extension by one, and all zeros and all
/// 0xFF of its length.
fn mutations(b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let n = b.len();
    let mut positions: Vec<usize> = (0..n.min(8)).collect();
    positions.extend(n.saturating_sub(8).max(8)..n);
    for &i in &positions {
        for bit in 0..8 {
            let mut m = b.to_vec();
            m[i] ^= 1 << bit;
            out.push(m);
        }
    }
    if n > 0 {
        out.push(b[..n - 1].to_vec());
    }
    let mut longer = b.to_vec();
    longer.push(0);
    out.push(longer);
    out.push(vec![0; n]);
    out.push(vec![0xff; n]);
    out
}

/// `selector` ‖ the parts.
fn with(selector: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![selector];
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// The public keys, each with its selector for `fuzz::public_key`.
fn public_keys() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for t in rfc(RFC7748) {
        for k in ["inputUCoordinate", "alicePublicKey", "bobPublicKey"] {
            if t.try_get(k).is_some() {
                out.push(with(0, &[&field(&t, k)]));
            }
        }
    }
    for t in rfc(RFC8032) {
        out.push(with(1, &[&field(&t, "publicKey")]));
    }
    for t in acvp(KEM_KEYGEN).iter().chain(&acvp(KEM_ENCAP_DECAP)) {
        out.push(with(2, &[&field(t, "ek")]));
    }
    for text in [DSA_KEYGEN, DSA_SIGGEN, DSA_SIGVER] {
        for t in acvp(text).iter().take(5) {
            out.push(with(3, &[&field(t, "pk")]));
        }
    }
    let (t, _, _) = rfc10073();
    let composite = base64(t.get("pk").as_str());
    out.push(with(4, &[&composite]));
    // Weak and malformed forms the mutations might miss: the Ed25519
    // identity, and its non-canonical encoding y = 1 + p.
    out.push(with(
        1,
        &[&hex(
            "0100000000000000000000000000000000000000000000000000000000000000",
        )],
    ));
    out.push(with(
        1,
        &[&hex(
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        )],
    ));
    // A composite key whose modulus is even.
    let mut even = composite;
    even[2350 - 6] ^= 1;
    out.push(with(4, &[&even]));
    out
}

/// `fuzz::key_share` inputs: client shares (selector 0) of each ACVP
/// encapsulation key, five of which fail the modulus check, with RFC
/// 7748's public keys; server shares (selector 1) of each ACVP ciphertext
/// with the same keys; the fixed client key's share, and a server share
/// made for it, which decapsulates; and shares whose X25519 key is all
/// zeros, which give `NonContributory`.
fn key_shares() -> Vec<Vec<u8>> {
    let x = rfc(RFC7748)
        .into_iter()
        .find(|t| t.get("tcId").as_str() == "Section 6.1")
        .unwrap();
    let keys = [field(&x, "alicePublicKey"), field(&x, "bobPublicKey")];
    let mut out = Vec::new();
    for (i, t) in acvp(KEM_KEYGEN)
        .iter()
        .chain(&acvp(KEM_ENCAP_DECAP))
        .enumerate()
    {
        let pk = &keys[i % 2];
        out.push(with(0, &[&field(t, "ek"), pk]));
        if t.try_get("c").is_some() {
            out.push(with(1, &[&field(t, "c"), pk]));
        }
    }
    let client = X25519MlKem768DecapsulationKey::from_seed(&ML_KEM_SEED, &X25519_SEED);
    let share = client.client_share();
    let (server, _) = share.encapsulate(&KEY_SHARE_M, &[0x77; 32]).unwrap();
    let (share, server) = (share.to_bytes(), server.to_bytes());
    out.push(with(0, &[&share]));
    out.push(with(1, &[&server]));
    out.push(with(0, &[&share[..1184], &[0; 32]]));
    out.push(with(1, &[&server[..1088], &[0; 32]]));
    out
}

/// `fuzz::xwing` inputs: each vector's public key (selector 0) and
/// ciphertext (1); the fixed key's public key, and a ciphertext made for it;
/// and, last, each of those with an X25519 half of zeros, which gives
/// `NonContributory`, and a public key that fails the modulus check.
fn xwing_inputs() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for t in rfc(XWING) {
        out.push(with(0, &[&field(&t, "pk")]));
        out.push(with(1, &[&field(&t, "ct")]));
    }
    let public = XWingSecretKey::from_bytes(&XWING_SECRET_KEY)
        .unwrap()
        .public_key();
    let (ct, _) = public.encapsulate(&XWING_RANDOMNESS).unwrap();
    let (public, ct) = (public.to_bytes(), ct.to_bytes());
    out.push(with(0, &[&public]));
    out.push(with(1, &[&ct]));
    out.push(with(0, &[&public[..1184], &[0; 32]]));
    out.push(with(1, &[&ct[..1088], &[0; 32]]));
    out.push(with(0, &[&[0xff; 3], &public[3..]]));
    out
}

fn ciphertexts() -> Vec<Vec<u8>> {
    acvp(KEM_ENCAP_DECAP)
        .iter()
        .filter(|t| t.try_get("c").is_some())
        .map(|t| field(t, "c"))
        .collect()
}

fn signatures() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for t in rfc(RFC8032) {
        out.push(with(0, &[&field(&t, "signature")]));
    }
    for t in acvp(DSA_SIGGEN).iter().chain(&acvp(DSA_SIGVER)) {
        out.push(with(1, &[&field(t, "signature")]));
    }
    let (t, _, _) = rfc10073();
    for k in ["s", "sWithContext"] {
        out.push(with(2, &[&base64(t.get(k).as_str())]));
    }
    out
}

/// A big-endian `u16` context length and the context, as `fuzz::verify`
/// and the differential's selectors 19 and 20 read them.
fn ctx_field(ctx: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(ctx.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(ctx);
    out
}

/// What `fuzz::verify` must return for an input.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// `Ok(())`: the signature verifies.
    Accept,
    /// A refusal at decoding or verification: an ACVP sigVer vector that
    /// should fail, with a malformed signature or a wrong one.
    Refuse,
    /// Exactly this refusal.
    Is(Error),
}

impl Expect {
    fn check(self, r: Result<(), Error>, i: usize) {
        match self {
            Self::Accept => assert_eq!(r, Ok(()), "verify input {i}"),
            Self::Refuse => assert!(
                matches!(r, Err(Error::Encoding | Error::Verification)),
                "verify input {i}: {r:?}"
            ),
            Self::Is(e) => assert_eq!(r, Err(e), "verify input {i}"),
        }
    }
}

/// Inputs for `fuzz::verify`, each with what it must return: each
/// vector's key, signature, context and message, and contexts past the
/// limit.
fn verify_inputs() -> Vec<(Vec<u8>, Expect)> {
    let mut out = Vec::new();
    for t in rfc(RFC8032) {
        let (pk, sig, m) = (
            field(&t, "publicKey"),
            field(&t, "signature"),
            field(&t, "message"),
        );
        out.push((with(0, &[&pk, &sig, &m]), Expect::Accept));
    }
    let siggen = acvp(DSA_SIGGEN);
    let sigver = acvp(DSA_SIGVER);
    for (t, expect) in siggen
        .iter()
        .map(|t| (t, Expect::Accept))
        .chain(sigver.iter().map(|t| {
            if t.get("testPassed").as_bool() {
                (t, Expect::Accept)
            } else {
                (t, Expect::Refuse)
            }
        }))
    {
        let ctx = ctx_field(&field(t, "context"));
        out.push((
            with(
                1,
                &[
                    &field(t, "pk"),
                    &field(t, "signature"),
                    &ctx,
                    &field(t, "message"),
                ],
            ),
            expect,
        ));
    }
    let (t, m, ctx) = rfc10073();
    let pk = base64(t.get("pk").as_str());
    let s = base64(t.get("s").as_str());
    let s_ctx = base64(t.get("sWithContext").as_str());
    out.push((with(2, &[&pk, &s, &ctx_field(b""), &m]), Expect::Accept));
    out.push((
        with(2, &[&pk, &s_ctx, &ctx_field(&ctx), &m]),
        Expect::Accept,
    ));
    // Contexts of 256 and 300 octets (ContextTooLong), with a well-formed
    // composite signature and a well-formed ML-DSA-65 one.
    out.push((
        with(2, &[&pk, &s, &ctx_field(&[7; 256]), &m]),
        Expect::Is(Error::ContextTooLong),
    ));
    let dsa = &siggen[0];
    out.push((
        with(
            1,
            &[
                &field(dsa, "pk"),
                &field(dsa, "signature"),
                &ctx_field(&[7; 300]),
            ],
        ),
        Expect::Is(Error::ContextTooLong),
    ));
    out
}

/// `fuzz::aead_open` inputs that open: messages sealed under the fixed
/// keys, with the nonce and aad the entry reads. AES-128-GCM's need the
/// `quic` feature.
fn aead_inputs() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let messages: [&[u8]; 3] = [b"", b"a record", &[0x5a; 300]];
    for (i, pt) in messages.iter().enumerate() {
        let nonce = [i as u8; 12];
        let aad = b"aad";
        let mut ct = vec![0; pt.len() + 16];
        ChaCha20Poly1305Key::from_bytes(&AEAD_KEY)
            .seal(&nonce, aad, pt, &mut ct)
            .unwrap();
        out.push(with(0, &[&nonce, &[3], aad, &ct]));
        Aes256GcmKey::from_bytes(&AEAD_KEY)
            .seal(&nonce, aad, pt, &mut ct)
            .unwrap();
        out.push(with(1, &[&nonce, &[3], aad, &ct]));
        #[cfg(feature = "quic")]
        {
            Aes128GcmKey::from_bytes(&AEAD_128_KEY)
                .seal(&nonce, aad, pt, &mut ct)
                .unwrap();
            out.push(with(2, &[&nonce, &[3], aad, &ct]));
        }
    }
    out
}

/// The tests of RFC 9001's vector file.
fn rfc9001() -> Vec<Value> {
    rfc(RFC9001)
}

/// RFC 9001, Appendix A's protected packets as `fuzz::aead_open` reads
/// them: the AEAD's selector, the packet's nonce, its unprotected header
/// as the aad, and the protected payload. They are under the RFC's keys,
/// not the entry's fixed ones, so each is refused with `Verification`.
/// The Retry tag goes in as a ciphertext with no plaintext. Without the
/// `quic` feature, the AES-128-GCM ones (selector 2) open nothing.
fn quic_inputs() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for t in rfc9001() {
        let id = t.get("tcId").as_str().to_string();
        let packet = field(&t, "packet");
        if id.starts_with("A.4") {
            let odcid = field(&t, "odcid");
            let mut aad = vec![u8::try_from(odcid.len()).unwrap()];
            aad.extend_from_slice(&odcid);
            aad.extend_from_slice(&packet[..packet.len() - 16]);
            let len = [u8::try_from(aad.len()).unwrap()];
            out.push(with(
                2,
                &[
                    &field(&t, "nonce"),
                    &len,
                    &aad,
                    &packet[packet.len() - 16..],
                ],
            ));
            continue;
        }
        let header = field(&t, "header");
        let pn = t.get("packetNumber").as_u64().to_be_bytes();
        let mut nonce = field(&t, "iv");
        for (a, b) in nonce[4..].iter_mut().zip(pn) {
            *a ^= b;
        }
        let selector = if id.starts_with("A.5") { 0 } else { 2 };
        let len = [u8::try_from(header.len()).unwrap()];
        out.push(with(
            selector,
            &[&nonce, &len, &header, &packet[header.len()..]],
        ));
    }
    out
}

/// `fuzz::algorithm` inputs: every identifier, and some unknown ones.
fn identifiers() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for &alg in Algorithm::ALL {
        if let Some(d) = alg.oid_der() {
            out.push(with(0, &[d]));
        }
        if let Some(cp) = alg.tls() {
            let (reg, v) = match cp {
                TlsCodepoint::NamedGroup(v) => (0, v),
                TlsCodepoint::SignatureScheme(v) => (1, v),
                TlsCodepoint::CipherSuite(v) => (2, v),
            };
            out.push(with(1, &[&[reg], &v.to_be_bytes()]));
        }
        match alg.jose() {
            Some(JoseName::Alg(name)) => out.push(with(2, &[&[0], name.as_bytes()])),
            Some(JoseName::Enc(name)) => out.push(with(2, &[&[1], name.as_bytes()])),
            None => {}
        }
    }
    out.push(with(2, &[&[0], b"EdDSA"]));
    out.push(with(2, &[&[0], &[0xff, 0xfe]]));
    out
}

/// Runs `entry` over every input and its mutations, and collects the
/// refusals it met.
fn replay(entry: fn(&[u8]) -> Result<(), Error>, inputs: &[Vec<u8>], kinds: &mut Vec<Error>) {
    let mut note = |r: Result<(), Error>| {
        if let Err(e) = r
            && !kinds.contains(&e)
        {
            kinds.push(e);
        }
    };
    for input in inputs {
        note(entry(input));
        for m in mutations(input) {
            note(entry(&m));
        }
    }
    note(entry(&[]));
}

/// Every vector, and its mutations, goes through its entry, and the
/// corpus reaches every refusal an entry can return (ADR 0068, the gate's
/// item 4). `OutputLength`, `SigningFailed`, `KeyGeneration`,
/// `KeyMismatch` and `ReseedRequired` aren't returned by any entry (see
/// `aspis_crypto::fuzz`).
#[test]
fn replay_vectors_and_error_kinds() {
    let mut kinds = Vec::new();
    replay(fuzz::public_key, &public_keys(), &mut kinds);
    replay(fuzz::ciphertext, &ciphertexts(), &mut kinds);
    replay(fuzz::key_share, &key_shares(), &mut kinds);
    replay(fuzz::xwing, &xwing_inputs(), &mut kinds);
    replay(fuzz::signature, &signatures(), &mut kinds);
    let verify: Vec<Vec<u8>> = verify_inputs().into_iter().map(|(v, _)| v).collect();
    replay(fuzz::verify, &verify, &mut kinds);
    replay(fuzz::aead_open, &aead_inputs(), &mut kinds);
    replay(fuzz::aead_open, &quic_inputs(), &mut kinds);
    replay(fuzz::algorithm, &identifiers(), &mut kinds);
    for kind in [
        Error::Length,
        Error::Encoding,
        Error::WeakKey,
        Error::Modulus,
        Error::NonContributory,
        Error::ContextTooLong,
        Error::Verification,
        Error::UnknownAlgorithm,
    ] {
        assert!(kinds.contains(&kind), "the corpus never reaches {kind:?}");
    }
    assert_eq!(kinds.len(), 8, "an undocumented kind: {kinds:?}");
}

/// The seeds that should be accepted are: each vector key, ciphertext and
/// signature, the passing verifications, and the sealed AEAD inputs.
#[test]
fn vectors_accepted() {
    // All but the last three, the weak and malformed seeds. ML-KEM's
    // key-check vectors include five keys that fail the modulus check.
    let keys = public_keys();
    let malformed = [Error::WeakKey, Error::Encoding, Error::Encoding];
    for (k, e) in keys[keys.len() - 3..].iter().zip(malformed) {
        assert_eq!(fuzz::public_key(k), Err(e));
    }
    for k in &keys[..keys.len() - 3] {
        let r = fuzz::public_key(k);
        assert!(r.is_ok() || r == Err(Error::Modulus), "{r:?}");
    }
    for c in ciphertexts() {
        assert_eq!(fuzz::ciphertext(&c), Ok(()));
    }
    // All but the last two, whose X25519 keys are all zeros. ML-KEM's
    // key-check vectors include five keys that fail the modulus check.
    let shares = key_shares();
    let mut modulus = 0;
    for s in &shares[..shares.len() - 2] {
        match fuzz::key_share(s) {
            Ok(()) => {}
            Err(Error::Modulus) if s[0] == 0 => modulus += 1,
            r => panic!("{r:?}"),
        }
    }
    assert_eq!(modulus, 5);
    for s in &shares[shares.len() - 2..] {
        assert_eq!(fuzz::key_share(s), Err(Error::NonContributory));
    }
    let inputs = xwing_inputs();
    let (taken, refused) = inputs.split_at(inputs.len() - 3);
    for x in taken {
        assert_eq!(fuzz::xwing(x), Ok(()));
    }
    let expect = [
        Error::NonContributory,
        Error::NonContributory,
        Error::Modulus,
    ];
    for (x, e) in refused.iter().zip(expect) {
        assert_eq!(fuzz::xwing(x), Err(e));
    }
    for s in signatures() {
        let r = fuzz::signature(&s);
        // Some of the sigVer vectors have malformed hints or z.
        assert!(
            r.is_ok() || (s[0] == 1 && r == Err(Error::Encoding)),
            "{r:?}"
        );
    }
    for a in aead_inputs() {
        assert_eq!(fuzz::aead_open(&a), Ok(()));
    }
    // RFC 9001's four packets, under keys other than the entry's. Without
    // `quic`, AES-128-GCM's selector returns `Ok` and opens nothing.
    let quic = quic_inputs();
    assert_eq!(quic.len(), 4);
    for q in quic {
        let expect = if cfg!(feature = "quic") || q[0] != 2 {
            Err(Error::Verification)
        } else {
            Ok(())
        };
        assert_eq!(fuzz::aead_open(&q), expect);
    }
    let verify = verify_inputs();
    // RFC 8032's five, ACVP's sigGen and sigVer, RFC 10073's two, and two
    // long contexts.
    assert_eq!(verify.len(), 5 + 25 + 2 + 2);
    for (i, (v, expect)) in verify.iter().enumerate() {
        expect.check(fuzz::verify(v), i);
    }
    let ids = identifiers();
    for id in &ids[..ids.len() - 2] {
        assert_eq!(fuzz::algorithm(id), Ok(()));
    }
}

/// Inputs for `fuzz::differential`: each primitive's vectors laid out as
/// the entry reads them, and filler of several lengths for every
/// primitive.
fn differential_inputs() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut filler = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                // xorshift64: arbitrary octets, the same every run.
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    };
    for sel in 0..DIFFERENTIAL_PRIMITIVES {
        for n in [0, 40, 300, 2000, 7000] {
            out.push(with(sel, &[&filler(n)]));
        }
    }
    for t in rfc(RFC7748)
        .iter()
        .filter(|t| t.try_get("inputScalar").is_some())
    {
        out.push(with(
            12,
            &[&field(t, "inputScalar"), &field(t, "inputUCoordinate")],
        ));
    }
    // An all-zero u (NonContributory) for an RFC scalar.
    out.push(with(
        12,
        &[&field(&rfc(RFC7748)[0], "inputScalar"), &[0; 32]],
    ));
    for t in rfc(RFC8032) {
        out.push(with(13, &[&field(&t, "secretKey"), &field(&t, "message")]));
        out.push(with(
            14,
            &[
                &field(&t, "publicKey"),
                &field(&t, "signature"),
                &field(&t, "message"),
            ],
        ));
    }
    for t in acvp(KEM_KEYGEN) {
        out.push(with(15, &[&field(&t, "d"), &field(&t, "z"), &[0x33; 32]]));
    }
    for t in acvp(KEM_ENCAP_DECAP) {
        let m = t
            .try_get("m")
            .map(|_| field(&t, "m"))
            .unwrap_or_else(|| vec![1; 32]);
        out.push(with(16, &[&field(&t, "ek"), &m]));
        if t.try_get("c").is_some() {
            out.push(with(17, &[&[0x44; 64], &field(&t, "c")]));
        }
    }
    for t in acvp(DSA_KEYGEN) {
        out.push(with(
            18,
            &[&field(&t, "seed"), &[0x55; 32], &[3], b"ctx", b"message"],
        ));
    }
    for t in acvp(DSA_SIGGEN).iter().chain(&acvp(DSA_SIGVER)) {
        let ctx = ctx_field(&field(t, "context"));
        out.push(with(
            19,
            &[
                &field(t, "pk"),
                &field(t, "signature"),
                &ctx,
                &field(t, "message"),
            ],
        ));
    }
    // The composite: RFC 10073's ξ and each pinned RSA key, with Appendix
    // E's message and context, under randomness that flips a bit of either
    // half for the laxness check, and with each part all zeros, which is
    // refused; and contexts of 255, 256 and 300 octets, the last two
    // refused whatever the randomness.
    let (t, m, ctx) = rfc10073();
    for which in 0..2 {
        for (rnd, ctx) in composite_inputs() {
            out.push(with(
                20,
                &[&composite_xi(), &[which], &rnd, &ctx_field(&ctx), &m],
            ));
        }
        out.push(with(24, &[&[which], &[0x66; 32], &[0x67; 48], &m]));
        // rsa.rs signs with any salt and blinding; the composite refuses
        // zeros.
        out.push(with(24, &[&[which], &[0; 80], &m]));
    }
    // RSA-PSS verification: the RFC's two RSA halves over M′, then under
    // an even modulus and a short one, and Wycheproof's cases.
    let pk = base64(t.get("pk").as_str());
    let n = &pk[1952 + 9..2350 - 5];
    for (k, ctx) in [("s", &b""[..]), ("sWithContext", &ctx)] {
        let sig = &base64(t.get(k).as_str())[3309..];
        let mp = [
            &aspis_crypto::composite::PREFIX[..],
            aspis_crypto::composite::LABEL,
            &[u8::try_from(ctx.len()).unwrap()],
            ctx,
            &aspis_crypto::hash::sha512(&m),
        ]
        .concat();
        out.push(with(25, &[n, sig, &mp]));
        for (pos, xor) in [(383, 1), (0, 0x80)] {
            let mut bad = n.to_vec();
            bad[pos] ^= xor;
            out.push(with(25, &[&bad, sig, &mp]));
        }
        out.push(with(25, &[n, n, &mp]));
    }
    out.extend(wycheproof().into_iter().map(|(input, _)| input));
    // X-Wing: each vector, alone, to the next one's public key and with the
    // next one's ciphertext; X25519 halves of zeros; a public key that fails
    // the modulus check; and zeros as the secret key or a half of the
    // random octets.
    let xwing = rfc(XWING);
    for (i, t) in xwing.iter().enumerate() {
        let next = &xwing[(i + 1) % xwing.len()];
        let (sk, eseed) = (field(t, "sk"), field(t, "eseed"));
        let (pk, ct) = (field(next, "pk"), field(next, "ct"));
        let zero = [0; 64];
        out.push(with(26, &[&sk, &eseed]));
        out.push(with(26, &[&sk, &eseed, &[1], &pk]));
        out.push(with(26, &[&sk, &eseed, &[2], &ct]));
        out.push(with(26, &[&sk, &eseed, &[1], &pk[..1184], &zero[..32]]));
        out.push(with(26, &[&sk, &eseed, &[2], &ct[..1088], &zero[..32]]));
        out.push(with(26, &[&sk, &eseed, &[1], &[0xff; 3], &pk[3..]]));
        out.push(with(26, &[&zero[..32], &eseed]));
        out.push(with(26, &[&sk, &zero[..32], &eseed[32..]]));
        out.push(with(26, &[&sk, &eseed[..32], &zero[..32]]));
    }
    // The same for the three sizes of a key from outside the realm, which
    // are skipped without `outside`, and each under an even modulus.
    for (sel, text, octets) in OUTSIDE_PSS {
        for (input, _) in wycheproof_of(sel, text, octets) {
            out.push(input);
        }
        let mut even = wycheproof_of(sel, text, octets).swap_remove(0).0;
        even[octets] ^= 1;
        out.push(even);
    }
    // RFC 9001's AES-128-GCM payloads and AES-128 header protection,
    // which are skipped without `quic`.
    for t in rfc9001() {
        let id = t.get("tcId").as_str().to_string();
        if id.starts_with("A.4") {
            out.push(with(21, &[&field(&t, "key"), &field(&t, "nonce"), &[0]]));
        } else if !id.starts_with("A.5") {
            let header = field(&t, "header");
            let len = [u8::try_from(header.len()).unwrap()];
            let payload = t
                .try_get("payload")
                .map(|_| field(&t, "payload"))
                .unwrap_or_else(|| field(&t, "cryptoFrame"));
            out.push(with(
                21,
                &[&field(&t, "key"), &field(&t, "iv"), &len, &header, &payload],
            ));
            out.push(with(22, &[&field(&t, "hp"), &field(&t, "sample")]));
        }
    }
    out
}

/// The differential's selectors for a key from outside the realm, each
/// with Wycheproof's file for its size and the modulus's length.
const OUTSIDE_PSS: [(u8, &str, usize); 3] = [
    (27, RSA_PSS_2048, 256),
    (28, RSA_PSS, 384),
    (29, RSA_PSS_4096, 512),
];

/// Wycheproof's RSA-PSS cases as the differential's selector 25 reads
/// them, each with whether it verifies.
fn wycheproof() -> Vec<(Vec<u8>, bool)> {
    wycheproof_of(25, RSA_PSS, 384)
}

/// One of Wycheproof's RSA-PSS files as the selector `sel` reads it. The
/// five signatures of another length than the modulus are left out: the
/// entry takes a fixed one.
fn wycheproof_of(sel: u8, text: &str, octets: usize) -> Vec<(Vec<u8>, bool)> {
    let v = vectors(text);
    let group = &v.get("testGroups").as_array()[0];
    let n = field(group.get("publicKey"), "modulus");
    assert_eq!((n.len(), n[0]), (octets + 1, 0));
    let out: Vec<_> = group
        .get("tests")
        .as_array()
        .iter()
        .filter(|t| field(t, "sig").len() == octets)
        .map(|t| {
            let input = with(sel, &[&n[1..], &field(t, "sig"), &field(t, "msg")]);
            (input, t.get("result").as_str() == "valid")
        })
        .collect();
    assert_eq!(out.len(), 103);
    out
}

/// ξ of RFC 10073's composite private key, its first 32 octets.
fn composite_xi() -> Vec<u8> {
    base64(rfc10073().0.get("sk").as_str())[..32].to_vec()
}

/// The composite's randomness and contexts for the differential: Appendix
/// E's context and none, under rnd of 0x66 octets (whose first four are
/// even, so the laxness check flips a bit of the ML-DSA-65 half), of 0x67
/// (odd: the RSA half), and of 0x66 octets with the hedge, the salt or the
/// blinding seed all zeros; and contexts of 255, 256 and 300 octets.
fn composite_inputs() -> Vec<([u8; 112], Vec<u8>)> {
    let ctx = rfc10073().2;
    let mut out = Vec::new();
    let mut rnds = vec![[0x66; 112], [0x67; 112], [0; 112]];
    for part in [0..32, 32..64, 64..112] {
        let mut rnd = [0x66; 112];
        rnd[part].fill(0);
        rnds.push(rnd);
    }
    for rnd in rnds {
        out.push((rnd, ctx.clone()));
        out.push((rnd, Vec::new()));
        for n in [255, 256, 300] {
            out.push((rnd, vec![7; n]));
        }
    }
    out
}

/// No oracle: aspis-crypto's side runs over every input without panicking.
#[test]
fn differential_no_oracle() {
    struct Nothing;
    impl Oracle for Nothing {}
    for d in differential_inputs() {
        fuzz::differential(&Nothing, &d);
    }
    fuzz::differential(&Nothing, &[]);
}

/// An oracle on the libraries' raw APIs, and on aspis-crypto's public API
/// where the libraries' would only repeat it.
struct Raw;

/// Hands ML-DSA the caller's hedge, once.
struct Hedge([u8; 32], bool);

impl ml_dsa::signature::rand_core::TryRng for Hedge {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA draws 32 octets")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA draws 32 octets")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert!(!self.1 && dst.len() == 32);
        dst.copy_from_slice(&self.0);
        self.1 = true;
        Ok(())
    }
}

impl ml_dsa::signature::rand_core::TryCryptoRng for Hedge {}

impl Oracle for Raw {
    fn sha256(&self, m: &[u8]) -> Option<[u8; 32]> {
        Some(aspis_crypto::hash::sha256(m))
    }
    fn sha3_256(&self, m: &[u8]) -> Option<[u8; 32]> {
        Some(aspis_crypto::hash::sha3_256(m))
    }
    fn shake256(&self, m: &[u8], out: &mut [u8]) -> Option<()> {
        aspis_crypto::hash::shake256(m, out);
        Some(())
    }
    fn hmac_sha512(&self, key: &[u8], m: &[u8]) -> Option<[u8; 64]> {
        Some(aspis_crypto::mac::hmac_sha512(key, m))
    }
    fn hkdf_sha384(&self, salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Option<()> {
        aspis_crypto::mac::hkdf_sha384_extract(Some(salt), ikm)
            .expand(info, out)
            .ok()
    }
    fn chacha20poly1305_seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
        ct: &mut [u8],
    ) -> Option<[u8; 16]> {
        ct.copy_from_slice(pt);
        ChaCha20Poly1305Key::from_bytes(key)
            .seal_in_place(nonce, aad, ct)
            .ok()
    }
    #[cfg(feature = "quic")]
    fn aes128gcm_seal(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
        ct: &mut [u8],
    ) -> Option<[u8; 16]> {
        use aes_gcm::aead::{AeadInOut, KeyInit};
        ct.copy_from_slice(pt);
        let tag = aes_gcm::Aes128Gcm::new(key.into())
            .encrypt_inout_detached(nonce.into(), aad, ct.into())
            .ok()?;
        Some(tag.into())
    }
    #[cfg(feature = "quic")]
    fn aes128_ecb(&self, key: &[u8; 16], block: &[u8; 16]) -> Option<[u8; 16]> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        let mut b = aes::Block::from(*block);
        aes::Aes128::new(key.into()).encrypt_block(&mut b);
        Some(b.into())
    }
    #[cfg(feature = "quic")]
    fn aes256_ecb(&self, key: &[u8; 32], block: &[u8; 16]) -> Option<[u8; 16]> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        let mut b = aes::Block::from(*block);
        aes::Aes256::new(key.into()).encrypt_block(&mut b);
        Some(b.into())
    }
    fn x25519(&self, k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
        Some(x25519_dalek::x25519(*k, *u))
    }
    fn ed25519_public(&self, seed: &[u8; 32]) -> Option<[u8; 32]> {
        Some(
            ed25519_dalek::SigningKey::from_bytes(seed)
                .verifying_key()
                .to_bytes(),
        )
    }
    fn ed25519_sign(&self, seed: &[u8; 32], m: &[u8]) -> Option<[u8; 64]> {
        use ed25519_dalek::Signer;
        Some(
            ed25519_dalek::SigningKey::from_bytes(seed)
                .sign(m)
                .to_bytes(),
        )
    }
    fn ed25519_verify(&self, pk: &[u8; 32], m: &[u8], sig: &[u8; 64]) -> Option<bool> {
        let Ok(pk) = ed25519_dalek::VerifyingKey::from_bytes(pk) else {
            return Some(false);
        };
        let sig = ed25519_dalek::Signature::from_bytes(sig);
        Some(pk.verify_strict(m, &sig).is_ok())
    }
    fn ml_kem_768_public(&self, seed: &[u8; 64]) -> Option<[u8; 1184]> {
        use aspis_crypto::ml_kem::MlKem768DecapsulationKey;
        Some(
            MlKem768DecapsulationKey::from_seed(seed)
                .encapsulation_key()
                .to_bytes(),
        )
    }
    fn ml_kem_768_encapsulate(
        &self,
        ek: &[u8; 1184],
        m: &[u8; 32],
        ct: &mut [u8; 1088],
        ss: &mut [u8; 32],
    ) -> Option<bool> {
        let Ok(ek) = aspis_crypto::ml_kem::MlKem768EncapsulationKey::from_bytes(ek) else {
            return Some(false);
        };
        let (c, s) = ek.encapsulate(m);
        *ct = c.to_bytes();
        *ss = *s.as_bytes();
        Some(true)
    }
    fn ml_dsa_65_public(&self, xi: &[u8; 32]) -> Option<[u8; 1952]> {
        let esk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(xi.into());
        Some(esk.verifying_key().encode().as_slice().try_into().unwrap())
    }
    fn ml_dsa_65_sign(
        &self,
        xi: &[u8; 32],
        m: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Option<[u8; 3309]> {
        let esk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(xi.into());
        let sig = esk.sign_randomized(m, ctx, &mut Hedge(*rnd, false)).ok()?;
        Some(sig.encode().as_slice().try_into().unwrap())
    }
    fn ml_dsa_65_verify(
        &self,
        pk: &[u8; 1952],
        m: &[u8],
        ctx: &[u8],
        sig: &[u8; 3309],
    ) -> Option<bool> {
        let pk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(pk[..].try_into().unwrap());
        let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(sig[..].try_into().unwrap())
        else {
            return Some(false);
        };
        Some(pk.verify_with_context(m, ctx, &sig))
    }
    fn rsa_3072_sign(
        &self,
        n: &[u8; 384],
        d: &[u8; 384],
        salt: &[u8; 32],
        m: &[u8],
    ) -> Option<[u8; 384]> {
        Some(pss::sign(n, d, salt, m))
    }
    fn rsa_3072_verify(&self, n: &[u8; 384], m: &[u8], sig: &[u8; 384]) -> Option<bool> {
        Some(pss::verify(n, m, sig))
    }
    // aspis-crypto's own again, so it answers no all-zero X25519 secret.
    fn xwing_public(&self, sk: &[u8; 32]) -> Option<[u8; 1216]> {
        Some(XWingSecretKey::from_bytes(sk).ok()?.public_key().to_bytes())
    }
    fn xwing_encapsulate(
        &self,
        pk: &[u8; 1216],
        randomness: &[u8; 64],
        ct: &mut [u8; 1120],
        ss: &mut [u8; 32],
    ) -> Option<bool> {
        let Ok(pk) = XWingPublicKey::from_bytes(pk) else {
            return Some(false);
        };
        let (c, s) = pk.encapsulate(randomness).ok()?;
        *ct = c.to_bytes();
        *ss = *s.as_bytes();
        Some(true)
    }
    fn xwing_decapsulate(&self, sk: &[u8; 32], ct: &[u8; 1120]) -> Option<[u8; 32]> {
        let ct = XWingCiphertext::from_bytes(ct).ok()?;
        let sk = XWingSecretKey::from_bytes(sk).ok()?;
        Some(*sk.decapsulate(&ct).ok()?.as_bytes())
    }
    fn rsa_2048_verify(&self, n: &[u8; 256], m: &[u8], sig: &[u8; 256]) -> Option<bool> {
        Some(pss::verify(n, m, sig))
    }
    fn rsa_4096_verify(&self, n: &[u8; 512], m: &[u8], sig: &[u8; 512]) -> Option<bool> {
        Some(pss::verify(n, m, sig))
    }
}

/// The RSA oracle gives Wycheproof's verdicts, so agreeing with it means
/// something.
#[test]
fn raw_rsa_oracle() {
    for (i, (input, valid)) in wycheproof().iter().enumerate() {
        let (n, rest) = input[1..].split_at(384);
        let (sig, m) = rest.split_at(384);
        let got = Raw.rsa_3072_verify(n.try_into().unwrap(), m, sig.try_into().unwrap());
        assert_eq!(got, Some(*valid), "{i}");
    }
    for (sel, text, octets) in OUTSIDE_PSS {
        for (i, (input, valid)) in wycheproof_of(sel, text, octets).iter().enumerate() {
            let (n, rest) = input[1..].split_at(octets);
            let (sig, m) = rest.split_at(octets);
            let got = match sel {
                27 => Raw.rsa_2048_verify(n.try_into().unwrap(), m, sig.try_into().unwrap()),
                28 => Raw.rsa_3072_verify(n.try_into().unwrap(), m, sig.try_into().unwrap()),
                _ => Raw.rsa_4096_verify(n.try_into().unwrap(), m, sig.try_into().unwrap()),
            };
            assert_eq!(got, Some(*valid), "{sel}: {i}");
        }
    }
}

/// The raw oracle agrees with aspis-crypto over every input.
#[test]
fn differential_self() {
    for d in differential_inputs() {
        fuzz::differential(&Raw, &d);
    }
}

/// An oracle that disagrees on one primitive makes the target panic.
#[test]
#[should_panic(expected = "SHA3-256 differs from the oracle")]
fn differential_detects_disagreement() {
    struct Flip;
    impl Oracle for Flip {
        fn sha3_256(&self, m: &[u8]) -> Option<[u8; 32]> {
            let mut d = aspis_crypto::hash::sha3_256(m);
            d[0] ^= 1;
            Some(d)
        }
    }
    fuzz::differential(&Flip, &with(3, &[b"abc"]));
}

/// A wrong AES block makes the header-protection comparison panic.
#[cfg(feature = "quic")]
#[test]
#[should_panic(expected = "header-protection mask differs from the oracle")]
fn differential_detects_a_wrong_mask() {
    struct Flip;
    impl Oracle for Flip {
        fn aes256_ecb(&self, key: &[u8; 32], block: &[u8; 16]) -> Option<[u8; 16]> {
            let mut b = Raw.aes256_ecb(key, block)?;
            b[4] ^= 1;
            Some(b)
        }
    }
    fuzz::differential(&Flip, &with(23, &[&[1; 32], &[2; 16]]));
}

/// Without `quic`, the differential's AES-128-GCM and header-protection
/// selectors (21 to 23) are skipped: an oracle that panics on their
/// methods is never called, and the numbering is unchanged.
#[cfg(not(feature = "quic"))]
#[test]
fn quic_selectors_skipped() {
    struct Loud;
    impl Oracle for Loud {
        fn aes128gcm_seal(
            &self,
            _key: &[u8; 16],
            _nonce: &[u8; 12],
            _aad: &[u8],
            _pt: &[u8],
            _ct: &mut [u8],
        ) -> Option<[u8; 16]> {
            panic!("AES-128-GCM reached without quic")
        }
        fn aes128_ecb(&self, _key: &[u8; 16], _block: &[u8; 16]) -> Option<[u8; 16]> {
            panic!("AES-128 reached without quic")
        }
        fn aes256_ecb(&self, _key: &[u8; 32], _block: &[u8; 16]) -> Option<[u8; 16]> {
            panic!("AES-256 header protection reached without quic")
        }
    }
    assert_eq!(DIFFERENTIAL_PRIMITIVES, 30);
    for sel in 21..24 {
        fuzz::differential(&Loud, &with(sel, &[&[7; 64]]));
    }
    for d in differential_inputs() {
        fuzz::differential(&Loud, &d);
    }
}

/// Without `outside`, the differential's selectors for a key from outside
/// the realm (27 to 29) are skipped.
#[cfg(not(feature = "outside"))]
#[test]
fn outside_selectors_skipped() {
    struct Loud;
    impl Oracle for Loud {
        fn rsa_2048_verify(&self, _n: &[u8; 256], _m: &[u8], _sig: &[u8; 256]) -> Option<bool> {
            panic!("RSA-2048 reached without outside")
        }
        fn rsa_3072_verify(&self, _n: &[u8; 384], _m: &[u8], _sig: &[u8; 384]) -> Option<bool> {
            panic!("RSA-3072 reached without outside")
        }
        fn rsa_4096_verify(&self, _n: &[u8; 512], _m: &[u8], _sig: &[u8; 512]) -> Option<bool> {
            panic!("RSA-4096 reached without outside")
        }
    }
    for (sel, text, octets) in OUTSIDE_PSS {
        for (input, _) in wycheproof_of(sel, text, octets) {
            fuzz::differential(&Loud, &input);
        }
    }
}

/// With `outside`, each of the three sizes asks its own method of the
/// oracle, and a verdict that differs makes the target panic, whichever
/// side is laxer.
#[cfg(feature = "outside")]
#[test]
fn differential_detects_a_wrong_outside_verdict() {
    struct Wrong(u8);
    impl Oracle for Wrong {
        fn rsa_2048_verify(&self, n: &[u8; 256], m: &[u8], sig: &[u8; 256]) -> Option<bool> {
            Some(pss::verify(n, m, sig) ^ (self.0 == 27))
        }
        fn rsa_3072_verify(&self, n: &[u8; 384], m: &[u8], sig: &[u8; 384]) -> Option<bool> {
            Some(pss::verify(n, m, sig) ^ (self.0 == 28))
        }
        fn rsa_4096_verify(&self, n: &[u8; 512], m: &[u8], sig: &[u8; 512]) -> Option<bool> {
            Some(pss::verify(n, m, sig) ^ (self.0 == 29))
        }
    }
    for (sel, text, octets) in OUTSIDE_PSS {
        let cases = wycheproof_of(sel, text, octets);
        for valid in [true, false] {
            let (input, _) = cases.iter().find(|(_, v)| *v == valid).unwrap();
            for wrong in [27, 28, 29] {
                let caught = std::panic::catch_unwind(|| fuzz::differential(&Wrong(wrong), input));
                assert_eq!(caught.is_err(), wrong == sel, "{sel}, {wrong}");
            }
        }
    }
}

/// An input, and the answer that it must give, if one is known.
#[cfg(feature = "outside")]
type Judged = (Vec<u8>, Option<Result<(), Error>>);

/// `outside`'s inputs: RSA keys of each size with their mutations, each
/// size's signatures of both schemes, and AES-SIV ciphertexts under the
/// entry's fixed keys. Each comes with what it must give, if the way it
/// was made says so.
#[cfg(feature = "outside")]
fn outside_inputs() -> Vec<Judged> {
    use aspis_crypto::outside::siv::{AesSivCmac256Key, AesSivCmac512Key};
    const PKCS1V15: [&str; 3] = [
        include_str!("data/wycheproof/rsa_signature_2048_sha256.json"),
        include_str!("data/wycheproof/rsa_signature_3072_sha256.json"),
        include_str!("data/wycheproof/rsa_signature_4096_sha256.json"),
    ];
    let mut out = Vec::new();
    for (scheme, files) in [(0, PKCS1V15), (1, [RSA_PSS_2048, RSA_PSS, RSA_PSS_4096])] {
        for text in files {
            let v = vectors(text);
            let group = &v.get("testGroups").as_array()[0];
            let der = field(group, "publicKeyAsn");
            out.push((with(0, &[&der]), Some(Ok(()))));
            out.extend(mutations(&der).iter().map(|d| (with(0, &[d]), None)));
            for t in group.get("tests").as_array() {
                let (sig, m) = (field(t, "sig"), field(t, "msg"));
                if sig.len() != der.len() - 14 {
                    continue;
                }
                let want = match t.get("result").as_str() {
                    "valid" => Ok(()),
                    _ => Err(Error::Verification),
                };
                let input = with(1, &[&[scheme], &der, &sig, &m]);
                out.push((input, Some(want)));
            }
            out.push((
                with(1, &[&[scheme], &der, &[7; 100]]),
                Some(Err(Error::Length)),
            ));
            out.push((
                with(1, &[&[scheme], &der[..200]]),
                Some(Err(Error::Encoding)),
            ));
        }
    }
    // A modulus of 1,024 bits and one of 4,104.
    for (head, n) in [
        (&[0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00][..], 128),
        (&[0x30, 0x82, 0x02, 0x0b, 0x02, 0x82, 0x02, 0x02, 0x00], 513),
    ] {
        let der = [head, &vec![0xff; n], &[2, 3, 1, 0, 1]].concat();
        out.push((with(0, &[&der]), Some(Err(Error::Length))));
    }
    for n in [0, 1, 15, 16, 17, 48, 500, fuzz::MAX_SIV - 16] {
        let text = vec![0x5a; n];
        let mut short = vec![0; n + 16];
        let mut long = short.clone();
        AesSivCmac256Key::from_bytes(&AEAD_KEY)
            .seal(&[3; 16], b"aad", &text, &mut short)
            .unwrap();
        AesSivCmac512Key::from_bytes(&fuzz::SIV_512_KEY)
            .seal(&[3; 16], b"aad", &text, &mut long)
            .unwrap();
        let framed =
            |which: u8, text: &[u8]| with(2, &[&[which], &[16], &[3; 16], &[3], b"aad", text]);
        for (which, sealed, other) in [(0, &short, &long), (1, &long, &short)] {
            out.push((framed(which, sealed), Some(Ok(()))));
            out.push((framed(which, other), Some(Err(Error::Verification))));
            for bad in mutations(sealed) {
                let want = if bad.len() < 16 {
                    Error::Length
                } else {
                    Error::Verification
                };
                // One octet more than the entry takes is cut off again.
                if bad.len() <= fuzz::MAX_SIV {
                    out.push((framed(which, &bad), Some(Err(want))));
                }
            }
            out.push((
                with(2, &[&[which], &[0], &[3], b"aad", sealed]),
                Some(Err(Error::Length)),
            ));
        }
    }
    for which in 0..3 {
        out.push((vec![which], None));
        out.push((vec![which, 1], None));
        out.push((vec![which, 1, 0x30, 0x82], None));
    }
    out
}

/// `outside` gives each input what the way it was made says, and reaches
/// every refusal that its doc names.
#[cfg(feature = "outside")]
#[test]
fn outside_replay() {
    let mut kinds = std::collections::BTreeSet::new();
    assert_eq!(fuzz::outside(&[]), Ok(()));
    for (i, (input, want)) in outside_inputs().iter().enumerate() {
        let got = fuzz::outside(input);
        if let Some(want) = want {
            assert_eq!(got, *want, "input {i}");
        }
        kinds.insert((input[0], format!("{got:?}")));
    }
    let want = [
        (0, "Err(Encoding)"),
        (0, "Err(Length)"),
        (0, "Ok(())"),
        (1, "Err(Encoding)"),
        (1, "Err(Length)"),
        (1, "Err(Verification)"),
        (1, "Ok(())"),
        (2, "Err(Length)"),
        (2, "Err(Verification)"),
        (2, "Ok(())"),
    ];
    let want = want.map(|(n, k)| (n, k.to_string()));
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), want);
}

/// The X25519 public key is compared with the oracle's X25519(k, 9): an
/// oracle that is wrong only for u = 9 makes the target panic on an
/// exchange with any other u.
#[test]
#[should_panic(expected = "X25519 public key differs from the oracle")]
fn differential_detects_a_wrong_x25519_public_key() {
    struct Flip;
    impl Oracle for Flip {
        fn x25519(&self, k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
            let mut out = Raw.x25519(k, u)?;
            if u[0] == 9 && u[1..] == [0; 31] {
                out[0] ^= 1;
            }
            Some(out)
        }
    }
    let t = &rfc(RFC7748)[0];
    let u = field(t, "inputUCoordinate");
    assert_ne!(u[0], 9);
    fuzz::differential(&Flip, &with(12, &[&field(t, "inputScalar"), &u]));
}

/// The composite's input with 112 octets of `rnd`, the first pinned RSA
/// key, no context and Appendix E's message.
fn composite_input(rnd: u8) -> Vec<u8> {
    with(
        20,
        &[
            &composite_xi(),
            &[0],
            &[rnd; 112],
            &ctx_field(b""),
            &rfc10073().1,
        ],
    )
}

/// The laxness check needs both halves: an oracle whose RSA accepts
/// anything expects the composite to accept a signature whose RSA half
/// has a bit flipped (rnd of 0x67 octets picks that half), and the
/// composite's verifier, which refuses it, makes the target panic.
#[test]
#[should_panic(expected = "composite verification differs from the oracle")]
fn differential_detects_a_lax_rsa_half() {
    struct Lax;
    impl Oracle for Lax {
        fn ml_dsa_65_verify(
            &self,
            pk: &[u8; 1952],
            m: &[u8],
            ctx: &[u8],
            sig: &[u8; 3309],
        ) -> Option<bool> {
            Raw.ml_dsa_65_verify(pk, m, ctx, sig)
        }
        fn rsa_3072_verify(&self, _n: &[u8; 384], _m: &[u8], _sig: &[u8; 384]) -> Option<bool> {
            Some(true)
        }
    }
    fuzz::differential(&Lax, &composite_input(0x67));
}

/// As [`differential_detects_a_lax_rsa_half`], for the ML-DSA-65
/// half (rnd of 0x66 octets).
#[test]
#[should_panic(expected = "composite verification differs from the oracle")]
fn differential_detects_a_lax_ml_dsa_half() {
    struct Lax;
    impl Oracle for Lax {
        fn ml_dsa_65_verify(
            &self,
            _pk: &[u8; 1952],
            _m: &[u8],
            _ctx: &[u8],
            _sig: &[u8; 3309],
        ) -> Option<bool> {
            Some(true)
        }
        fn rsa_3072_verify(&self, n: &[u8; 384], m: &[u8], sig: &[u8; 384]) -> Option<bool> {
            Raw.rsa_3072_verify(n, m, sig)
        }
    }
    fuzz::differential(&Lax, &composite_input(0x66));
}

/// An oracle whose RSA signatures have a bit flipped, and whose RSA
/// verdicts are reversed.
struct WrongRsa;
impl Oracle for WrongRsa {
    fn rsa_3072_sign(
        &self,
        n: &[u8; 384],
        d: &[u8; 384],
        salt: &[u8; 32],
        m: &[u8],
    ) -> Option<[u8; 384]> {
        let mut sig = Raw.rsa_3072_sign(n, d, salt, m)?;
        sig[383] ^= 1;
        Some(sig)
    }
    fn rsa_3072_verify(&self, n: &[u8; 384], m: &[u8], sig: &[u8; 384]) -> Option<bool> {
        Raw.rsa_3072_verify(n, m, sig).map(|ok| !ok)
    }
}

/// A wrong RSA half makes the composite's comparison panic.
#[test]
#[should_panic(expected = "composite RSA half differs from the oracle")]
fn differential_detects_a_wrong_composite_rsa_half() {
    fuzz::differential(&WrongRsa, &composite_input(0x66));
}

/// A wrong RSA signature makes the target panic.
#[test]
#[should_panic(expected = "RSA signature differs from the oracle")]
fn differential_detects_a_wrong_rsa_signature() {
    fuzz::differential(&WrongRsa, &with(24, &[&[0; 81], b"m"]));
}

/// An RSA verdict that differs makes the target panic, whichever side is
/// laxer.
#[test]
fn differential_detects_a_wrong_rsa_verdict() {
    let cases = wycheproof();
    for valid in [true, false] {
        let (input, _) = cases.iter().find(|(_, v)| *v == valid).unwrap();
        let caught = std::panic::catch_unwind(|| fuzz::differential(&WrongRsa, input));
        let message = *caught.unwrap_err().downcast::<String>().unwrap();
        assert!(
            message.contains("RSA verification differs from the oracle"),
            "{message}"
        );
    }
}

/// `aead_open` gives `Length` exactly for input shorter than a tag, and
/// `Verification` for any longer input that doesn't open, with `open`
/// and `open_in_place` agreeing.
#[test]
fn aead_open_refusals_follow_the_length() {
    let aeads: &[u8] = if cfg!(feature = "quic") {
        &[0, 1, 2]
    } else {
        &[0, 1]
    };
    for &which in aeads {
        for n in 0..40 {
            let r = fuzz::aead_open(&with(which, &[&[0; 12], &[0], &vec![0x5a; n]]));
            let want = if n < 16 {
                Error::Length
            } else {
                Error::Verification
            };
            assert_eq!(r, Err(want), "AEAD {which}, {n} octets");
        }
    }
}

/// X-Wing's comparison sees a wrong answer of each method, and an oracle
/// whose X25519 says that a secret is all zeros when it isn't.
#[test]
fn differential_detects_a_wrong_xwing() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Wrong {
        Public,
        Secret,
        Verdict,
        Decapsulated,
        Zero,
    }
    impl Oracle for Wrong {
        fn x25519(&self, k: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
            match self {
                Wrong::Zero => Some([0; 32]),
                _ => Raw.x25519(k, u),
            }
        }
        fn xwing_public(&self, sk: &[u8; 32]) -> Option<[u8; 1216]> {
            let mut pk = Raw.xwing_public(sk)?;
            pk[1215] ^= u8::from(*self == Wrong::Public);
            Some(pk)
        }
        fn xwing_encapsulate(
            &self,
            pk: &[u8; 1216],
            randomness: &[u8; 64],
            ct: &mut [u8; 1120],
            ss: &mut [u8; 32],
        ) -> Option<bool> {
            let ok = Raw.xwing_encapsulate(pk, randomness, ct, ss)?;
            ss[31] ^= u8::from(*self == Wrong::Secret);
            Some(ok ^ (*self == Wrong::Verdict))
        }
        fn xwing_decapsulate(&self, sk: &[u8; 32], ct: &[u8; 1120]) -> Option<[u8; 32]> {
            let mut ss = Raw.xwing_decapsulate(sk, ct)?;
            ss[0] ^= u8::from(*self == Wrong::Decapsulated);
            Some(ss)
        }
    }
    let t = &rfc(XWING)[0];
    let input = with(26, &[&array::<32>(t, "sk"), &array::<64>(t, "eseed")]);
    fuzz::differential(&Raw, &input);
    for (wrong, says) in [
        (Wrong::Public, "X-Wing public key differs"),
        (Wrong::Secret, "X-Wing encapsulation differs"),
        (Wrong::Verdict, "X-Wing encapsulation differs"),
        (Wrong::Decapsulated, "X-Wing decapsulation differs"),
        (Wrong::Zero, "X-Wing took an all-zero X25519 secret"),
    ] {
        let caught = std::panic::catch_unwind(|| fuzz::differential(&wrong, &input)).unwrap_err();
        let message = caught
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| caught.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap();
        assert!(message.contains(says), "{wrong:?}: {message}");
    }
}
