// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The feature `outside`: AES-SIV-CMAC, RSA verification with SHA-256 and
//! X25519 as a group of its own, with Project Wycheproof's vectors and RFC
//! 7748's (ADR 0069, rule 7). RFC 5297's own examples are in `src/kat.rs`,
//! since they take other associated data than the public API.

mod common;

use aspis_crypto::Error;
use aspis_crypto::outside::rsa::RsaVerifyingKey;
use aspis_crypto::outside::siv::{AesSivCmac256Key, AesSivCmac512Key, TAG_LEN};
use aspis_crypto::outside::x25519::SoleX25519Key;
use common::{Value, array, field, vectors};

const SIV: &str = include_str!("data/wycheproof/aead_aes_siv_cmac.json");
const PKCS1V15: [&str; 3] = [
    include_str!("data/wycheproof/rsa_signature_2048_sha256.json"),
    include_str!("data/wycheproof/rsa_signature_3072_sha256.json"),
    include_str!("data/wycheproof/rsa_signature_4096_sha256.json"),
];
const PSS: [&str; 3] = [
    include_str!("data/wycheproof/rsa_pss_2048_sha256_mgf1_32.json"),
    include_str!("data/wycheproof/rsa_pss_3072_sha256_mgf1_32.json"),
    include_str!("data/wycheproof/rsa_pss_4096_sha256_mgf1_32.json"),
];
const RFC7748: &str = include_str!("data/rfc7748.json");

// ---- AES-SIV ----------------------------------------------------------

/// Checks one of Wycheproof's cases with a key of either type: sealing and
/// opening, in place and from one buffer into another.
macro_rules! siv_case {
    ($key:expr, $t:expr) => {{
        let (key, t): (_, &Value) = ($key, $t);
        let (nonce, aad) = (field(t, "iv"), field(t, "aad"));
        let (msg, ct) = (field(t, "msg"), field(t, "ct"));
        let tag: [u8; TAG_LEN] = array(t, "tag");
        let valid = t.get("result").as_str() == "valid";
        let whole = [&tag[..], &ct].concat();

        let mut buf = msg.clone();
        let sealed = key.seal_in_place(&nonce, &aad, &mut buf).unwrap();
        assert_eq!(sealed == tag && buf == ct, valid);
        let mut out = vec![0xa5; msg.len() + TAG_LEN];
        assert_eq!(key.seal(&nonce, &aad, &msg, &mut out), Ok(out.len()));
        assert_eq!(out, [&sealed[..], &buf].concat());

        let mut buf = ct.clone();
        let mut out = vec![0xa5; ct.len()];
        let opened = key.open_in_place(&nonce, &aad, &mut buf, &tag);
        let copied = key.open(&nonce, &aad, &whole, &mut out);
        if valid {
            assert_eq!((opened, copied), (Ok(()), Ok(msg.len())));
            assert_eq!((&buf, &out), (&msg, &msg));
        } else {
            assert_eq!(opened, Err(Error::Verification));
            assert_eq!(copied, Err(Error::Verification));
            assert!(buf.iter().chain(&out).all(|&o| o == 0), "output not zeroed");
        }
        valid
    }};
}

/// Wycheproof's 900 cases, but for the 300 with a 384-bit key, whose halves
/// are AES-192 keys. Their nonces have 1, 12, 16, 20 and 40 octets.
#[test]
fn siv_wycheproof() {
    let v = vectors(SIV);
    // Valid and invalid cases with a key of 256, 384 and 512 bits.
    let mut counts = [[0; 2]; 3];
    for g in v.get("testGroups").as_array() {
        for t in g.get("tests").as_array() {
            let key = field(t, "key");
            let (which, valid) = match key.len() {
                32 => (
                    0,
                    siv_case!(AesSivCmac256Key::from_bytes(key[..].try_into().unwrap()), t),
                ),
                64 => (
                    2,
                    siv_case!(AesSivCmac512Key::from_bytes(key[..].try_into().unwrap()), t),
                ),
                _ => (1, t.get("result").as_str() == "valid"),
            };
            counts[which][usize::from(!valid)] += 1;
        }
    }
    assert_eq!(counts, [[84, 216]; 3]);
}

/// The lengths that are refused, each with the buffers it leaves.
#[test]
fn siv_lengths() {
    let key = AesSivCmac512Key::from_bytes(&[3; 64]);
    let mut buf = *b"text";
    assert_eq!(key.seal_in_place(b"", b"", &mut buf), Err(Error::Length));
    let tag = [0; TAG_LEN];
    assert_eq!(
        key.open_in_place(b"", b"", &mut buf, &tag),
        Err(Error::Length)
    );
    assert_eq!(&buf, b"text");

    let mut out = [0xa5; 20];
    assert_eq!(key.seal(b"", b"", b"text", &mut out), Err(Error::Length));
    assert!(!out.windows(4).any(|w| w == b"text"), "the text stays");
    assert_eq!(
        key.seal(b"n", b"", b"text", &mut out[..19]),
        Err(Error::OutputLength)
    );
    assert_eq!(key.seal(b"n", b"", b"text", &mut out), Ok(20));
    let mut text = [0; 4];
    assert_eq!(
        key.open(b"n", b"", &out[..15], &mut text),
        Err(Error::Length)
    );
    assert_eq!(key.open(b"", b"", &out, &mut text), Err(Error::Length));
    assert_eq!(
        key.open(b"n", b"", &out, &mut text[..3]),
        Err(Error::OutputLength)
    );
    assert_eq!(key.open(b"n", b"", &out, &mut text), Ok(4));
    assert_eq!(&text, b"text");
    // Another associated data, nonce or key, or a bit of the tag.
    for (n, a, flip) in [(&b"n"[..], &b"a"[..], 0), (b"m", b"", 0), (b"n", b"", 1)] {
        let mut bad = out;
        bad[0] ^= flip;
        assert_eq!(key.open(n, a, &bad, &mut text), Err(Error::Verification));
        assert_eq!(text, [0; 4]);
    }
}

/// One key serves for many messages, and each comes out as with a fresh
/// key: nothing of one message stays for the next.
#[test]
fn siv_keeps_no_state() {
    let key = AesSivCmac256Key::from_bytes(&[9; 32]);
    let seal = |key: &AesSivCmac256Key, m: &[u8]| {
        let mut out = vec![0; m.len() + TAG_LEN];
        key.seal(b"nonce", b"aad", m, &mut out).unwrap();
        out
    };
    for m in [&b"first"[..], b"", &[1; 100], b"first"] {
        assert_eq!(
            seal(&key, m),
            seal(&AesSivCmac256Key::from_bytes(&[9; 32]), m)
        );
    }
}

// ---- RSA --------------------------------------------------------------

/// The cases of one of Wycheproof's RSA files, each with its group's key.
fn rsa_cases(text: &str) -> Vec<(Vec<u8>, Value)> {
    vectors(text)
        .get("testGroups")
        .as_array()
        .iter()
        .flat_map(|g| {
            let der = field(g, "publicKeyAsn");
            let tests = g.get("tests").as_array();
            tests
                .iter()
                .map(|t| (der.clone(), t.clone()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Wycheproof's PKCS #1 v1.5 cases. The two groups whose keys have the
/// exponent 3 are refused with their keys. The one case that it calls
/// acceptable lacks the NULL parameters, and is refused.
#[test]
fn pkcs1v15_wycheproof() {
    // Verified, refused, and refused with the key.
    let want = [(7, 250, 2), (7, 251, 1), (7, 251, 0)];
    for ((text, want), octets) in PKCS1V15.iter().zip(want).zip([256, 384, 512]) {
        let mut counts = (0, 0, 0);
        for (der, t) in rsa_cases(text) {
            let id = t.get("comment").as_str();
            let key = match RsaVerifyingKey::from_der(&der) {
                Ok(key) => key,
                Err(e) => {
                    assert_eq!(e, Error::Encoding, "{id}");
                    assert!(der.ends_with(&[2, 1, 3]), "{id}: not the exponent 3");
                    counts.2 += 1;
                    continue;
                }
            };
            assert_eq!(key.modulus_len(), octets);
            let (msg, sig) = (field(&t, "msg"), field(&t, "sig"));
            let got = key.verify_pkcs1v15(&msg, &sig);
            if t.get("result").as_str() == "valid" {
                assert_eq!(got, Ok(()), "{id}");
                assert_eq!(key.verify_pss(&msg, &sig), Err(Error::Verification));
                counts.0 += 1;
            } else {
                let e = if sig.len() == octets {
                    Error::Verification
                } else {
                    Error::Length
                };
                assert_eq!(got, Err(e), "{id}");
                counts.1 += 1;
            }
        }
        assert_eq!(counts, want, "{octets} octets");
    }
}

/// Wycheproof's PSS cases.
#[test]
fn pss_wycheproof() {
    for (text, octets) in PSS.iter().zip([256, 384, 512]) {
        let mut counts = (0, 0);
        for (der, t) in rsa_cases(text) {
            let id = t.get("comment").as_str();
            let key = RsaVerifyingKey::from_der(&der).unwrap();
            assert_eq!(key.modulus_len(), octets);
            let (msg, sig) = (field(&t, "msg"), field(&t, "sig"));
            let got = key.verify_pss(&msg, &sig);
            if t.get("result").as_str() == "valid" {
                assert_eq!(got, Ok(()), "{id}");
                assert_eq!(key.verify_pkcs1v15(&msg, &sig), Err(Error::Verification));
                counts.0 += 1;
            } else {
                let e = if sig.len() == octets {
                    Error::Verification
                } else {
                    Error::Length
                };
                assert_eq!(got, Err(e), "{id}");
                counts.1 += 1;
            }
        }
        assert_eq!(counts, (63, 45), "{octets} octets");
    }
}

/// A DER INTEGER with these contents.
fn integer(contents: &[u8]) -> Vec<u8> {
    element(2, contents)
}

/// A DER element with the shortest form of its length.
fn element(tag: u8, contents: &[u8]) -> Vec<u8> {
    let n = contents.len();
    let mut out = vec![tag];
    match n {
        0..0x80 => out.push(n as u8),
        0x80..0x100 => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(contents);
    out
}

/// An `RSAPublicKey` with this modulus, as the contents of its INTEGER,
/// and this exponent.
fn key(n: &[u8], e: &[u8]) -> Vec<u8> {
    element(0x30, &[integer(n), integer(e)].concat())
}

/// An odd modulus of `octets` octets with its top bit set, after a zero.
fn modulus(octets: usize) -> Vec<u8> {
    let mut n = vec![0x5a; octets + 1];
    n[..2].copy_from_slice(&[0, 0x80]);
    n[octets] = 1;
    n
}

/// The bounds of a key, at each side of each, and the other ways to write
/// a good one.
#[test]
fn rsa_key_bounds() {
    const E: &[u8] = &[1, 0, 1];
    let decode = |der: &[u8]| RsaVerifyingKey::from_der(der).map(|k| k.modulus_len());
    for octets in [256, 257, 384, 512] {
        assert_eq!(decode(&key(&modulus(octets), E)), Ok(octets));
        let n = &modulus(octets)[1..];
        let of_n = RsaVerifyingKey::from_modulus(n).unwrap();
        assert_eq!(*of_n.modulus(), *n);
        assert_eq!(
            Ok(of_n),
            RsaVerifyingKey::from_der(&key(&modulus(octets), E))
        );
    }
    for octets in [0, 1, 128, 255, 513, 2048, 8191] {
        assert_eq!(
            decode(&key(&modulus(octets.max(1)), E)),
            Err(Error::Length),
            "{octets}"
        );
        assert_eq!(
            RsaVerifyingKey::from_modulus(&vec![0xff; octets]).unwrap_err(),
            Error::Length
        );
    }
    // Exponents: 3, 1, 65539, 65537 with a zero before it, 2^32 + 1.
    for e in [
        &[3][..],
        &[1],
        &[1, 0, 3],
        &[0, 1, 0, 1],
        &[1, 0, 0, 0, 1],
        &[],
    ] {
        assert_eq!(
            decode(&key(&modulus(256), e)),
            Err(Error::Encoding),
            "{e:?}"
        );
    }
    let good = key(&modulus(256), E);
    // An even modulus, one of 2,047 bits, a negative one, and one with two
    // zeros before it.
    let mut even = modulus(256);
    even[256] = 2;
    let mut short = modulus(256);
    short[1] = 0x7f;
    let bare = &modulus(256)[1..];
    let long = [&[0][..], &modulus(256)].concat();
    for n in [&even[..], &short, &short[1..], bare, &long] {
        assert_eq!(decode(&key(n, E)), Err(Error::Encoding));
    }
    // Another tag, a length cut short, octets after the key, a longer form
    // of the length, and nothing.
    let mut tag = good.clone();
    tag[0] = 0x31;
    let cut = &good[..good.len() - 1];
    let longer = [&good[..], &[0]].concat();
    let padded = [&[0x30, 0x83, 0][..], &good[2..]].concat();
    for der in [&tag[..], cut, &longer, &padded, &[], &[0x30], &[0x30, 0x82]] {
        assert_eq!(decode(der), Err(Error::Encoding));
    }
    let shown = format!(
        "{:?}",
        RsaVerifyingKey::from_modulus(&modulus(256)[1..]).unwrap()
    );
    assert_eq!(shown, "RsaVerifyingKey(2048 bits)");
}

// ---- X25519 -----------------------------------------------------------

/// RFC 7748, sections 5.2 and 6.1, with the key that stands alone, and
/// what it refuses.
#[test]
fn x25519_alone() {
    let v = vectors(RFC7748);
    let (mut raw, mut exchanges) = (0, 0);
    for t in v.get("tests").as_array() {
        if t.try_get("outputUCoordinate").is_some() && t.try_get("inputScalar").is_some() {
            let k = SoleX25519Key::from_seed(&array(t, "inputScalar"));
            let s = k.agree(&field(t, "inputUCoordinate")).unwrap();
            assert_eq!(s.as_bytes(), &array(t, "outputUCoordinate"));
            raw += 1;
        } else if t.try_get("alicePrivateKey").is_some() {
            let (a, b) = (array(t, "alicePrivateKey"), array(t, "bobPrivateKey"));
            let (a, b) = (SoleX25519Key::from_seed(&a), SoleX25519Key::from_seed(&b));
            let (pa, pb) = (a.public_key(), b.public_key());
            assert_eq!(pa, array(t, "alicePublicKey"));
            assert_eq!(pb, array(t, "bobPublicKey"));
            let (sa, sb) = (a.agree(&pb).unwrap(), b.agree(&pa).unwrap());
            assert_eq!(sa, sb);
            assert_eq!(sa.as_bytes(), &array(t, "sharedSecret"));
            exchanges += 1;
        }
    }
    assert_eq!((raw, exchanges), (2, 1));

    let key = || SoleX25519Key::from_seed(&[5; 32]);
    let mut one = [0; 32];
    one[0] = 1;
    for (peer, want) in [
        (&[9; 31][..], Error::Length),
        (&[9; 33], Error::Length),
        (&[], Error::Length),
        (&[0; 32], Error::NonContributory),
        (&one, Error::NonContributory),
    ] {
        assert_eq!(key().agree(peer).unwrap_err(), want);
    }
}

// ---- Secrets ----------------------------------------------------------

/// The secret types clear themselves on drop, and print none of their
/// octets.
#[test]
fn secrets() {
    fn zod<T: zeroize::ZeroizeOnDrop>() {}
    zod::<AesSivCmac256Key>();
    zod::<AesSivCmac512Key>();
    zod::<SoleX25519Key>();
    for (printed, name) in [
        (
            format!("{:?}", AesSivCmac256Key::from_bytes(&[0x5a; 32])),
            "AesSivCmac256Key(..)",
        ),
        (
            format!("{:?}", AesSivCmac512Key::from_bytes(&[0x5a; 64])),
            "AesSivCmac512Key(..)",
        ),
        (
            format!("{:?}", SoleX25519Key::from_seed(&[0x5a; 32])),
            "SoleX25519Key(..)",
        ),
    ] {
        assert_eq!(printed, name);
    }
}
