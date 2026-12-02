// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! UUIDs (RFC 9562): the version 8 bits, the Nil and Max UUIDs, and the
//! text form an ID's authority is written in.

mod common;

use aspis_crypto::hash::sha256;
use aspis_object_id::{TextError, TextErrorKind, Uuid, text::UUID_HYPHENS};
use common::Rng;

/// RFC 9562, Appendix B.2: a version 8 UUID from SHA-256 of the DNS
/// namespace UUID and the name "www.example.com", with the version and
/// variant bits set over the hash's first 16 octets. That is exactly
/// `Uuid::v8_from_hash`'s cut (ADR 0070, rule 8).
#[test]
fn rfc_9562_appendix_b2() {
    let dns: Uuid = "6ba7b810-9dad-11d1-80b4-00c04fd430c8".parse().unwrap();
    let mut input = dns.octets().to_vec();
    input.extend_from_slice(b"www.example.com");
    let h = sha256(&input);
    let first: [u8; 16] = h[..16].try_into().unwrap();
    let uuid = Uuid::v8_from_hash(&first);
    assert_eq!(uuid.to_string(), "5c146b14-3c52-8afd-938a-375d0df1fbf6");
    assert!(uuid.is_v8());
    assert_eq!(uuid.version(), 8);
}

#[test]
fn nil_and_max() {
    assert_eq!(
        Uuid::NIL.to_string(),
        "00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(
        Uuid::MAX.to_string(),
        "ffffffff-ffff-ffff-ffff-ffffffffffff"
    );
    // Neither is version 8, so no derivation gives either (ADR 0070,
    // rule 4).
    assert!(!Uuid::NIL.is_v8());
    assert!(!Uuid::MAX.is_v8());
    assert_eq!(
        format!("{:?}", Uuid::MAX),
        "Uuid(ffffffff-ffff-ffff-ffff-ffffffffffff)"
    );
}

#[test]
fn v8_from_hash_sets_only_the_version_and_variant() {
    let mut rng = Rng(0x7638);
    for _ in 0..10_000 {
        let h: [u8; 16] = rng.octets();
        let u = Uuid::v8_from_hash(&h);
        assert!(u.is_v8());
        assert_ne!(u, Uuid::MAX);
        assert_ne!(u, Uuid::NIL);
        let o = u.octets();
        for i in 0..16 {
            let keep = match i {
                6 => 0x0f,
                8 => 0x3f,
                _ => 0xff,
            };
            assert_eq!(o[i] & keep, h[i] & keep, "octet {i}");
        }
    }
}

/// RFC 9562, section 4.1 (Table 1): of the variants 0b0xxx (NCS), 0b10xx
/// (RFC 9562), 0b110x (Microsoft) and 0b111x (reserved), only 0b10 is an
/// RFC 9562 UUID. Every octet 8 is tried, with every version, so a
/// variant or version mask that is too loose fails here.
#[test]
fn only_variant_10_and_version_8_are_v8() {
    let base: Uuid = "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90".parse().unwrap();
    assert!(base.is_v8());
    for b in 0..=u8::MAX {
        let mut o = base.octets();
        o[8] = b;
        let u = Uuid::from_octets(o);
        let rfc = b >> 6 == 0b10;
        assert_eq!(u.is_rfc9562_variant(), rfc, "octet 8 {b:#04x}");
        assert_eq!(u.is_v8(), rfc, "octet 8 {b:#04x}");
    }
    for v in 0..16u8 {
        let mut o = base.octets();
        o[6] = v << 4 | (o[6] & 0x0f);
        let u = Uuid::from_octets(o);
        assert_eq!(u.version(), v);
        assert!(u.is_rfc9562_variant());
        assert_eq!(u.is_v8(), v == 8, "version {v}");
    }
    // Version 8 with variant 110 (Microsoft), and with variant 0 (NCS).
    for text in [
        "5c146b14-3c52-8afd-d38a-375d0df1fbf6",
        "5c146b14-3c52-8afd-538a-375d0df1fbf6",
    ] {
        let u: Uuid = text.parse().unwrap();
        assert_eq!(u.version(), 8);
        assert!(!u.is_v8(), "{text}");
    }
}

#[test]
fn text_round_trips() {
    let mut rng = Rng(0x7575_6964);
    for _ in 0..10_000 {
        let u = Uuid::from_octets(rng.octets());
        let t = u.to_text();
        assert_eq!(Uuid::parse_text(&t), Ok(u));
        assert_eq!(u.to_string().as_bytes(), t);
        assert_eq!(u.to_string().parse::<Uuid>(), Ok(u));
    }
}

#[test]
fn text_refusals() {
    let valid = b"5c146b14-3c52-8afd-938a-375d0df1fbf6";
    for len in 0..80 {
        if len == Uuid::TEXT_LEN {
            continue;
        }
        let input: Vec<u8> = (0..len)
            .map(|i| valid.get(i).copied().unwrap_or(b'0'))
            .collect();
        assert_eq!(
            Uuid::parse_text(&input),
            Err(TextError {
                at: len.min(Uuid::TEXT_LEN),
                kind: TextErrorKind::Length
            })
        );
    }
    for at in 0..Uuid::TEXT_LEN {
        for c in 0..=255u8 {
            let mut input = valid.to_vec();
            input[at] = c;
            let want = if UUID_HYPHENS.contains(&at) {
                (c != b'-').then_some(TextErrorKind::MissingHyphen)
            } else {
                match c {
                    b'0'..=b'9' | b'a'..=b'f' => None,
                    b'A'..=b'F' => Some(TextErrorKind::Uppercase),
                    _ => Some(TextErrorKind::NotHexDigit),
                }
            };
            match want {
                None => assert!(Uuid::parse_text(&input).is_ok()),
                Some(kind) => assert_eq!(Uuid::parse_text(&input), Err(TextError { at, kind })),
            }
        }
    }
    // RFC 9562 reads uppercase, braces and URNs; ASPIS takes one spelling.
    for other in [
        &b"5C146B14-3C52-8AFD-938A-375D0DF1FBF6"[..],
        b"{5c146b14-3c52-8afd-938a-375d0df1fbf6}",
        b"urn:uuid:5c146b14-3c52-8afd-938a-375d0df1fbf6",
        b"5c146b143c528afd938a375d0df1fbf6",
    ] {
        assert!(Uuid::parse_text(other).is_err());
    }
}
