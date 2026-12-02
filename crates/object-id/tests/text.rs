// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The text form (ADR 0070, rule 2): one text per value, order kept, and
//! every refusal named at the first octet at fault.

mod common;

use std::cmp::Ordering;

use aspis_object_id::{
    Class, ObjectId, Random, TextError, TextErrorKind, Uuid, text::ID_HYPHENS, well_known,
};
use common::Rng;

const RPC_TEXT: &str = "ffffffff-ffff-ffff-ffff-ffffffffffff-0000000000000001-01-0006-0000000000";

fn text(id: &ObjectId) -> String {
    String::from_utf8(id.to_text().to_vec()).unwrap()
}

/// What the parser must say about `c` at offset `at` of an otherwise
/// valid text.
fn expected(at: usize, c: u8) -> Option<TextErrorKind> {
    if ID_HYPHENS.contains(&at) {
        (c != b'-').then_some(TextErrorKind::MissingHyphen)
    } else {
        match c {
            b'0'..=b'9' | b'a'..=b'f' => None,
            b'A'..=b'F' => Some(TextErrorKind::Uppercase),
            _ => Some(TextErrorKind::NotHexDigit),
        }
    }
}

#[test]
fn known_answers() {
    // ADR 0070, rule 2's example.
    assert_eq!(text(&well_known::rpc()), RPC_TEXT);
    assert_eq!(
        text(&ObjectId::from_octets([0; 32])),
        "00000000-0000-0000-0000-000000000000-0000000000000000-00-0000-0000000000"
    );
    assert_eq!(
        text(&ObjectId::from_octets([0xff; 32])),
        "ffffffff-ffff-ffff-ffff-ffffffffffff-ffffffffffffffff-ff-ffff-ffffffffff"
    );
    // A node object under a version 8 authority: each field in its place.
    let auth: Uuid = "34f23246-5b0d-8c23-8276-172c1e4d02b9".parse().unwrap();
    let node = well_known::node_object(auth).unwrap();
    assert_eq!(
        text(&node),
        "34f23246-5b0d-8c23-8276-172c1e4d02b9-000000000000f000-01-0001-0000000000"
    );
    // Every octet in order, so each field's place shows.
    let counting: [u8; 32] = core::array::from_fn(|i| i as u8);
    assert_eq!(
        text(&ObjectId::from_octets(counting)),
        "00010203-0405-0607-0809-0a0b0c0d0e0f-1011121314151617-18-191a-1b1c1d1e1f"
    );
}

#[test]
fn fields_read_back() {
    let auth = Uuid::from_octets(*b"0123456789abcdef");
    let random = Random::from_octets([1, 2, 3, 4, 5]);
    let id = ObjectId::from_parts(auth, 0x0102_0304_0506_0708, 9, Class(0x0a0b), random);
    assert_eq!(id.authority(), auth);
    assert_eq!(id.sequence(), 0x0102_0304_0506_0708);
    assert_eq!(id.version(), 9);
    assert_eq!(id.class(), Class(0x0a0b));
    assert_eq!(id.random(), random);
    assert!(!id.is_well_known());
    let parsed = ObjectId::parse_text(&id.to_text()).unwrap();
    assert_eq!(parsed, id);
    assert_eq!(parsed.authority().to_text()[..], id.to_text()[..36]);
}

#[test]
fn every_value_has_one_text() {
    let mut rng = Rng(0x7465_7874);
    for _ in 0..10_000 {
        let id = rng.id();
        let t = id.to_text();
        assert_eq!(ObjectId::parse_text(&t), Ok(id), "{}", text(&id));
        // Display and FromStr agree with the arrays.
        let s = id.to_string();
        assert_eq!(s.as_bytes(), t);
        assert_eq!(s.parse::<ObjectId>(), Ok(id));
        assert_eq!(format!("{id:?}"), format!("ObjectId({s})"));
    }
}

#[test]
fn every_text_has_one_value() {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut rng = Rng(0x6f6e_6576);
    for _ in 0..10_000 {
        let t: Vec<u8> = (0..ObjectId::TEXT_LEN)
            .map(|i| {
                if ID_HYPHENS.contains(&i) {
                    b'-'
                } else {
                    DIGITS[rng.below(16) as usize]
                }
            })
            .collect();
        let id = ObjectId::parse_text(&t).unwrap();
        assert_eq!(id.to_text()[..], t[..]);
    }
}

#[test]
fn text_order_is_binary_order() {
    let mut rng = Rng(0x6f72_6465);
    let check = |a: ObjectId, b: ObjectId| {
        assert_eq!(
            a.cmp(&b),
            a.to_text().cmp(&b.to_text()),
            "{} {}",
            text(&a),
            text(&b)
        );
        assert_eq!(a.octets().cmp(&b.octets()), a.cmp(&b));
    };
    for _ in 0..10_000 {
        let a = rng.id();
        let b = rng.id();
        check(a, b);
        // The same ID with one octet changed: the first, the last, or any.
        for at in [0, 31, rng.below(32) as usize] {
            let mut o = a.octets();
            o[at] = rng.next() as u8;
            check(a, ObjectId::from_octets(o));
        }
    }
    // Around the digit boundaries, where '9' and 'a' meet.
    for (x, y) in [
        (0x09, 0x0a),
        (0x9f, 0xa0),
        (0x99, 0xa9),
        (0x0f, 0x10),
        (0x00, 0xff),
    ] {
        for at in 0..32 {
            let mut lo = [0x5a; 32];
            let mut hi = [0x5a; 32];
            lo[at] = x;
            hi[at] = y;
            let (lo, hi) = (ObjectId::from_octets(lo), ObjectId::from_octets(hi));
            assert_eq!(lo.cmp(&hi), Ordering::Less);
            check(lo, hi);
        }
    }
}

#[test]
fn every_other_length_is_refused() {
    let valid = RPC_TEXT.as_bytes();
    for len in 0..200 {
        if len == ObjectId::TEXT_LEN {
            continue;
        }
        // A valid prefix, padded with digits where it is longer.
        let input: Vec<u8> = (0..len)
            .map(|i| valid.get(i).copied().unwrap_or(b'0'))
            .collect();
        let err = ObjectId::parse_text(&input).unwrap_err();
        assert_eq!(
            err,
            TextError {
                at: len.min(ObjectId::TEXT_LEN),
                kind: TextErrorKind::Length
            },
            "length {len}"
        );
        assert!(err.at <= input.len());
    }
}

#[test]
fn every_octet_at_every_place_is_judged() {
    for at in 0..ObjectId::TEXT_LEN {
        for c in 0..=255u8 {
            let mut input = RPC_TEXT.as_bytes().to_vec();
            input[at] = c;
            let got = ObjectId::parse_text(&input);
            match expected(at, c) {
                None => assert!(got.is_ok(), "{at} {c:#04x}"),
                Some(kind) => assert_eq!(got, Err(TextError { at, kind }), "{at} {c:#04x}"),
            }
        }
    }
}

#[test]
fn the_first_fault_is_reported() {
    let mut rng = Rng(0x6669_7273);
    for _ in 0..10_000 {
        let mut input = RPC_TEXT.as_bytes().to_vec();
        let faults = 1 + rng.below(4);
        for _ in 0..faults {
            let at = rng.below(ObjectId::TEXT_LEN as u64) as usize;
            input[at] = rng.next() as u8;
        }
        let first = (0..ObjectId::TEXT_LEN).find_map(|i| expected(i, input[i]).map(|k| (i, k)));
        match first {
            None => assert!(ObjectId::parse_text(&input).is_ok()),
            Some((at, kind)) => {
                assert_eq!(ObjectId::parse_text(&input), Err(TextError { at, kind }));
            }
        }
    }
}

#[test]
fn errors_print_their_offset() {
    let err = ObjectId::parse_text(b"FFFF").unwrap_err();
    assert_eq!(err.to_string(), "offset 4: the wrong length");
    let mut upper = RPC_TEXT.as_bytes().to_vec();
    upper[3] = b'F';
    let err = ObjectId::parse_text(&upper).unwrap_err();
    assert_eq!(err.to_string(), "offset 3: an uppercase hex digit");
}

#[test]
fn display_honors_width_and_alignment() {
    let id = well_known::rpc();
    assert_eq!(format!("{id:>74}"), format!("  {RPC_TEXT}"));
    assert_eq!(format!("{id:-<73}"), format!("{RPC_TEXT}-"));
    let uuid = id.authority();
    assert_eq!(format!("[{uuid:^38}]"), format!("[ {uuid} ]"));
    // A width below the text's length never truncates it.
    assert_eq!(format!("{id:10}"), RPC_TEXT);
}
