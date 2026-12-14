// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The word codec of the `[kernel]` conformance corpus's generated
//! bindings (`idl_fixtures::conformance`; `crates/idl/tests/data/kernel/
//! ok/`): for each fixture, its plain values round-trip through
//! `idl_rt::kernel`'s word layout at the sizes `idl::kernel::max_octets`
//! gives them, its `buffer` module's codecs encode a request's value with
//! its count or length word and decode a reply's without, every value at
//! its bound fits the 928 octets of the IPC buffer's room, and one past
//! its bound is refused, never truncated (ADR 0059, rule 5; ADR 0068, rule
//! 2; kernel specification K28).

use core::fmt::Debug;

use idl_fixtures::conformance::org::example::kc::{
    buffers::v1 as buffers, errors::v1 as errors, minors, regions::v1 as regions,
    streams::v1 as streams, types::v1 as types, words::v1 as words,
};
use idl_rt::kernel::{
    Bounded, Bytes, Malformed, Overflow, Slot, Text, WORD, Words, buffer::ROOM, decode, encode,
    from_word, word,
};

/// Encodes `v` into the buffer's room, checks it takes `octets`, and that
/// it decodes back to itself; and that one octet short of it is refused.
#[track_caller]
fn round<T: Words + PartialEq + Debug>(v: &T, octets: usize) {
    let mut area = [0u8; ROOM];
    let n = encode(v, &mut area).expect("fits the buffer's room");
    assert_eq!(n, octets, "{v:?}");
    assert_eq!(n % WORD, 0);
    assert_eq!(decode::<T>(&area[..n]).as_ref(), Ok(v));
    if n > 0 {
        assert_eq!(decode::<T>(&area[..n - 1]), Err(Malformed));
    }
}

/// The little-endian octets of words, as the kernel writes them.
fn octets(ws: &[u64]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn words_one_word_values_round_trip_through_registers() {
    use words::{plain, types};
    for v in [types::E8(0), types::E8(255)] {
        assert_eq!(from_word::<types::E8>(word(&v)), Ok(v));
    }
    assert_eq!(word(&types::E16(0xffff)), 0xffff);
    assert_eq!(from_word::<types::E16>(0x1_0000), Err(Malformed));
    assert_eq!(word(&types::E32(7)), 7);
    assert_eq!(
        word(&types::Fw(0x8000_0000_0000_0001)),
        0x8000_0000_0000_0001
    );
    assert_eq!(from_word::<types::F8>(0x100), Err(Malformed));
    assert_eq!(from_word::<types::Sized>(1), Ok(types::Sized(1)));
    // Signed values sign-extend, and a word past the width is refused.
    assert_eq!(word(&-1i8), u64::MAX);
    assert_eq!(from_word::<i8>(u64::MAX), Ok(-1));
    assert_eq!(from_word::<i8>(0x80), Err(Malformed));
    assert_eq!(from_word::<bool>(2), Err(Malformed));
    // An optional slot is 0 for none.
    assert_eq!(word(&None::<Slot<0x0103>>), 0);
    assert_eq!(from_word::<Option<Slot<0x0104>>>(9), Ok(Some(Slot(9))));
    // The flattened struct of eight words, with keyword names, is eight
    // words in declaration order in the buffer layout too.
    let t = plain::Type {
        r#fn: 0xff,
        r#loop: i64::MIN,
        r#match: true,
        r#ref: types::E16(2),
        r#move: types::Fw(u64::MAX),
        r#dyn: u32::MAX,
        r#use: Slot(0x40),
        r#where: Some(Slot(0x41)),
    };
    round(&t, 8 * WORD);
    let mut area = [0u8; 64];
    encode(&t, &mut area).unwrap();
    assert_eq!(
        area.to_vec(),
        octets(&[
            0xff,
            i64::MIN as u64,
            1,
            2,
            u64::MAX,
            u64::from(u32::MAX),
            0x40,
            0x41
        ])
    );
    round(&plain::Result { ok: 3 }, WORD);
    round(&plain::Nothing {}, 0);
    round(&plain::Calls { calls: 1 }, WORD);
    round(
        &plain::Results {
            results: types::E8(9),
        },
        WORD,
    );
    // Defaults are the zero words.
    assert_eq!(plain::Type::default().r#where, None);
}

#[test]
fn buffers_requests_carry_their_count_and_replies_take_it_from_a_word() {
    use buffers::{buffer as b, plain, types};
    let mut area = [0u8; ROOM];
    // A sequence at its named bound fills the room exactly: a count word
    // and 115 words.
    let full: Vec<u64> = (0..115).collect();
    assert_eq!(b::encode_seq_in(&full, &mut area), Ok(ROOM));
    assert_eq!(
        decode::<Bounded<u64, 115>>(&area).unwrap().as_slice(),
        &full[..]
    );
    let over: Vec<u64> = (0..116).collect();
    assert_eq!(b::encode_seq_in(&over, &mut area), Err(Overflow));
    // The reply has no count word: the count is a result word.
    let words = octets(&full);
    assert_eq!(
        b::decode_seq_out(&words, 115).unwrap().as_slice(),
        &full[..]
    );
    assert_eq!(b::decode_seq_out(&words, 116), Err(Malformed));
    assert_eq!(b::decode_seq_out(&words[..8 * 114], 115), Err(Malformed));
    // Bytes and a string at their bound fill it too.
    let long = [0xa5u8; 920];
    assert_eq!(b::encode_bytes_in(&long, &mut area), Ok(ROOM));
    assert_eq!(decode::<Bytes<920>>(&area).unwrap().as_slice(), &long[..]);
    assert_eq!(b::encode_bytes_in(&[0; 921], &mut area), Err(Overflow));
    assert_eq!(
        b::decode_bytes_out(&long, 920).unwrap().as_slice(),
        &long[..]
    );
    assert_eq!(b::decode_bytes_out(&long, 921), Err(Malformed));
    let text = "é".repeat(460);
    assert_eq!(b::encode_text_in(&text, &mut area), Ok(ROOM));
    assert_eq!(decode::<Text<920>>(&area).unwrap().as_str(), text);
    assert_eq!(
        b::encode_text_in(&"x".repeat(921), &mut area),
        Err(Overflow)
    );
    assert_eq!(
        b::decode_text_out(text.as_bytes(), 920).unwrap().as_str(),
        text
    );
    // Not UTF-8, and a length cutting a character.
    assert_eq!(b::decode_text_out(&[0xff, 0xfe], 2), Err(Malformed));
    assert_eq!(b::decode_text_out(text.as_bytes(), 1), Err(Malformed));
    // The octets are padded with zeros to a word, as the kernel writes
    // them: a nonzero padding octet, or padding past the input, is
    // refused.
    assert_eq!(
        b::decode_bytes_out(b"abc\0\0\0\0\0", 3).unwrap().as_slice(),
        b"abc"
    );
    assert_eq!(b::decode_bytes_out(b"abc\0\0\0\0\x01", 3), Err(Malformed));
    assert_eq!(b::decode_bytes_out(b"abc", 3), Err(Malformed));
    assert_eq!(
        b::decode_text_out(b"ab\0\0\0\0\0\0", 2).unwrap().as_str(),
        "ab"
    );
    assert_eq!(b::decode_text_out(b"ab\0\0 \0\0\0", 2), Err(Malformed));
    // Arrays at and past 32 elements: their elements, with no count.
    let a32: [u64; 32] = core::array::from_fn(|i| i as u64);
    assert_eq!(b::encode_short_in(&a32, &mut area), Ok(32 * WORD));
    assert_eq!(decode::<[u64; 32]>(&area), Ok(a32));
    let a116: [u8; 116] = core::array::from_fn(|i| i as u8);
    assert_eq!(b::encode_long_in(&a116, &mut area), Ok(ROOM));
    let a40: [u64; 40] = core::array::from_fn(|i| u64::MAX - i as u64);
    assert_eq!(b::decode_long_in(&octets(&a40)), Ok(a40));
    let a100: Vec<u64> = (0..100).collect();
    assert_eq!(
        b::decode_long_out(&octets(&a100)).unwrap().to_vec(),
        (0..100u32).collect::<Vec<_>>()
    );
    // A word past an element's width is refused.
    let mut bad = a100.clone();
    bad[99] = 1 << 32;
    assert_eq!(b::decode_long_out(&octets(&bad)), Err(Malformed));
    // Structs too large to flatten.
    let nine = plain::Nine {
        a: u8::MAX,
        b: u16::MAX,
        c: u32::MAX,
        d: u64::MAX,
        e: i8::MIN,
        f: i16::MIN,
        g: i32::MIN,
        h: i64::MIN,
        i: true,
    };
    round(&nine, 9 * WORD);
    assert_eq!(b::encode_nine(&nine, &mut area), Ok(9 * WORD));
    assert_eq!(b::decode_nine(&area), Ok(nine));
    let pair = plain::Pair {
        r#type: 5,
        r#loop: -5,
    };
    let mixed = plain::Mixed {
        r#fn: types::Level(2),
        r#match: types::Bits(0x8000_0001),
        r#ref: Slot(0x10),
        r#move: None,
        r#type: Text::new("twelve chars").unwrap(),
        r#loop: Bytes::from_slice(&[1; 9]).unwrap(),
        r#mod: Bounded::from_slice(&[pair; 3]).unwrap(),
        r#impl: [1, 2, 3],
        r#struct: pair,
        r#enum: Bounded::from_slice(&[Text::new("abcd").unwrap(), Text::new("").unwrap()]).unwrap(),
        r#trait: Bounded::from_slice(&[Bounded::from_slice(&[1, 2, 3]).unwrap()]).unwrap(),
        r#where: [Bounded::from_slice(&[-1, 1]).unwrap(), Bounded::new()],
    };
    // 4 words, the text (8 + 16), the bytes (8 + 16), the pairs (8 + 48),
    // the array (24), a pair (16), the strings (8 + 16 + 8), the octet
    // sequence (8 + 32) and the array of sequences (24 + 8).
    round(&mixed, 32 + 24 + 24 + 56 + 24 + 16 + 32 + 40 + 32);
    // Its largest value takes what `idl::kernel::max_octets` gives it, the
    // strings' (8 + 2 * 16), the octet sequences' (8 + 2 * 32) and the
    // array of sequences' (2 * 24) at their most.
    let most = plain::Mixed {
        r#type: Text::new("twelve chars").unwrap(),
        r#loop: Bytes::from_slice(&[0; 9]).unwrap(),
        r#mod: Bounded::from_slice(&[pair; 3]).unwrap(),
        r#enum: Bounded::from_slice(&[Text::new("abcd").unwrap(); 2]).unwrap(),
        r#trait: Bounded::from_slice(&[Bounded::from_slice(&[1, 2, 3]).unwrap(); 2]).unwrap(),
        r#where: [Bounded::from_slice(&[1, 2]).unwrap(); 2],
        ..mixed
    };
    round(&most, 32 + 24 + 24 + 56 + 24 + 16 + 40 + 72 + 48);
    // A long array's Default is written out, and its struct round-trips.
    let long = plain::Long {
        a: core::array::from_fn(|i| i as u64),
        b: [7; 33],
        c: 1,
    };
    assert_eq!(plain::Long::default().a, [0; 34]);
    round(&long, (34 + 33 + 1) * WORD);
    let outer = plain::Outer { x: [long] };
    assert_eq!(plain::Outer::default().x[0].b, [0; 33]);
    round(&outer, (34 + 33 + 1) * WORD);
    assert_eq!(b::encode_outer_in(&outer, &mut area), Ok(68 * WORD));
    assert_eq!(b::decode_outer(&area), Ok(outer));
    // Sequences of each element kind, a request's with its count.
    assert_eq!(b::encode_seq_pairs(&[pair; 4], &mut area), Ok(WORD + 64));
    assert_eq!(b::encode_seq_pairs(&[pair; 5], &mut area), Err(Overflow));
    let nines = octets(&[1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let got = b::decode_seq_pairs(&nines, 2).unwrap();
    assert_eq!(got.len(), 2);
    assert!(got.as_slice()[0].i);
    assert_eq!(got.as_slice()[1], plain::Nine::default());
    let texts = [Text::new("12345678").unwrap(), Text::new("").unwrap()];
    assert_eq!(b::encode_seq_text(&texts, &mut area), Ok(8 + 16 + 8));
    assert_eq!(
        decode::<Bounded<Text<8>, 4>>(&area).unwrap().as_slice(),
        &texts[..]
    );
    let seqs = [Bounded::from_slice(&[1u16, 2, 3]).unwrap(); 3];
    assert_eq!(b::encode_seq_seq(&seqs, &mut area), Ok(8 + 3 * 32));
    assert_eq!(b::encode_seq_enum(&[types::Level(1)], &mut area), Ok(16));
    assert_eq!(
        b::decode_seq_enum(&octets(&[0x8000_0000]), 1)
            .unwrap()
            .as_slice(),
        &[types::Bits(0x8000_0000)]
    );
    assert_eq!(b::encode_seq_long(&[long], &mut area), Ok(8 + 68 * WORD));
    assert_eq!(b::encode_seq_bool(&[true; 8], &mut area), Ok(9 * WORD));
    assert_eq!(
        b::decode_seq_bool(&octets(&[u64::MAX]), 1)
            .unwrap()
            .as_slice(),
        &[-1]
    );
    // Aliases of each shape.
    assert_eq!(b::encode_aliases(&[1, 2, 3, 4], &mut area), Ok(5 * WORD));
    assert_eq!(
        b::decode_aliases(b"alias\0\0\0", 5).unwrap().as_str(),
        "alias"
    );
    assert_eq!(b::encode_alias_blob(&[9; 20], &mut area), Ok(8 + 24));
    assert_eq!(
        b::decode_alias_blob(&[0; 18 * WORD]),
        Ok([plain::Nine::default(); 2])
    );
    assert_eq!(b::encode_alias_many(&[nine; 2], &mut area), Ok(18 * WORD));
    assert_eq!(b::encode_alias_wide(&[3; 33], &mut area), Ok(33 * WORD));
    assert_eq!(b::decode_alias_wide(&octets(&[3; 33])), Ok([3; 33]));
    assert_eq!(b::encode_both(&[pair; 2], &mut area), Ok(8 + 32));
    assert_eq!(b::encode_static("8 octets", &mut area), Ok(16));
    assert_eq!(b::encode_static("9 octets!", &mut area), Err(Overflow));
}

#[test]
fn regions_have_k28s_plain_types() {
    use regions::plain;
    // The glue moves these into and out of aspis-rt's fixed types; here
    // only their shapes and defaults, which the checker ties to K28's.
    let m = plain::Message {
        label: 1,
        data: Bytes::<960>::from_slice(&[0; 960]).unwrap(),
        caps: Bounded::<u64, 3>::from_slice(&[1, 2, 3]).unwrap(),
    };
    assert_eq!(m.data.len(), 960);
    let d = plain::Delivery::default();
    let _: (u64, Bytes<960>, u8, u8, Bounded<u64, 3>, bool, u64) = (
        d.label,
        d.data,
        d.transferred,
        d.unwrapped,
        d.badges,
        d.advance,
        d.badge,
    );
    let s = plain::SlotName {
        cnode: 1,
        index: 2,
        depth: 64,
    };
    round(&s, 3 * WORD);
}

#[test]
fn stream_items_round_trip_and_their_prefixes_end_where_the_octets_start() {
    use streams::{buffer as b, plain, types};
    assert_eq!(b::BARE_ITEM_MAX, 8 + 2000);
    assert_eq!(b::TYPE_ITEM_MAX, 5 * WORD + 8 + 4048);
    assert_eq!(b::TYPE_ITEM_MAX, 4096);
    assert_eq!(b::FULL_ITEM_MAX, 8 + 904 + 8 + 64);
    assert_eq!(
        b::NESTED_ITEM_MAX,
        (8 + 32) + 40 * WORD + (8 + 8) + (8 + 104)
    );
    let mut whole = vec![0u8; b::TYPE_ITEM_MAX];
    let item = plain::TypeItem {
        r#type: 1,
        r#match: types::Level(1),
        r#loop: true,
        r#mod: -2,
        r#ref: 3,
        data: Bytes::from_slice(&[0x5a; 4048]).unwrap(),
    };
    assert_eq!(encode(&item, &mut whole), Ok(b::TYPE_ITEM_MAX));
    assert_eq!(b::decode_type_item(&whole), Ok(item));
    // A piece: the other fields and the length word, then octets.
    assert_eq!(b::type_item_prefix(&whole[..ROOM]), Ok(6 * WORD));
    assert_eq!(b::type_item_prefix(&whole[..6 * WORD - 1]), Err(Malformed));
    let bare = plain::Bare {
        text: Text::new(&"t".repeat(2000)).unwrap(),
    };
    let mut whole = vec![0u8; b::BARE_ITEM_MAX];
    assert_eq!(encode(&bare, &mut whole), Ok(b::BARE_ITEM_MAX));
    assert_eq!(b::decode_bare_item(&whole), Ok(bare));
    assert_eq!(b::bare_item_prefix(&whole[..ROOM]), Ok(WORD));
    // At the prefix limit, a piece holds one word of octets.
    let full = plain::Full {
        a: Bytes::from_slice(&[1; 904]).unwrap(),
        t: Text::new(&"f".repeat(64)).unwrap(),
    };
    let mut whole = vec![0u8; b::FULL_ITEM_MAX];
    assert_eq!(encode(&full, &mut whole), Ok(b::FULL_ITEM_MAX));
    assert_eq!(b::full_item_prefix(&whole[..ROOM]), Ok(ROOM - WORD));
    assert_eq!(b::decode_full_item(&whole), Ok(full));
    let nested = plain::Nested {
        a: Bounded::from_slice(&[1, 2, 3, 4]).unwrap(),
        b: [2; 40],
        c: Text::new("eight ch").unwrap(),
        t: Bytes::from_slice(&[3; 100]).unwrap(),
    };
    let mut whole = vec![0u8; b::NESTED_ITEM_MAX];
    assert_eq!(encode(&nested, &mut whole), Ok(b::NESTED_ITEM_MAX));
    assert_eq!(b::decode_nested_item(&whole), Ok(nested));
    assert_eq!(b::nested_item_prefix(&whole), Ok(b::NESTED_ITEM_MAX - 104));
}

#[test]
fn errors_and_types_build_their_values() {
    use errors::{buffer as b, types as t};
    assert_eq!(
        b::decode_list(&octets(&[5, 6]), 2).unwrap().as_slice(),
        &[5, 6]
    );
    assert_eq!(from_word::<t::Level>(1), Ok(t::Level(1)));
    assert_eq!(from_word::<t::Bits>(1), Ok(t::Bits(1)));
    let p = types::plain::Pair {
        a: 1,
        b: Bounded::from_slice(&[Text::new("sixteen octets!!").unwrap(); 4]).unwrap(),
    };
    round(&p, WORD + WORD + 4 * (WORD + 16));
}

#[test]
fn minors_project_with_their_codecs() {
    use minors::{v1, v1_0, v1_1};
    // 1.1 adds `second` and its struct, which flattens into words in its
    // request and is a sequence's element in its reply; 1.2 adds
    // `fourth`'s request.
    let pair = v1_1::plain::Pair {
        a: 1,
        b: v1_1::types::Level(1),
    };
    round(&pair, 2 * WORD);
    let mut area = [0u8; ROOM];
    assert_eq!(
        v1_1::buffer::decode_second(&octets(&[1, 1]), 1)
            .unwrap()
            .as_slice(),
        &[pair]
    );
    assert_eq!(
        v1::buffer::decode_second(&octets(&[1, 1]), 1)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(v1::buffer::encode_fourth(&[1; 64], &mut area), Ok(72));
    assert_eq!(v1_0::methods::first::NUMBER, 1);
    assert_eq!(v1::methods::fourth::NUMBER, 4);
}

/// Each fixture's word codec fuzz entry (`fuzz::words`) holds to its
/// oracle: the decoders are strict, so a value an arm accepts re-encodes
/// to exactly the octets it was decoded from. Each arm accepts its seed,
/// and every one-octet corruption of the seed is decoded or refused with
/// the oracle holding. A counted string's or bytes' padding is checked.
#[test]
fn every_word_arm_holds_to_its_oracle() {
    type Entry = fn(&[u8]) -> Option<bool>;
    type Seed = fn(usize, &mut [u8]) -> Option<usize>;
    let modules: [(&[&str], Entry, Seed); 6] = [
        (
            buffers::fuzz::WORD_ARMS,
            buffers::fuzz::words,
            buffers::fuzz::words_seed,
        ),
        (
            errors::fuzz::WORD_ARMS,
            errors::fuzz::words,
            errors::fuzz::words_seed,
        ),
        (
            regions::fuzz::WORD_ARMS,
            regions::fuzz::words,
            regions::fuzz::words_seed,
        ),
        (
            streams::fuzz::WORD_ARMS,
            streams::fuzz::words,
            streams::fuzz::words_seed,
        ),
        (
            types::fuzz::WORD_ARMS,
            types::fuzz::words,
            types::fuzz::words_seed,
        ),
        (
            words::fuzz::WORD_ARMS,
            words::fuzz::words,
            words::fuzz::words_seed,
        ),
    ];
    let mut out = vec![0u8; 1 + (1 << 14)];
    let mut seeded = 0;
    for (arms, entry, seed) in modules {
        for (arm, name) in arms.iter().enumerate() {
            let Some(n) = seed(arm, &mut out) else {
                continue;
            };
            seeded += 1;
            let s = out[..n].to_vec();
            assert_eq!(entry(&s), Some(true), "{name}");
            for i in 1..s.len() {
                for x in [0x01u8, 0x80, 0xff] {
                    let mut m = s.clone();
                    m[i] ^= x;
                    let _ = entry(&m);
                }
            }
        }
    }
    assert!(seeded > 40, "{seeded}");
    // A counted string's and bytes' octets, padded with zeros to a word.
    for name in [
        "super::buffer::decode_bytes_out",
        "super::buffer::decode_text_out",
    ] {
        let arm = buffers::fuzz::WORD_ARMS
            .iter()
            .position(|a| *a == name)
            .unwrap();
        let mut input = vec![arm as u8];
        input.extend(3u64.to_le_bytes());
        input.extend(b"abc\0\0\0\0\0");
        assert_eq!(buffers::fuzz::words(&input), Some(true), "{name}");
        for at in 12..17 {
            let mut bad = input.clone();
            bad[at] = 1;
            assert_eq!(buffers::fuzz::words(&bad), Some(false), "{name} {at}");
        }
    }
}
