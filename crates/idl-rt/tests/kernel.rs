// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The word codec of `[kernel]` interfaces' buffer-borne values
//! (`idl_rt::kernel`; kernel specification, "The private ABI"): the layout each kind of value
//! takes, round trips, and the refusals a decoder of what the kernel wrote
//! must make without panicking (ADR 0068, rule 2).

use idl_rt::kernel::{
    Bounded, Bytes, Malformed, Overflow, Reader, Slot, Text, WORD, Words, decode, encode,
};

/// The little-endian words of `v`'s encoding.
fn words<T: Words>(v: &T) -> Vec<u64> {
    let mut out = [0u8; 960];
    let n = encode(v, &mut out).unwrap();
    assert_eq!(n % WORD, 0);
    out[..n]
        .as_chunks::<WORD>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect()
}

/// Octets of `ws`, as the kernel writes them.
fn octets(ws: &[u64]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn scalars_are_one_word_each() {
    assert_eq!(words(&7u8), [7]);
    assert_eq!(words(&u64::MAX), [u64::MAX]);
    assert_eq!(words(&-1i16), [u64::MAX]);
    assert_eq!(words(&true), [1]);
    assert_eq!(words(&Slot::<0x0103>(0x42)), [0x42]);
    assert_eq!(words(&None::<Slot<0x0103>>), [0]);
    assert_eq!(words(&Some(Slot::<0x0103>(9))), [9]);
    assert_eq!(decode::<i16>(&octets(&[u64::MAX])), Ok(-1));
    assert_eq!(decode::<Option<Slot<0x0103>>>(&octets(&[0])), Ok(None));
}

#[test]
fn a_word_past_its_width_or_a_bad_bool_is_malformed() {
    assert_eq!(decode::<u8>(&octets(&[256])), Err(Malformed));
    assert_eq!(decode::<i8>(&octets(&[128])), Err(Malformed));
    assert_eq!(decode::<bool>(&octets(&[2])), Err(Malformed));
    assert_eq!(decode::<u64>(&[1, 2, 3]), Err(Malformed));
    assert_eq!(decode::<u64>(&[]), Err(Malformed));
}

#[test]
fn a_sequence_is_a_count_then_its_elements() {
    let s = Bounded::<u16, 4>::from_slice(&[1, 2, 3]).unwrap();
    assert_eq!(words(&s), [3, 1, 2, 3]);
    assert_eq!(decode::<Bounded<u16, 4>>(&octets(&[3, 1, 2, 3])), Ok(s));
    // A count past the bound, or past the input.
    assert_eq!(
        decode::<Bounded<u16, 4>>(&octets(&[5, 1, 2, 3, 4, 5])),
        Err(Malformed)
    );
    assert_eq!(
        decode::<Bounded<u16, 4>>(&octets(&[3, 1, 2])),
        Err(Malformed)
    );
    assert_eq!(
        decode::<Bounded<u16, 4>>(&octets(&[u64::MAX])),
        Err(Malformed)
    );
    assert!(Bounded::<u16, 2>::from_slice(&[1, 2, 3]).is_none());
    let mut b = Bounded::<u8, 1>::new();
    assert_eq!(b.push(1), Ok(()));
    assert_eq!(b.push(2), Err(Overflow));
}

#[test]
fn a_result_sequence_has_its_count_outside_the_buffer() {
    let input = octets(&[10, 20, 30]);
    let mut r = Reader::new(&input);
    let s = Bounded::<u64, 8>::get_counted(&mut r, 2).unwrap();
    assert_eq!(s.as_slice(), [10, 20]);
    assert_eq!(r.position(), 2 * WORD);
    let mut r = Reader::new(&input);
    assert_eq!(Bounded::<u64, 8>::get_counted(&mut r, 9), Err(Malformed));
    let mut r = Reader::new(&input);
    assert_eq!(Bounded::<u64, 8>::get_counted(&mut r, 4), Err(Malformed));
}

#[test]
fn an_array_has_no_count() {
    assert_eq!(words(&[5u64, 6, 7]), [5, 6, 7]);
    assert_eq!(decode::<[u64; 3]>(&octets(&[5, 6, 7])), Ok([5, 6, 7]));
    assert_eq!(decode::<[u64; 3]>(&octets(&[5, 6])), Err(Malformed));
}

#[test]
fn octets_are_a_length_then_padded_octets() {
    let b = Bytes::<16>::from_slice(b"abc").unwrap();
    let mut out = [0xffu8; 32];
    let n = encode(&b, &mut out).unwrap();
    assert_eq!(n, 16);
    assert_eq!(out[..8], 3u64.to_le_bytes());
    assert_eq!(&out[8..16], b"abc\0\0\0\0\0");
    assert_eq!(decode::<Bytes<16>>(&out[..n]).unwrap().as_slice(), b"abc");
    // A length past the bound, or the octets past the input.
    let mut long = octets(&[17]);
    long.extend([0; 24]);
    assert_eq!(decode::<Bytes<16>>(&long).map(|_| ()), Err(Malformed));
    let mut short = octets(&[9]);
    short.extend([0; 8]);
    assert_eq!(decode::<Bytes<16>>(&short).map(|_| ()), Err(Malformed));
    // A whole word of octets takes no padding.
    let e = Bytes::<8>::from_slice(b"12345678").unwrap();
    assert_eq!(words(&e).len(), 2);
}

#[test]
fn a_string_is_utf8() {
    let t = Text::<16>::new("héllo").unwrap();
    let mut out = [0u8; 32];
    let n = encode(&t, &mut out).unwrap();
    assert_eq!(decode::<Text<16>>(&out[..n]).unwrap().as_str(), "héllo");
    let mut bad = octets(&[2]);
    bad.extend([0xc3, 0x28, 0, 0, 0, 0, 0, 0]);
    assert_eq!(decode::<Text<16>>(&bad).map(|_| ()), Err(Malformed));
    assert!(Text::<2>::new("abc").is_none());
}

/// Bytes and a string are padded with zeros to a word, and every writer
/// zeroes the padding: a nonzero padding octet is refused, wherever the
/// value sits, so each value has one encoding.
#[test]
fn nonzero_padding_is_malformed() {
    for len in 1..8usize {
        let b = Bytes::<16>::from_slice(&b"abcdefg"[..len]).unwrap();
        let mut out = [0u8; 16];
        let n = encode(&b, &mut out).unwrap();
        assert_eq!(n, 16);
        assert_eq!(decode::<Bytes<16>>(&out).unwrap(), b);
        for at in 8 + len..16 {
            let mut x = out;
            x[at] = 0x80;
            assert_eq!(decode::<Bytes<16>>(&x), Err(Malformed), "{len} {at}");
            assert_eq!(decode::<Text<16>>(&x), Err(Malformed), "{len} {at}");
        }
    }
    // A whole word of octets has no padding to check.
    assert!(decode::<Bytes<8>>(&octets(&[8, u64::MAX])).is_ok());
    // In a sequence, the second string's padding.
    let s = Bounded::<Text<4>, 2>::from_slice(&[Text::new("a").unwrap(), Text::new("bc").unwrap()])
        .unwrap();
    let mut out = [0u8; 48];
    let n = encode(&s, &mut out).unwrap();
    assert_eq!(n, 40);
    assert_eq!(decode::<Bounded<Text<4>, 2>>(&out[..n]), Ok(s));
    out[n - 1] = 1;
    assert_eq!(decode::<Bounded<Text<4>, 2>>(&out[..n]), Err(Malformed));
    // A result's octets, whose length came back in a register.
    let mut r = Reader::new(b"xyz\0\0\0\0\0");
    assert_eq!(r.octets_counted(3, 8), Ok(&b"xyz"[..]));
    assert_eq!(r.position(), 8);
    assert_eq!(
        Reader::new(b"xyz\0\0\0\0\x07").octets_counted(3, 8),
        Err(Malformed)
    );
    assert_eq!(Reader::new(b"xyz").octets_counted(3, 8), Err(Malformed));
    assert_eq!(
        Reader::new(b"xyz\0\0\0\0\0").octets_counted(9, 8),
        Err(Malformed)
    );
    assert_eq!(Reader::new(b"").octets_counted(0, 8), Ok(&b""[..]));
}

/// What a strict decode takes, encoding gives back, octet for octet.
#[test]
fn a_decoded_value_re_encodes_to_its_octets() {
    use idl_rt::kernel::decode_span;
    let t = Text::<24>::new("a log line").unwrap();
    let mut out = [0u8; 64];
    let n = encode(&t, &mut out).unwrap();
    out[n..].fill(0xee);
    let (v, used) = decode_span::<Text<24>>(&out).unwrap();
    assert_eq!((v, used), (t, n));
    let mut again = [0u8; 64];
    assert_eq!(encode(&v, &mut again), Ok(used));
    assert_eq!(again[..used], out[..used]);
    assert_eq!(decode_span::<i8>(&octets(&[u64::MAX, 5])), Ok((-1, 8)));
    assert_eq!(decode_span::<i8>(&octets(&[0xff])), Err(Malformed));
}

#[test]
fn encoding_past_the_room_overflows() {
    let s = Bounded::<u64, 4>::from_slice(&[1, 2, 3, 4]).unwrap();
    assert_eq!(encode(&s, &mut [0u8; 39]), Err(Overflow));
    assert_eq!(encode(&s, &mut [0u8; 40]), Ok(40));
}

/// Every prefix of a good encoding, and every one-word corruption, decodes
/// or is refused without a panic.
#[test]
fn no_input_panics_the_decoder() {
    let t = Text::<24>::new("a log line").unwrap();
    let mut out = [0u8; 64];
    let n = encode(&t, &mut out).unwrap();
    for cut in 0..n {
        assert_eq!(decode::<Text<24>>(&out[..cut]).map(|_| ()), Err(Malformed));
    }
    for w in [0, 1, 7, 8, 24, 25, u64::MAX, u64::MAX / 2] {
        let mut x = out;
        x[..8].copy_from_slice(&w.to_le_bytes());
        let _ = decode::<Text<24>>(&x[..n]);
        let _ = decode::<Bounded<Text<4>, 3>>(&x[..n]);
    }
}

#[test]
fn a_one_word_value_is_its_register_word() {
    use idl_rt::kernel::{Slot, from_word, word};
    assert_eq!(word(&7u8), 7);
    assert_eq!(word(&u64::MAX), u64::MAX);
    assert_eq!(word(&true), 1);
    assert_eq!(word(&Slot::<0x0100>(0x55)), 0x55);
    assert_eq!(word::<Option<Slot<0x0100>>>(&None), 0);
    assert_eq!(from_word::<u16>(0xffff), Ok(0xffff));
    assert_eq!(from_word::<u16>(0x1_0000), Err(idl_rt::kernel::Malformed));
    assert_eq!(from_word::<bool>(2), Err(idl_rt::kernel::Malformed));
    assert_eq!(from_word::<Option<Slot<0x0100>>>(9), Ok(Some(Slot(9))));
}

#[test]
fn deadlines_map_none_to_zero_and_zero_to_one() {
    use idl_rt::kernel::deadline;
    assert_eq!(deadline(None), 0);
    assert_eq!(deadline(Some(0)), 1);
    assert_eq!(deadline(Some(5)), 5);
}

#[test]
fn the_info_word() {
    use idl_rt::kernel::{MessageInfo, buffer};
    let m = MessageInfo {
        label: MessageInfo::MAX_LABEL,
        length: 960,
        caps: 3,
        unwrapped: 0,
        advance: false,
    };
    let w = m.for_send().expect("sendable");
    assert_eq!(w, MessageInfo::MAX_LABEL << 16 | 960 | 3 << 10);
    assert_eq!(MessageInfo::received(w), Ok(m));
    for bad in [
        MessageInfo {
            label: 1 << 48,
            ..m
        },
        MessageInfo { length: 961, ..m },
        MessageInfo { caps: 4, ..m },
        MessageInfo { unwrapped: 1, ..m },
        MessageInfo { advance: true, ..m },
    ] {
        assert_eq!(bad.for_send(), None, "{bad:?}");
    }
    let r = MessageInfo::received(5 << 16 | 2 << 10 | 0b11 << 12 | 9).expect("reads");
    assert_eq!(
        (r.label, r.length, r.caps, r.unwrapped, r.advance),
        (5, 9, 2, 3, false)
    );
    let a = MessageInfo::received(MessageInfo::ADVANCE).expect("reads");
    assert_eq!(
        (a.label, a.length, a.caps, a.unwrapped, a.advance),
        (0, 0, 0, 0, true)
    );
    assert!(MessageInfo::received(1023).is_err());
    assert_eq!(buffer::ROOM, 928);
    assert_eq!(buffer::BUFFER_WORDS + buffer::ROOM, buffer::USER_DATA);
}

/// The strict reader refuses every info word the kernel never writes:
/// an unwrapped bit at or past the count transferred, and an advance with
/// any other bit set (K28).
#[test]
fn an_info_word_the_kernel_never_writes_is_malformed() {
    use idl_rt::kernel::MessageInfo;
    for caps in 0..=3u64 {
        for mask in 0..8u64 {
            let w = 7 << 16 | caps << 10 | mask << 12 | 40;
            let ok = mask >> caps == 0;
            assert_eq!(MessageInfo::received(w).is_ok(), ok, "{w:#x}");
        }
    }
    for other in [1, 960, 1 << 10, 3 << 10, 1 << 12, 4 << 12, 1 << 16, 1 << 63] {
        assert_eq!(
            MessageInfo::received(MessageInfo::ADVANCE | other),
            Err(Malformed),
            "{other:#x}"
        );
    }
    assert_eq!(MessageInfo::received(961), Err(Malformed));
}

/// K28's rule for a received info word, written from the text alone
/// (kernel specification, K28, "The info word"), as the fields
/// `(label, length, caps, unwrapped, advance)` it reads as, or `None` for a
/// word the kernel never writes.
fn k28_received(w: u64) -> Option<(u64, u16, u8, u8, bool)> {
    let field = |low: u32, width: u32| (w >> low) & ((1 << width) - 1);
    // "bits 0 to 9 the length in octets, 0 to 960; bits 10 and 11 the
    // number of capabilities, 0 to 3 (on receive, how many were
    // transferred); bits 12 to 14 the unwrapped mask ...; bit 15 set when a
    // receive reports a bound eventcount's advance ...; bits 16 to 63 a
    // 48-bit label".
    let (length, count, mask, advance, label) = (
        field(0, 10),
        field(10, 2),
        field(12, 3),
        field(15, 1),
        field(16, 48),
    );
    if advance == 1 {
        // "and then every other bit is 0: label 0, length 0 and no
        // capabilities" (and ADR 0053, rule 5).
        return (w == 1 << 15).then_some((0, 0, 0, 0, true));
    }
    // "0 to 960" (ADR 0054, rule 3).
    if length > 960 {
        return None;
    }
    // The unwrapped mask has "bits only below the count transferred": no
    // position at or past the count may be marked (ADR 0054, rule 7).
    if (count..3).any(|p| mask & 1 << p != 0) {
        return None;
    }
    Some((label, length as u16, count as u8, mask as u8, false))
}

/// `MessageInfo::received` against K28's text, exhaustively: every value of
/// the low 16 bits, under labels 0, 1 and the largest. The kernel's own
/// writers are compared in `crates/interfaces/tests/kernel.rs`.
#[test]
fn the_strict_info_reader_is_k28s_rule_for_every_low_half_word() {
    use idl_rt::kernel::MessageInfo;
    for label in [0, 1, MessageInfo::MAX_LABEL] {
        let mut taken = 0usize;
        for low in 0..1u64 << 16 {
            let w = label << 16 | low;
            let got = MessageInfo::received(w)
                .map(|m| (m.label, m.length, m.caps, m.unwrapped, m.advance))
                .ok();
            assert_eq!(got, k28_received(w), "{w:#x}");
            taken += usize::from(got.is_some());
        }
        // 961 lengths, times the 1 + 2 + 4 + 8 masks below counts 0 to 3,
        // and the advance with label 0.
        assert_eq!(taken, 961 * 15 + usize::from(label == 0), "label {label}");
    }
    // Every refusal is `Malformed`, the one error the reader has.
    assert_eq!(MessageInfo::received(1 << 15 | 1 << 16), Err(Malformed));
}
