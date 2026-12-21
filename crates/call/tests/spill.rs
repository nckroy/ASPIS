// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Spill descriptors: their form, the 16 MiB limit, and which messages may
//! have one (docs/design/call-language.md, "Spilling", "Size limits").

mod common;

use aspis_call::{
    Error, MAX_MESSAGE,
    extension::Extensions,
    header::{Answer, Body, Message},
    spill::SpillRef,
};
use common::{SPILL, blocks, encoded, request, response};
use idl_rt::wire::EncodeError;

const MAX: u64 = MAX_MESSAGE as u64;

#[test]
fn form() {
    let b = encoded(|w| SPILL.encode(w)).unwrap();
    assert_eq!(b, [0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0x23, 0x45]);
    assert_eq!(SpillRef::decode(&b), Ok(SPILL));
    for n in (0..64).filter(|&n| n != SpillRef::LEN) {
        assert_eq!(SpillRef::decode(&vec![0; n]), Err(Error::SpillDescriptor));
    }
}

#[test]
fn length_limit() {
    for (length, ok) in [(0, true), (MAX, true), (MAX + 1, false), (u64::MAX, false)] {
        let s = SpillRef { offset: 0, length };
        let mut b = vec![0; 8];
        b.extend(length.to_be_bytes());
        if ok {
            assert_eq!(SpillRef::decode(&b), Ok(s));
            assert_eq!(encoded(|w| s.encode(w)), Ok(b));
        } else {
            assert_eq!(SpillRef::decode(&b), Err(Error::TooLarge));
            assert_eq!(encoded(|w| s.encode(w)), Err(EncodeError::Bounds));
        }
    }
}

/// The limit counts the header, so each header lowers what may spill: by
/// 8 octets for a reply, 32 for a plain request, 80 with the extensions
/// here.
#[test]
fn limit_counts_the_header() {
    let blocks = blocks();
    let ext = Extensions::decode(&blocks).unwrap();
    let reply = Answer::Reply { stream: false };
    type Make<'a> = Box<dyn Fn(Body<'a>) -> Message<'a> + 'a>;
    let cases: [(u64, Make<'_>); 3] = [
        (8, Box::new(|b| Message::Response(response(reply, b)))),
        (
            32,
            Box::new(|b| Message::Request(request(Extensions::NONE, b))),
        ),
        (80, Box::new(|b| Message::Request(request(ext, b)))),
    ];
    for (header, make) in cases {
        let spill = |length| Body::Spilled(SpillRef { offset: 0, length });
        // The head alone, given the descriptor, writes the whole message,
        // and refuses what the message's encoder does.
        let head_first = |m: &Message<'_>| match m {
            Message::Request(r) => encoded(|w| r.head.encode(w, r.body.spill())),
            Message::Response(r) => encoded(|w| r.head.encode(w, r.body.spill())),
            Message::Cancel(_) => panic!("a cancel has no body"),
        };
        let most = make(spill(MAX - header));
        let mut octets = encoded(|w| most.encode(w)).unwrap();
        assert_eq!(Message::decode(&octets), Ok(most));
        assert_eq!(head_first(&most).as_ref(), Ok(&octets));
        for length in [MAX - header + 1, MAX, MAX + 1, u64::MAX] {
            let over = make(spill(length));
            assert_eq!(encoded(|w| over.encode(w)), Err(EncodeError::Bounds));
            assert_eq!(head_first(&over), Err(EncodeError::Bounds));
        }
        *octets.last_mut().unwrap() += 1;
        assert_eq!(Message::decode(&octets), Err(Error::TooLarge));
    }
}

#[test]
fn fits_its_object() {
    let s = |offset, length| SpillRef { offset, length };
    assert!(s(0, 0).fits(0));
    assert!(s(0, 4096).fits(4096));
    assert!(s(96, 4000).fits(4096));
    assert!(!s(97, 4000).fits(4096));
    assert!(!s(4097, 0).fits(4096));
    assert!(!s(u64::MAX, 1).fits(u64::MAX));
    assert!(!s(u64::MAX - 5, MAX).fits(u64::MAX));
}

/// An error reply or a stream end never spills: the flag refuses it,
/// whatever its body.
#[test]
fn errors_and_ends_never_spill() {
    for answer in [Answer::Error, Answer::End] {
        let descriptor = encoded(|w| SPILL.encode(w)).unwrap();
        let m = response(answer, Body::Inline(&descriptor));
        let mut octets = encoded(|w| m.encode(w)).unwrap();
        assert_eq!(Message::decode(&octets), Ok(Message::Response(m)));
        octets[3] |= 1;
        assert_eq!(Message::decode(&octets), Err(Error::Flags), "{answer:?}");
    }
}
