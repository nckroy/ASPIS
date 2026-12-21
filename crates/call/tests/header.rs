// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The six message types: their octets, round trips, refusals, and how
//! many capabilities each may carry (docs/design/call-language.md, "The
//! call header and wire encoding").

mod common;

use aspis_call::{
    Error, MAX_INLINE,
    extension::Extensions,
    header::{
        Answer, Body, Cancel, Info, Message, Peek, Request, RequestHead, RequestId, ResponseHead,
        kind, peek,
    },
};
use common::{ID, SPILL, blocks, encoded, messages, mutants, request, response};
use idl_rt::wire::EncodeError;

const NONE: Body<'static> = Body::Inline(&[]);

#[test]
fn every_type_round_trips() {
    let blocks = blocks();
    for (name, m) in messages(&blocks) {
        let octets = encoded(|w| m.encode(w)).unwrap();
        assert_eq!(Message::decode(&octets), Ok(m), "{name}");
    }
}

/// Each type's octets, written out by hand from the specification's
/// tables.
#[test]
fn layouts() {
    let req = encoded(|w| request(Extensions::NONE, Body::Inline(b"hi")).encode(w)).unwrap();
    let mut want = vec![1, 1, 0, 0, 0x01, 0x02, 4, 0];
    want.extend([0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
    want.extend(ID.0);
    want.extend(b"hi");
    assert_eq!(req, want);

    let mut spilled = vec![1, 1, 0, 1, 0x01, 0x02, 4, 0];
    spilled.extend(&want[8..32]);
    spilled.extend([0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0x23, 0x45]);
    let req = encoded(|w| request(Extensions::NONE, Body::Spilled(SPILL)).encode(w)).unwrap();
    assert_eq!(req, spilled);

    let cancel = Cancel {
        info: Info::NONE,
        method: 0xFF01,
        id: ID,
    };
    let mut want = vec![1, 4, 0, 0, 0xFF, 0x01, 3, 0];
    want.extend(ID.0);
    let got = encoded(|w| cancel.encode(w)).unwrap();
    assert_eq!(got, want);
    assert_eq!(got.len(), Cancel::LEN);

    for (answer, code, flags) in [
        (Answer::Reply { stream: false }, kind::REPLY, 0),
        (Answer::Reply { stream: true }, kind::REPLY, 2),
        (Answer::Error, kind::ERROR, 0),
        (Answer::Item, kind::ITEM, 0),
        (Answer::End, kind::END, 0),
    ] {
        let mut m = response(answer, Body::Inline(b"x"));
        m.head.info = Info::REPLAYED;
        assert!(m.head.info.replayed());
        let got = encoded(|w| m.encode(w)).unwrap();
        assert_eq!(got, [1, code, 1, flags, 0x01, 0x02, 1, 0, b'x']);
    }
    let both = response(Answer::Reply { stream: true }, Body::Spilled(SPILL));
    let got = encoded(|w| both.encode(w)).unwrap();
    assert_eq!(got[..8], [1, 2, 0, 3, 0x01, 0x02, 1, 0]);
}

/// The messages the kernel sends are requests that this decoder reads: no
/// flags, no deadline, the all-zero ID (ADR 0064, rule 9).
#[test]
fn reads_the_kernels_messages() {
    let mut out = [0; kmsg::MAX_LEN];
    let n = kmsg::page_request(
        &kmsg::PageRequest {
            offset: 0x3000,
            length: 0x1000,
            access: kmsg::Access::Read,
        },
        &mut out,
    );
    let method = kmsg::method_of(&out[..n]).unwrap();
    let Ok(Message::Request(r)) = Message::decode(&out[..n]) else {
        panic!("a page request isn't a request");
    };
    let head = RequestHead {
        info: Info::NONE,
        method,
        deadline: 0,
        id: RequestId::KERNEL,
        extensions: Extensions::NONE,
    };
    assert_eq!(r.head, head);
    assert_eq!(r.body, Body::Inline(&out[kmsg::HEADER..n]));
    let word = encoded(|w| head.encode(w, None)).unwrap();
    assert_eq!(word[..8], kmsg::word0(method).to_be_bytes());
}

/// Every octet of word 0, set to every value, in every message: accepted
/// only where the specification's tables say so.
#[test]
fn word_0_exhaustively() {
    let blocks = blocks();
    for (name, m) in messages(&blocks) {
        let good = encoded(|w| m.encode(w)).unwrap();
        let code = good[1];
        let words = good[6];
        for at in 0..8 {
            for v in 0..=255u8 {
                let mut d = good.clone();
                d[at] = v;
                let got = Message::decode(&d);
                let ctx = format!("{name}: octet {at} = {v:#x}: {got:?}");
                match at {
                    0 if v != 1 => assert_eq!(got, Err(Error::Version), "{ctx}"),
                    1 if !(1..=6).contains(&v) => assert_eq!(got, Err(Error::Type), "{ctx}"),
                    // Another type: the header may not fit it, or may.
                    1 if v != code => {}
                    // Informational flags pass on every type, and are kept
                    // (ADR 0064, rule 4).
                    2 => {
                        let again = encoded(|w| got.unwrap().encode(w));
                        assert_eq!(again.as_deref(), Ok(&d[..]), "{ctx}");
                    }
                    3 => {
                        let known = match code {
                            kind::REQUEST | kind::ITEM => 1,
                            kind::REPLY => 3,
                            _ => 0,
                        };
                        if v & !known != 0 {
                            assert_eq!(got, Err(Error::Flags), "{ctx}");
                        } else if v & 1 != 0 && good[3] & 1 == 0 {
                            // Its body isn't a descriptor.
                            assert_eq!(got, Err(Error::SpillDescriptor), "{ctx}");
                        } else {
                            assert!(got.is_ok(), "{ctx}");
                        }
                    }
                    // The method's octets are 1 and 2, so neither makes 0;
                    // or both are 0, on an error reply, which may have it.
                    4 | 5 => assert!(got.is_ok(), "{ctx}"),
                    6 if v == words => assert!(got.is_ok(), "{ctx}"),
                    6 if code != kind::REQUEST => {
                        assert_eq!(got, Err(Error::HeaderWords), "{ctx}");
                    }
                    6 if !(4..=32).contains(&v) => {
                        assert_eq!(got, Err(Error::HeaderWords), "{ctx}");
                    }
                    7 if v != 0 => assert_eq!(got, Err(Error::Reserved), "{ctx}"),
                    _ => {}
                }
            }
        }
        // Method 0, which an error reply alone may carry.
        let mut d = good.clone();
        d[4..6].fill(0);
        let got = Message::decode(&d);
        if code == kind::ERROR {
            let again = encoded(|w| got.unwrap().encode(w));
            assert_eq!(again.as_deref(), Ok(&d[..]), "{name}");
        } else {
            assert_eq!(got, Err(Error::Method), "{name}");
        }
    }
}

/// A message cut anywhere in its header is truncated, and a cancel has no
/// body.
#[test]
fn cut_short_and_too_long() {
    let blocks = blocks();
    for (name, m) in messages(&blocks) {
        let octets = encoded(|w| m.encode(w)).unwrap();
        let header = usize::from(octets[6]) * 8;
        for n in 0..header {
            let got = Message::decode(&octets[..n]);
            assert_eq!(got, Err(Error::Truncated), "{name}, {n} octets");
        }
    }
    let cancel = Cancel {
        info: Info::NONE,
        method: 1,
        id: ID,
    };
    let mut octets = encoded(|w| cancel.encode(w)).unwrap();
    octets.push(0);
    assert_eq!(Message::decode(&octets), Err(Error::Trailing));
}

#[test]
fn encoders_refuse_what_no_decoder_accepts() {
    let mut r = request(Extensions::NONE, NONE);
    r.head.method = 0;
    assert_eq!(encoded(|w| r.encode(w)), Err(EncodeError::Bounds));
    let c = Cancel {
        info: Info::NONE,
        method: 0,
        id: ID,
    };
    assert_eq!(encoded(|w| c.encode(w)), Err(EncodeError::Bounds));
    // Method 0 is an error reply's alone.
    for answer in [
        Answer::Reply { stream: false },
        Answer::Reply { stream: true },
        Answer::Item,
        Answer::End,
    ] {
        let mut m = response(answer, NONE);
        m.head.method = 0;
        assert_eq!(encoded(|w| m.encode(w)), Err(EncodeError::Bounds));
    }
    let mut m = response(Answer::Error, NONE);
    m.head.method = 0;
    assert_eq!(encoded(|w| m.encode(w)).unwrap(), [1, 3, 0, 0, 0, 0, 1, 0]);
    for answer in [Answer::Error, Answer::End] {
        let m = response(answer, Body::Spilled(SPILL));
        assert_eq!(encoded(|w| m.encode(w)), Err(EncodeError::Bounds));
    }
}

/// The room each header leaves in a message of 960 octets ("Size
/// limits").
#[test]
fn inline_room() {
    let none = request(Extensions::NONE, NONE).head;
    assert_eq!(MAX_INLINE - none.octets(), 928);
    assert_eq!(MAX_INLINE - ResponseHead::OCTETS, 952);
    let written = encoded(|w| none.encode(w, None)).unwrap();
    assert_eq!(written.len(), none.octets());
}

/// Capabilities: up to three for an inline request or reply, the last one
/// the memory object when the body spilled, and none where the
/// specification lets a message carry none, as on a cancel.
#[test]
fn capability_counts() {
    let (inline, spilled) = (NONE, Body::Spilled(SPILL));
    let own = |m: Request<'_>| (0..5).map(|n| m.own_caps(n).ok()).collect::<Vec<_>>();
    let all = [Some(0), Some(1), Some(2), Some(3), None];
    let less = [None, Some(0), Some(1), Some(2), None];
    assert_eq!(own(request(Extensions::NONE, inline)), all);
    assert_eq!(own(request(Extensions::NONE, spilled)), less);
    for (answer, body, want) in [
        (Answer::Reply { stream: false }, inline, all),
        (Answer::Reply { stream: true }, spilled, less),
        (Answer::Item, inline, [Some(0), None, None, None, None]),
        (Answer::Item, spilled, [None, Some(0), None, None, None]),
        (Answer::Error, inline, [Some(0), None, None, None, None]),
        (Answer::End, inline, [Some(0), None, None, None, None]),
    ] {
        let m = response(answer, body);
        let got: Vec<_> = (0..5).map(|n| m.own_caps(n).ok()).collect();
        assert_eq!(got, want, "{answer:?}, {body:?}");
        assert_eq!(m.own_caps(4), Err(Error::Capabilities));
    }
    // `Message::own_caps` is the same count, whatever the type.
    let blocks = blocks();
    for (name, m) in messages(&blocks) {
        for n in 0..5 {
            let want = match &m {
                Message::Request(r) => r.own_caps(n),
                Message::Response(r) => r.own_caps(n),
                Message::Cancel(_) if n == 0 => Ok(0),
                Message::Cancel(_) => Err(Error::Capabilities),
            };
            assert_eq!(m.own_caps(n), want, "{name}, {n}");
        }
    }
}

/// `peek` gives the type and method of any octets that reach the method,
/// whatever else is wrong with them, the protocol version included: word 0
/// is common to every message (ADR 0064, rule 4).
#[test]
fn peeks_at_the_method() {
    let blocks = blocks();
    for (name, m) in messages(&blocks) {
        let octets = encoded(|w| m.encode(w)).unwrap();
        let want = Peek {
            code: octets[1],
            method: u16::from_be_bytes([octets[4], octets[5]]),
        };
        for n in 0..octets.len() {
            let got = peek(&octets[..n]);
            assert_eq!(got, (n >= 6).then_some(want), "{name}, {n} octets");
        }
        // An unknown version, type, flag, header length and reserved octet.
        let mut d = octets.clone();
        for at in [0, 1, 2, 3, 6, 7] {
            d[at] = 0xEE;
        }
        assert_eq!(peek(&d), Some(Peek { code: 0xEE, ..want }), "{name}");
    }
}

/// Mutated messages: whatever is accepted re-encodes to the same octets.
#[test]
fn mutants_round_trip() {
    let blocks = blocks();
    let seeds: Vec<_> = messages(&blocks)
        .iter()
        .map(|(_, m)| encoded(|w| m.encode(w)).unwrap())
        .collect();
    mutants(&seeds, |d| match Message::decode(d) {
        Ok(m) => {
            assert_eq!(encoded(|w| m.encode(w)).unwrap(), d);
            true
        }
        Err(_) => false,
    });
}
