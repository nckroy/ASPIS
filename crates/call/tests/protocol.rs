// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The protocol methods' numbers, bodies and replies (docs/design/
//! call-language.md, "Protocol methods").

mod common;

use aspis_call::{
    Error,
    protocol::{ProtocolMethod as M, ProtocolReply, ProtocolRequest as Q, is_protocol},
};
use common::{encoded, mutants};
use idl_rt::{view::Unknown, wire::EncodeError};

const NEXT: Q = Q::StreamNext {
    stream: 7,
    after: 0x1122_3344_5566_7788,
    max_items: 16,
};

#[test]
fn numbers() {
    let known: Vec<_> = (0..=u16::MAX).filter_map(M::from_number).collect();
    assert_eq!(known, M::ALL);
    let numbers = M::ALL.map(|m| (m.number(), m.name()));
    assert_eq!(
        numbers,
        [
            (0xFF01, "stream_next"),
            (0xFF02, "stream_close"),
            (0xFF03, "stream_ready"),
            (0xFF04, "session_close"),
            (0xFF08, "session_dup"),
            (0xFF09, "session_exported"),
        ]
    );
    assert!(!is_protocol(0xFEFF));
    assert!(is_protocol(0xFF00));
    assert!(is_protocol(0xFFFF));
}

#[test]
fn requests() {
    let mut next = vec![0, 0, 0, 7];
    next.extend([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    next.extend([0, 0, 0, 16]);
    for (q, want) in [
        (NEXT, next),
        (Q::StreamClose { stream: 7 }, vec![0, 0, 0, 7]),
        (Q::StreamReady { stream: 7 }, vec![0, 0, 0, 7]),
        (Q::SessionClose, vec![]),
        (Q::SessionDup, vec![]),
        (Q::SessionExported { peer: [0x5A; 32] }, vec![0x5A; 32]),
    ] {
        let m = q.method();
        assert_eq!(encoded(|w| q.encode(w)).unwrap(), want);
        assert_eq!(Q::decode(m, &want, 0), Ok(q));
        assert_eq!(Q::decode(m, &want, 1), Err(Error::Capabilities));
        for n in 0..want.len() {
            assert_eq!(Q::decode(m, &want[..n], 0), Err(Error::Truncated));
        }
        // No tail: not even an empty one.
        for extra in [1, 4] {
            let mut long = want.clone();
            long.resize(want.len() + extra, 0);
            assert_eq!(Q::decode(m, &long, 0), Err(Error::Trailing));
        }
    }
}

#[test]
fn zero_is_never_a_stream_or_a_credit() {
    let next = encoded(|w| NEXT.encode(w)).unwrap();
    for (range, error) in [(0..4, Error::StreamId), (12..16, Error::MaxItems)] {
        let mut b = next.clone();
        b[range].fill(0);
        assert_eq!(Q::decode(M::StreamNext, &b, 0), Err(error));
    }
    for m in [M::StreamClose, M::StreamReady] {
        assert_eq!(Q::decode(m, &[0; 4], 0), Err(Error::StreamId));
    }
    for q in [
        Q::StreamNext {
            stream: 0,
            after: 0,
            max_items: 1,
        },
        Q::StreamNext {
            stream: 1,
            after: 0,
            max_items: 0,
        },
        Q::StreamClose { stream: 0 },
        Q::StreamReady { stream: 0 },
    ] {
        assert_eq!(encoded(|w| q.encode(w)), Err(EncodeError::Bounds));
    }
}

/// `stream_close` and `session_close` answer with no octets at all, when
/// they are called.
#[test]
fn empty_replies() {
    assert_eq!(encoded(|w| ProtocolReply::Empty.encode(w)), Ok(vec![]));
    for m in [M::StreamClose, M::SessionClose] {
        assert_eq!(ProtocolReply::decode(m, &[], 0), Ok(ProtocolReply::Empty));
        let tail = ProtocolReply::decode(m, &[0; 4], 0);
        assert_eq!(tail, Err(Error::Trailing));
        let cap = ProtocolReply::decode(m, &[], 1);
        assert_eq!(cap, Err(Error::Capabilities));
    }
}

/// `stream_next` is answered with a stream item or a stream end.
#[test]
fn stream_next_has_no_reply() {
    for body in [&[][..], &[0; 4], &[0; 5]] {
        let got = ProtocolReply::decode(M::StreamNext, body, 0);
        assert_eq!(got, Err(Error::Type));
    }
}

/// A tail with these fields: each a tag and a value.
fn tail(fields: &[(u16, &[u8])]) -> Vec<u8> {
    let mut b = (fields.len() as u32).to_be_bytes().to_vec();
    for (tag, v) in fields {
        b.extend(tag.to_be_bytes());
        b.extend((v.len() as u32).to_be_bytes());
        b.extend(*v);
    }
    b
}

/// A capability reply's octets: the index, then a tail.
fn cap_reply(index: u8, fields: &[(u16, &[u8])]) -> Vec<u8> {
    let mut b = vec![index];
    b.extend(tail(fields));
    b
}

#[test]
fn capability_replies() {
    for m in [M::StreamReady, M::SessionDup] {
        let decode = |b: &[u8], caps| ProtocolReply::decode(m, b, caps).map(|_| ());
        let plain = ProtocolReply::Capability {
            unknown: Unknown::default(),
        };
        let b = encoded(|w| plain.encode(w)).unwrap();
        assert_eq!(b, [0, 0, 0, 0, 0]);
        assert_eq!(ProtocolReply::decode(m, &b, 1), Ok(plain));

        // A later minor's fields are kept.
        let b = cap_reply(0, &[(2, b"new"), (9, b"")]);
        let got = ProtocolReply::decode(m, &b, 1).unwrap();
        assert_eq!(encoded(|w| got.encode(w)).unwrap(), b);
        let ProtocolReply::Capability { unknown } = got else {
            panic!("not a capability reply");
        };
        assert_eq!((unknown.count(), unknown.first_tag()), (2, Some(2)));

        // The one capability is index 0, and is there.
        for (index, caps) in [(0, 0), (0, 2), (0, 3), (1, 1), (1, 2), (3, 1), (255, 1)] {
            let got = decode(&cap_reply(index, &[]), caps);
            assert_eq!(got, Err(Error::Capabilities), "{index}, {caps}");
        }

        // Tails: the required field's tag, tag 0, a repeat, a step back.
        for fields in [
            &[(1, &b"x"[..])][..],
            &[(0, b"x")],
            &[(2, b"x"), (2, b"x")],
            &[(3, b"x"), (2, b"x")],
        ] {
            let got = decode(&cap_reply(0, fields), 1);
            assert_eq!(got, Err(Error::Tail), "{fields:?}");
        }
        // A count of more fields than follow, or of fewer.
        let mut b = cap_reply(0, &[(2, b"x")]);
        b[4] = 2;
        assert_eq!(decode(&b, 1), Err(Error::Tail));
        b[4] = 0;
        assert_eq!(decode(&b, 1), Err(Error::Trailing));
        assert_eq!(decode(&[0, 0, 0], 1), Err(Error::Tail));
        assert_eq!(decode(&[], 1), Err(Error::Truncated));
    }
}

/// A kept field can't claim the required field's position.
#[test]
fn encoder_refuses_a_low_tag() {
    let raw = &tail(&[(1, b"x")])[4..];
    let r = ProtocolReply::Capability {
        unknown: Unknown::wire(raw, 1),
    };
    assert_eq!(encoded(|w| r.encode(w)), Err(EncodeError::Unknown));
}

/// Mutated bodies, through every method's request and reply decoder:
/// whatever one accepts re-encodes to the same octets.
#[test]
fn mutants_round_trip() {
    let seeds = [
        encoded(|w| NEXT.encode(w)).unwrap(),
        vec![0, 0, 0, 7],
        vec![],
        vec![0, 0, 0, 0, 0],
        cap_reply(0, &[(2, b"new"), (9, b"")]),
    ];
    mutants(&seeds, |d| {
        let mut accepted = false;
        for m in M::ALL {
            for caps in 0..=1 {
                if let Ok(q) = Q::decode(m, d, caps) {
                    assert_eq!(q.method(), m);
                    assert_eq!(encoded(|w| q.encode(w)).unwrap(), d);
                    accepted = true;
                }
                if let Ok(r) = ProtocolReply::decode(m, d, caps) {
                    assert_eq!(encoded(|w| r.encode(w)).unwrap(), d);
                    accepted = true;
                }
            }
        }
        accepted
    });
}
