// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Header extensions: skipped, kept or refused by kind, and bounded by the
//! header (docs/design/call-language.md, "Header extensions").

mod common;

use aspis_call::{
    Error, MAX_INLINE,
    extension::{Extension, Extensions, MAX_LEN, TraceContext},
    header::{Body, Message},
};
use common::{blocks, encoded, request, trace};

/// A block of `kind` with `rest` words after its first.
fn block(kind: u8, rest: u8) -> Vec<u8> {
    let mut b = vec![kind, rest];
    b.resize((usize::from(rest) + 1) * 8, 0x55);
    b
}

#[test]
fn trace_context_layout() {
    let t = trace();
    let mut want = vec![1, 3, 0, 3, 0, 0, 0, 0];
    want.extend([0xAB; 16]);
    want.extend([0xCD; 8]);
    let got = encoded(|w| t.encode(w)).unwrap();
    assert_eq!(got, want);
    assert_eq!(got.len(), TraceContext::LEN);
    let e = Extensions::decode(&got).unwrap();
    assert_eq!(e.trace(), Some(t));
    assert_eq!(
        (t.flags(), t.trace_id(), t.parent_id()),
        (3, &[0xAB; 16], &[0xCD; 8])
    );
    assert_eq!(TraceContext::new(0, [0; 16], [1; 8]), None);
    assert_eq!(TraceContext::new(0, [1; 16], [0; 8]), None);
}

/// Every octet of the block's fixed part has one value.
#[test]
fn trace_context_has_one_form() {
    let good = encoded(|w| trace().encode(w)).unwrap();
    for at in [2, 4, 5, 6, 7] {
        let mut b = good.clone();
        b[at] = 1;
        assert_eq!(Extensions::decode(&b), Err(Error::TraceContext), "{at}");
    }
    for ids in [8..24, 24..32] {
        let mut b = good.clone();
        b[ids].fill(0);
        assert_eq!(Extensions::decode(&b), Err(Error::TraceContext));
    }
    // Any flags pass: Level 2 and later versions may name more.
    let mut b = good.clone();
    b[3] = 0xFF;
    assert_eq!(
        Extensions::decode(&b).unwrap().trace().unwrap().flags(),
        0xFF
    );
    // Another length, with the octets to fill it.
    for rest in [0, 1, 2, 4] {
        let got = Extensions::decode(&block(1, rest)).err();
        assert_eq!(got, Some(Error::TraceContext), "{rest}");
    }
    let mut longer = good;
    longer[1] = 4;
    longer.extend([0; 8]);
    assert_eq!(Extensions::decode(&longer), Err(Error::TraceContext));
}

/// Every kind but trace context: 0 is malformed, a non-critical one is
/// skipped and kept, a critical one refused.
#[test]
fn unknown_kinds() {
    for kind in (0..=255u8).filter(|&k| k != 1) {
        for rest in [0, 1, 27] {
            let b = block(kind, rest);
            let got = Extensions::decode(&b);
            match kind {
                0 => assert_eq!(got, Err(Error::Extension)),
                0x80.. => assert_eq!(got, Err(Error::CriticalExtension)),
                _ => {
                    let e = got.unwrap();
                    let all: Vec<_> = e.iter().collect();
                    assert_eq!(all, [Extension::Unknown { kind, block: &b }]);
                    assert_eq!(e.octets(), b);
                    assert_eq!(e.trace(), None);
                }
            }
        }
    }
}

/// A malformed block wins over a critical one before it, so the critical
/// refusal always means a message that is otherwise in form.
#[test]
fn malformed_before_critical() {
    let mut b = block(0x80, 0);
    b.extend(block(0, 0));
    assert_eq!(Extensions::decode(&b), Err(Error::Extension));
    b[8] = 2;
    assert_eq!(Extensions::decode(&b), Err(Error::CriticalExtension));
}

#[test]
fn blocks_end_with_the_header() {
    let b = blocks();
    let e = Extensions::decode(&b).unwrap();
    assert_eq!(e.words(), 6);
    assert_eq!(e.iter().count(), 2);
    assert_eq!(e.trace(), Some(trace()));
    // A block that says one word more than there is.
    let mut long = b.clone();
    long[33] += 1;
    assert_eq!(Extensions::decode(&long), Err(Error::Extension));
    // In a message, the octets it would run into are the body's.
    let octets = encoded(|w| request(e, Body::Inline(&[0; 64])).encode(w)).unwrap();
    for (at, v) in [(32 + 33, 2), (6, 9), (6, 11)] {
        let mut d = octets.clone();
        d[at] = v;
        assert_eq!(Message::decode(&d), Err(Error::Extension), "{at} = {v}");
    }
}

/// The first of two trace contexts counts, and both are kept.
#[test]
fn repeated_trace_context() {
    let second = TraceContext::new(0, [1; 16], [2; 8]).unwrap();
    let b = encoded(|w| {
        trace().encode(w)?;
        second.encode(w)
    })
    .unwrap();
    let e = Extensions::decode(&b).unwrap();
    assert_eq!(e.trace(), Some(trace()));
    assert_eq!(e.iter().last(), Some(Extension::Trace(second)));
}

/// The largest header, 32 words, leaves 704 octets of body in a message of
/// 960, and one word more is refused.
#[test]
fn largest_header() {
    let b = block(0x7F, 27);
    assert_eq!(b.len(), MAX_LEN);
    let e = Extensions::decode(&b).unwrap();
    let body = [7; 704];
    let r = request(e, Body::Inline(&body));
    assert_eq!(MAX_INLINE - r.head.octets(), 704);
    let octets = encoded(|w| r.encode(w)).unwrap();
    assert_eq!(octets.len(), MAX_INLINE);
    assert_eq!(octets[6], 32);
    assert_eq!(Message::decode(&octets), Ok(Message::Request(r)));

    let b = block(0x7F, 28);
    assert_eq!(Extensions::decode(&b), Err(Error::HeaderWords));
    let mut octets = octets;
    octets[6] = 33;
    assert_eq!(Message::decode(&octets), Err(Error::HeaderWords));
}
