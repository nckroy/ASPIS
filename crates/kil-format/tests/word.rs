// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The return word: every field round-trips, and every word no library
//! writes is refused.

use aspis_kil_format::word::{self, DELIVERED, Error, Malformed, Space, decode, rpc};

#[test]
fn success_is_zero() {
    assert_eq!(decode(0), Ok(None));
}

#[test]
fn fields_round_trip() {
    for space in [Space::Own, Space::Rpc] {
        for code in [1u16, 7, 12, 17, 23, 27, 0xffff] {
            for delivered in [false, true] {
                for detail in [0u8, 2, 4, 255] {
                    let e = Error {
                        space,
                        code,
                        delivered,
                        detail,
                    };
                    // Only session_ended and indeterminate carry a detail.
                    let carries = space == Space::Rpc
                        && (code == rpc::SESSION_ENDED || code == rpc::INDETERMINATE);
                    let want = if detail == 0 || carries {
                        Ok(Some(e))
                    } else {
                        Err(Malformed)
                    };
                    assert_eq!(decode(e.word()), want, "{e:?}");
                }
            }
        }
    }
}

#[test]
fn the_layout_is_as_documented() {
    assert_eq!(Error::own(7).word(), 7 | 1 << 16);
    assert_eq!(Error::rpc(rpc::INTERNAL).word(), 27 | 2 << 16);
    let ended = Error {
        detail: rpc::INDETERMINATE_SERVER_EXITED,
        delivered: true,
        ..Error::rpc(rpc::INDETERMINATE)
    };
    assert_eq!(ended.word(), 17 | 2 << 16 | DELIVERED | 2 << 24);
    assert_eq!(DELIVERED, 1 << 18);
    assert_eq!((word::OWN, word::RPC), (1, 2));
}

#[test]
fn malformed_words_are_refused() {
    // A code of 0 with a space.
    assert_eq!(decode(1 << 16), Err(Malformed));
    // Space 0 and space 3.
    assert_eq!(decode(5), Err(Malformed));
    assert_eq!(decode(5 | 3 << 16), Err(Malformed));
    // Reserved bits 19-23 and 32-63.
    for bit in (19..24).chain(32..64) {
        assert_eq!(decode(5 | 1 << 16 | 1 << bit), Err(Malformed), "bit {bit}");
    }
    assert_eq!(decode(u64::MAX), Err(Malformed));
    // A detail byte on an error that has no enum detail: an own error, or
    // an `aspis.rpc` error other than session_ended and indeterminate.
    assert_eq!(decode(5 | 1 << 16 | 1 << 24), Err(Malformed));
    assert_eq!(
        decode(u64::from(rpc::CANCELED) | 2 << 16 | 1 << 24),
        Err(Malformed)
    );
    assert!(decode(u64::from(rpc::SESSION_ENDED) | 2 << 16 | 4 << 24).is_ok());
    assert!(decode(u64::from(rpc::INDETERMINATE) | 2 << 16 | 2 << 24).is_ok());
}
