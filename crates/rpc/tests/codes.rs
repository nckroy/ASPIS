// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The codes on QUIC, what they say about a call, and what an error says
//! ("QUIC resets", "The system errors").

use aspis_call::MAX_MESSAGE;
use aspis_rpc::{
    BODY_LIMIT, Error, MAX_HEADER,
    codes::{Close, Reset, after_loss, after_reset},
    message::error_outcome,
};
use idl_rt::{
    error::{Outcome, RpcError},
    rpc::v1::errors::detail,
};

#[test]
fn the_numbers() {
    let resets = Reset::ALL.map(|r| (r.code(), r.name()));
    let want = [
        (0, "ASPIS_NO_ERROR"),
        (1, "ASPIS_CANCELED"),
        (2, "ASPIS_REJECTED"),
        (3, "ASPIS_ABANDONED"),
        (4, "ASPIS_MALFORMED"),
        (5, "ASPIS_TOO_LARGE"),
    ];
    assert_eq!(resets, want);
    let closes = Close::ALL.map(|c| (c.code(), c.name()));
    let want = [
        (0x10, "ASPIS_DUPLICATE"),
        (0x11, "ASPIS_NOT_IN_FORCE"),
        (0x12, "ASPIS_BUSY"),
        (0x13, "ASPIS_PROTOCOL"),
    ];
    assert_eq!(closes, want);
    for code in (0..=0x20).chain([0x100, 1 << 32, (1 << 62) - 1]) {
        let reset = Reset::ALL.into_iter().find(|r| *r as u64 == code);
        assert_eq!(Reset::from_code(code), reset);
        let close = Close::ALL.into_iter().find(|c| *c as u64 == code);
        assert_eq!(Close::from_code(code), close);
    }
}

#[test]
fn what_a_caller_may_know() {
    use Outcome::{Indeterminate, Refused, Unreachable};
    // Each code, before the request was written whole and after.
    let rows = [
        (Reset::NoError.code(), Unreachable, Indeterminate),
        (Reset::Canceled.code(), Unreachable, Indeterminate),
        (Reset::Rejected.code(), Unreachable, Unreachable),
        (Reset::Abandoned.code(), Indeterminate, Indeterminate),
        (Reset::Malformed.code(), Refused, Refused),
        (Reset::TooLarge.code(), Refused, Refused),
        (6, Unreachable, Indeterminate),
        (Close::Duplicate.code(), Unreachable, Indeterminate),
        (u64::MAX, Unreachable, Indeterminate),
    ];
    for (code, before, after) in rows {
        assert_eq!(after_reset(code, false), before, "{code}");
        assert_eq!(after_reset(code, true), after, "{code}");
    }
    assert_eq!(after_loss(false), Unreachable);
    assert_eq!(after_loss(true), Indeterminate);
}

#[test]
fn an_errors_outcome_is_its_first_octet() {
    for first in 0..=255 {
        let want = match first {
            1 => Some(Outcome::Refused),
            2 => Some(Outcome::Failed),
            3 => Some(Outcome::Unreachable),
            4 => Some(Outcome::Indeterminate),
            _ => None,
        };
        assert_eq!(error_outcome(&[first]), want);
        assert_eq!(error_outcome(&[first, 9, 9]), want);
    }
    assert_eq!(error_outcome(&[]), None);
}

#[test]
fn what_an_error_is_reported_as() {
    for e in Error::ALL {
        let reset = if e == Error::TooLarge {
            Reset::TooLarge
        } else {
            Reset::Malformed
        };
        assert_eq!(e.reset(), reset, "{e:?}");
        match (e, e.rpc(BODY_LIMIT)) {
            (Error::Version, RpcError::ProtocolUnsupported(d)) => assert_eq!(d.highest, 1),
            (Error::TooLarge, RpcError::TooLarge(detail::TooLarge { limit, .. })) => {
                assert_eq!(limit, 262_144);
            }
            (Error::HeaderFull, RpcError::TooLarge(d)) => assert_eq!(d.limit, MAX_HEADER),
            (Error::Version | Error::TooLarge | Error::HeaderFull, other) => {
                panic!("{e:?}: {other:?}")
            }
            (_, got) => assert!(matches!(got, RpcError::Malformed(_)), "{e:?}: {got:?}"),
        }
        // Each name is its own.
        assert_eq!(
            Error::ALL.iter().filter(|o| o.name() == e.name()).count(),
            1
        );
    }
    let RpcError::TooLarge(d) = Error::TooLarge.rpc(u32::MAX) else {
        panic!()
    };
    assert_eq!(d.limit, MAX_MESSAGE);
}
