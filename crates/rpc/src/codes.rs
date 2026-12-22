// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The application's error codes on QUIC (ADR 0064, rule 12; docs/design/
//! call-language.md, "QUIC resets"): those that reset a stream, those that
//! close a connection, and what a reset says about the call.

use idl_rt::error::Outcome;

/// Why a stream was reset, or its reading stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Reset {
    /// `ASPIS_NO_ERROR`. It closes a connection, and resets no stream.
    NoError = 0x00,
    /// `ASPIS_CANCELED`: the caller has given up.
    Canceled = 0x01,
    /// `ASPIS_REJECTED`: the server's node didn't give the request to the
    /// manager.
    Rejected = 0x02,
    /// `ASPIS_ABANDONED`: it did, and stopped waiting for the answer.
    Abandoned = 0x03,
    /// `ASPIS_MALFORMED`: a frame or a header doesn't parse.
    Malformed = 0x04,
    /// `ASPIS_TOO_LARGE`: a frame over the limit.
    TooLarge = 0x05,
}

impl Reset {
    pub const ALL: [Reset; 6] = [
        Reset::NoError,
        Reset::Canceled,
        Reset::Rejected,
        Reset::Abandoned,
        Reset::Malformed,
        Reset::TooLarge,
    ];

    /// The one with this code, if there is one.
    pub fn from_code(code: u64) -> Option<Reset> {
        Reset::ALL.into_iter().find(|r| r.code() == code)
    }

    pub fn code(self) -> u64 {
        self as u64
    }

    /// The name in the documents.
    pub fn name(self) -> &'static str {
        match self {
            Reset::NoError => "ASPIS_NO_ERROR",
            Reset::Canceled => "ASPIS_CANCELED",
            Reset::Rejected => "ASPIS_REJECTED",
            Reset::Abandoned => "ASPIS_ABANDONED",
            Reset::Malformed => "ASPIS_MALFORMED",
            Reset::TooLarge => "ASPIS_TOO_LARGE",
        }
    }
}

/// Why a network server closes a connection for a reason of its own. The
/// normal end is [`Reset::NoError`]'s code. The numbers are Claude's
/// defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Close {
    /// `ASPIS_DUPLICATE`: the peer has another connection, which stays.
    Duplicate = 0x10,
    /// `ASPIS_NOT_IN_FORCE`: the peer's certificate has ended or was
    /// revoked.
    NotInForce = 0x11,
    /// `ASPIS_BUSY`: there is no place for another peer.
    Busy = 0x12,
    /// `ASPIS_PROTOCOL`: the peer broke a rule that a working one can't.
    Protocol = 0x13,
}

impl Close {
    pub const ALL: [Close; 4] = [
        Close::Duplicate,
        Close::NotInForce,
        Close::Busy,
        Close::Protocol,
    ];

    /// The one with this code, if there is one.
    pub fn from_code(code: u64) -> Option<Close> {
        Close::ALL.into_iter().find(|c| c.code() == code)
    }

    pub fn code(self) -> u64 {
        self as u64
    }

    /// The name in the documents.
    pub fn name(self) -> &'static str {
        match self {
            Close::Duplicate => "ASPIS_DUPLICATE",
            Close::NotInForce => "ASPIS_NOT_IN_FORCE",
            Close::Busy => "ASPIS_BUSY",
            Close::Protocol => "ASPIS_PROTOCOL",
        }
    }
}

/// What a caller may know about its call when the connection ends and no
/// answer has come. `written` says whether the whole request frame was.
pub fn after_loss(written: bool) -> Outcome {
    if written {
        Outcome::Indeterminate
    } else {
        Outcome::Unreachable
    }
}

/// What a caller may know about its call when the server's node resets the
/// stream with `code`, in place of an answer. A node sends
/// `ASPIS_MALFORMED` and `ASPIS_TOO_LARGE` only for a request, before its
/// manager has it.
///
/// A code that nobody defined, or that says nothing about the call, counts as
/// a lost connection: the method may have run.
pub fn after_reset(code: u64, written: bool) -> Outcome {
    match Reset::from_code(code) {
        Some(Reset::Rejected) => Outcome::Unreachable,
        Some(Reset::Malformed | Reset::TooLarge) => Outcome::Refused,
        Some(Reset::Abandoned) => Outcome::Indeterminate,
        Some(Reset::NoError | Reset::Canceled) | None => after_loss(written),
    }
}
