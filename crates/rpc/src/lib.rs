// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Calls between nodes: what a network server puts on a QUIC stream, and how
//! it turns a message of kernel IPC into that and back (ADR 0064, rules 12
//! and 13; ADR 0066, rule 4; ADR 0071, rule 7; docs/design/
//! call-language.md, "The RPC request" to "Size limits"; C29).
//!
//! - [`frame`]: a frame. Its head is read before its body, so nobody takes
//!   memory for a length that wasn't admitted.
//! - [`cap`]: the descriptors that stand for capabilities.
//! - [`message`]: the messages in a frame. A request has a session ID and
//!   the time that is left, in place of an absolute deadline.
//! - [`peer`]: the bodies of the methods between network servers only.
//! - [`translate`]: from kernel IPC to RPC, and from RPC to kernel IPC.
//! - [`deadline`]: how much of a call's time the network takes.
//! - [`codes`]: why a stream was reset or a connection closed, and what that
//!   says about a call.
//!
//! **Nothing here reads a body,** but for the first octet of an error, its
//! outcome ([`message::error_outcome`]). A server's own decoder checks the
//! rest, as it does for a local client.
//!
//! **What a decoder accepts.** It takes what the RPC rules of
//! `grammars/call-header.abnf` do, less what a receiver refuses beyond them:
//! [`Error`] says which refusals those are. An accepted frame writes back as
//! the same octets.
//!
//! These are pure functions, for one frame or one message, and allocate
//! nothing. The network server does, in these parts:
//!
//! - [`peers`]: who the other nodes are, and one QUIC connection to each.
//! - [`calls`]: the calls on those connections: which session ID belongs to
//!   whom, which capabilities this node has exported, and what a repeated
//!   request gets.
//! - [`threads`]: what each of its threads does with them, over the kernel.
//!
//! The crate is `no_std`, has no `unsafe` code and never panics on its input
//! (ADR 0068, rules 1 and 2).

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

pub mod calls;
pub mod cap;
pub mod codes;
pub mod deadline;
pub mod frame;
pub mod message;
pub mod peer;
pub mod peers;
pub mod threads;
pub mod translate;

extern crate alloc;

use aspis_call::{MAX_HEADER_WORDS, MAX_MESSAGE, VERSION, header::WORD};
use idl_rt::{
    error::RpcError,
    rpc::v1::errors::detail,
    view::Unknown,
    wire::{DecodeError, Reader},
};

use crate::codes::Reset;

/// The longest body that ASPIS's network server takes or sends: 256 KiB. The
/// protocol allows 16 MiB for a message, header included ([`MAX_MESSAGE`]),
/// and every function here that has a limit takes it as an argument.
///
/// Claude's default, for the network server's memory. It may grow without a
/// change to the protocol.
pub const BODY_LIMIT: u32 = 256 * 1024;

/// The longest header of a request, in octets.
pub const MAX_HEADER: u32 = MAX_HEADER_WORDS as u32 * WORD as u32;

/// Why a frame, a message or a body was refused, or can't be translated.
/// Each is a fuzz kind ([`Error::name`]).
///
/// [`Error::beyond_the_grammar`] says which of them refuse a frame or a body
/// that `grammars/call-header.abnf` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// The octets, or the frame's own length, end before the message does.
    Truncated,
    /// Octets follow a frame or a body that is complete.
    Trailing,
    /// A length over the limit.
    TooLarge,
    /// One of the three octets after the capability count isn't 0.
    FrameReserved,
    /// More than three capabilities.
    CapCount,
    /// A capability descriptor of an unknown kind.
    CapKind,
    /// Rights that no capability has, or not of this kind: read on an
    /// export of a session, or anything but read on a memory object.
    CapRights,
    /// One of a descriptor's reserved octets isn't 0.
    CapReserved,
    /// An object's size on something that isn't a memory object.
    CapSize,
    /// A protocol version other than [`VERSION`].
    Version,
    /// An unknown message type, or a cancel: over QUIC, that is a reset.
    Type,
    /// A must-understand flag that is unknown, or isn't one of the message's
    /// type. Spilled is one: nothing spills between nodes.
    Flags,
    /// Method 0, on anything but an error reply.
    Method,
    /// A header length that the message's type can't have.
    HeaderWords,
    /// Word 0's reserved octet isn't 0.
    Reserved,
    /// No time left, which nobody sends.
    Remaining,
    /// A request ID of all zeros, which only a kernel's requests have. They
    /// don't leave the node.
    RequestId,
    /// An extension of kind 0, or one that runs past the header.
    Extension,
    /// A trace context that isn't in its one form.
    TraceContext,
    /// A critical extension of a kind this receiver doesn't know.
    CriticalExtension,
    /// More or fewer capabilities than the message can carry, or a
    /// capability index that doesn't name the one there is.
    Capabilities,
    /// A release of no export.
    Delta,
    /// A read of nothing, or of more than one page fetch gives.
    ReadLength,
    /// A protocol reply's tail that is malformed.
    Tail,
    /// A header that is full, so that the session ID has no room.
    HeaderFull,
    /// A body too long for kernel IPC, on an error reply or a stream end,
    /// which never spill, or beside three capabilities, which leave no place
    /// for its memory object.
    NoSpill,
}

impl Error {
    /// Every kind, for the fuzz gate's tables.
    pub const ALL: [Error; 26] = [
        Error::Truncated,
        Error::Trailing,
        Error::TooLarge,
        Error::FrameReserved,
        Error::CapCount,
        Error::CapKind,
        Error::CapRights,
        Error::CapReserved,
        Error::CapSize,
        Error::Version,
        Error::Type,
        Error::Flags,
        Error::Method,
        Error::HeaderWords,
        Error::Reserved,
        Error::Remaining,
        Error::RequestId,
        Error::Extension,
        Error::TraceContext,
        Error::CriticalExtension,
        Error::Capabilities,
        Error::Delta,
        Error::ReadLength,
        Error::Tail,
        Error::HeaderFull,
        Error::NoSpill,
    ];

    /// The kind's name, in kebab case.
    pub fn name(self) -> &'static str {
        match self {
            Error::Truncated => "truncated",
            Error::Trailing => "trailing",
            Error::TooLarge => "too-large",
            Error::FrameReserved => "frame-reserved",
            Error::CapCount => "cap-count",
            Error::CapKind => "cap-kind",
            Error::CapRights => "cap-rights",
            Error::CapReserved => "cap-reserved",
            Error::CapSize => "cap-size",
            Error::Version => "version",
            Error::Type => "type",
            Error::Flags => "flags",
            Error::Method => "method",
            Error::HeaderWords => "header-words",
            Error::Reserved => "reserved",
            Error::Remaining => "remaining",
            Error::RequestId => "request-id",
            Error::Extension => "extension",
            Error::TraceContext => "trace-context",
            Error::CriticalExtension => "critical-extension",
            Error::Capabilities => "capabilities",
            Error::Delta => "delta",
            Error::ReadLength => "read-length",
            Error::Tail => "tail",
            Error::HeaderFull => "header-full",
            Error::NoSpill => "no-spill",
        }
    }

    /// Whether the grammar may take what this refuses: a receiver can't act
    /// on it, or it is over the receiver's own limit.
    pub fn beyond_the_grammar(self) -> bool {
        matches!(
            self,
            Error::TooLarge
                | Error::CapRights
                | Error::CapSize
                | Error::RequestId
                | Error::CriticalExtension
                | Error::Capabilities
                | Error::HeaderFull
                | Error::NoSpill
        )
    }

    /// The code that resets the stream it came on ("QUIC resets"). It is for
    /// a request that the server's node refuses: the caller takes
    /// [`Reset::TooLarge`] and [`Reset::Malformed`] to say that nothing ran
    /// ([`codes::after_reset`]). A node that can't send its manager's answer
    /// sends an error reply ([`translate::AnswerError`]).
    pub fn reset(self) -> Reset {
        match self {
            Error::TooLarge => Reset::TooLarge,
            _ => Reset::Malformed,
        }
    }

    /// The system error that reports it for a request ("The system errors"),
    /// with the outcome refused. **For an answer, use
    /// [`translate::AnswerError::report`]:** its method has run. `limit` is
    /// the body's limit that was used, which [`Error::TooLarge`] names.
    pub fn rpc(self, limit: u32) -> RpcError<'static> {
        let unknown_ = Unknown::default();
        let too_large = |limit, unknown_| RpcError::TooLarge(detail::TooLarge { limit, unknown_ });
        match self {
            Error::Version => RpcError::ProtocolUnsupported(detail::ProtocolUnsupported {
                highest: VERSION,
                unknown_,
            }),
            Error::TooLarge => too_large(limit.min(MAX_MESSAGE), unknown_),
            Error::HeaderFull => too_large(MAX_HEADER, unknown_),
            _ => RpcError::Malformed(detail::Malformed { unknown_ }),
        }
    }
}

/// A field read from a [`Reader`]: it fails only when the octets end.
fn field<T>(r: Result<T, DecodeError>) -> Result<T, Error> {
    r.map_err(|_| Error::Truncated)
}

/// The end of a body: nothing may follow.
fn end(r: &Reader<'_>) -> Result<(), Error> {
    if r.is_empty() {
        Ok(())
    } else {
        Err(Error::Trailing)
    }
}
