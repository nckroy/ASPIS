// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ASPIS call protocol: what surrounds the bodies that the IDL's
//! generated bindings encode, and what a server and a client do with it (ADR
//! 0064; ADR 0066; ADR 0071; ADR 0072; docs/design/call-language.md).
//!
//! The framing ("The call header and wire encoding"):
//!
//! - [`header`]: the six message types on kernel IPC: word 0, the request
//!   header, replies, error replies, stream items, stream ends and cancels.
//! - [`extension`]: a request's header extensions, and trace context.
//! - [`spill`]: the descriptor of a body that travels in a memory object.
//! - [`protocol`]: the bodies of the protocol methods that ride any
//!   session, and of their replies.
//! - [`stream`]: batches of stream entries, stream ends, and the prefix of
//!   a stream's opening reply.
//!
//! The protocol's core:
//!
//! - [`ids`]: a client's request IDs and deadlines, and when a call is sent
//!   again.
//! - [`limits`] and [`accounts`]: what a server declares about itself, and
//!   what each of its clients may hold.
//! - [`badge`]: the badges a server mints.
//! - [`session`]: its grants, sessions and badges.
//! - [`grants`] and [`authorize`]: the servers of `aspis.bind.grants/1` and
//!   `aspis.bind/1`, and who decides a bind.
//! - [`cache`]: the answers it keeps, so that no request runs twice.
//! - [`streams`]: its open streams, and how a client reads one.
//! - [`loans`]: who has the buffers of its long answers.
//! - [`port`]: the capability operations all of it needs.
//! - [`server`]: a server's runtime: one message in, one answer out.
//! - [`client`]: a client's: the channel that generated stubs call through.
//!
//! The error envelope's codec is `idl_rt::envelope`. QUIC frames, the RPC
//! request and the protocol methods between network servers are
//! `aspis-rpc`'s (C29).
//!
//! **What a decoder accepts.** Each decoder takes one whole message or
//! body, reads every octet of it, and keeps what it doesn't know: an
//! unknown informational flag, non-critical extension, tail field or end
//! reason. So an accepted message re-encodes to the same octets (ADR 0068,
//! rule 5). A decoder accepts what the call-header grammar does, less what
//! the specification has a receiver refuse beyond it; [`Error`] says which
//! refusals those are.
//!
//! The crate is `no_std`, allocates nothing, has no `unsafe` code and
//! never panics on its input (ADR 0068, rules 1 and 2). It does no I/O:
//! the codecs take capabilities as a count, the core reaches the kernel
//! through [`port::Port`], a spilled body's copy included.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

#[cfg(feature = "testing")]
extern crate std;

pub mod accounts;
pub mod authorize;
pub mod badge;
pub mod cache;
pub mod client;
pub mod extension;
pub mod grants;
pub mod header;
pub mod ids;
pub mod limits;
pub mod loans;
pub mod port;
pub mod protocol;
pub mod server;
pub mod session;
pub mod spill;
pub mod stream;
pub mod streams;
#[cfg(feature = "testing")]
pub mod testing;

use idl_rt::{
    error::RpcError,
    rpc::v1::errors::detail,
    view::Unknown,
    wire::{DecodeError, Reader},
};

/// The protocol version in word 0.
pub const VERSION: u8 = 1;
/// The longest message kernel IPC carries, header included (ADR 0054,
/// rule 3). The kernel enforces it, so the decoders don't.
pub const MAX_INLINE: usize = 960;
/// The longest message on any transport, header and body (ADR 0064, rule
/// 14).
pub const MAX_MESSAGE: u32 = 1 << 24;
/// The most words in a request's header, extensions included (ADR 0064,
/// rule 10).
pub const MAX_HEADER_WORDS: u8 = 32;
/// The most capabilities a message carries (ADR 0066, rule 3).
pub const MAX_CAPS: u8 = idl_rt::cap::MAX_CAPS;

/// Why a message or a body was refused. Each is a fuzz kind
/// ([`Error::name`]).
///
/// [`Error::CriticalExtension`], [`Error::SpillDescriptor`],
/// [`Error::TooLarge`] and [`Error::Capabilities`] refuse messages that the
/// grammar's `ipc-message` matches. A decoder returns one of them only when
/// nothing else is wrong with the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// The octets end before the header, or a field of a body, does.
    Truncated,
    /// Octets follow a message or a body that is complete.
    Trailing,
    /// A protocol version other than [`VERSION`].
    Version,
    /// An unknown message type; or a reply to `stream_next`, which is
    /// answered with a stream item or a stream end.
    Type,
    /// A must-understand flag that is unknown, or isn't one of the
    /// message's type. An informational flag never refuses a message.
    Flags,
    /// Method 0, on anything but an error reply.
    Method,
    /// A header length that the message's type can't have.
    HeaderWords,
    /// Word 0's reserved octet isn't 0.
    Reserved,
    /// An extension of kind 0, which is never assigned, or one that runs
    /// past the header.
    Extension,
    /// A trace context that isn't in its one form: 4 words, version 0,
    /// zero padding, and IDs that aren't all zero.
    TraceContext,
    /// A critical extension of a kind this receiver doesn't know.
    CriticalExtension,
    /// A spilled message whose inline body isn't exactly a descriptor.
    SpillDescriptor,
    /// A spilled body that makes the message longer than [`MAX_MESSAGE`].
    TooLarge,
    /// More or fewer capabilities than the message can carry, or a
    /// capability index that doesn't name the one there is.
    Capabilities,
    /// Stream ID 0.
    StreamId,
    /// A pull for 0 items.
    MaxItems,
    /// A protocol reply's tail that is malformed.
    Tail,
    /// An unknown kind of stream entry.
    EntryKind,
    /// A stream entry whose position isn't above the one before it.
    Position,
    /// A stream end for an error, without a valid error envelope.
    Envelope,
}

impl Error {
    /// Every kind, for the fuzz gate's table.
    pub const ALL: [Error; 20] = [
        Error::Truncated,
        Error::Trailing,
        Error::Version,
        Error::Type,
        Error::Flags,
        Error::Method,
        Error::HeaderWords,
        Error::Reserved,
        Error::Extension,
        Error::TraceContext,
        Error::CriticalExtension,
        Error::SpillDescriptor,
        Error::TooLarge,
        Error::Capabilities,
        Error::StreamId,
        Error::MaxItems,
        Error::Tail,
        Error::EntryKind,
        Error::Position,
        Error::Envelope,
    ];

    /// The kind's name, in kebab case.
    pub fn name(self) -> &'static str {
        match self {
            Error::Truncated => "truncated",
            Error::Trailing => "trailing",
            Error::Version => "version",
            Error::Type => "type",
            Error::Flags => "flags",
            Error::Method => "method",
            Error::HeaderWords => "header-words",
            Error::Reserved => "reserved",
            Error::Extension => "extension",
            Error::TraceContext => "trace-context",
            Error::CriticalExtension => "critical-extension",
            Error::SpillDescriptor => "spill-descriptor",
            Error::TooLarge => "too-large",
            Error::Capabilities => "capabilities",
            Error::StreamId => "stream-id",
            Error::MaxItems => "max-items",
            Error::Tail => "tail",
            Error::EntryKind => "entry-kind",
            Error::Position => "position",
            Error::Envelope => "envelope",
        }
    }

    /// The system error that reports it ("The system errors"): an unknown
    /// version is `protocol_unsupported`, a message over the limit
    /// `too_large`, and anything else `malformed`. A server answers a
    /// request with it, outcome refused, since nothing ran, under the head
    /// that [`ResponseHead::error_to`](header::ResponseHead::error_to)
    /// makes. A client that can't read an answer reports it as
    /// indeterminate.
    pub fn rpc(self) -> RpcError<'static> {
        let unknown_ = Unknown::default();
        match self {
            Error::Version => RpcError::ProtocolUnsupported(detail::ProtocolUnsupported {
                highest: VERSION,
                unknown_,
            }),
            Error::TooLarge => RpcError::TooLarge(detail::TooLarge {
                limit: MAX_MESSAGE,
                unknown_,
            }),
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
