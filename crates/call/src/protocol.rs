// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The protocol methods that ride any session, and their bodies (ADR 0064,
//! rule 8; ADR 0066, rules 5 and 8; docs/design/call-language.md,
//! "Protocol methods").
//!
//! They take the numbers from [`FIRST`] up, and no IDL file defines them.
//! `0xFF05` to `0xFF07` and `0xFF0A` go between network servers only, and
//! are `aspis_rpc::peer`'s (C29), so this module doesn't know them; nor the
//! reserved ones.
//!
//! A body is small and never needs to spill. It isn't an open struct: a
//! request has no tail, so octets after its fields are malformed. The two
//! replies that carry a capability do end in a tail, for fields that later
//! minors of `aspis.rpc` add.

use idl_rt::{
    view::Unknown,
    wire::{DecodeCx, EncodeError, Mode, Reader, Tail, Writer, nonzero, nonzero_enc},
};

use crate::{Error, end, field};

/// The first protocol method number; every number from it is one.
pub const FIRST: u16 = 0xFF00;

/// Whether a method number is a protocol method's, known or not.
pub fn is_protocol(method: u16) -> bool {
    method >= FIRST
}

/// A protocol method that a session's manager answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ProtocolMethod {
    /// Pulls a stream's next entries. It never waits.
    StreamNext = 0xFF01,
    /// Ends a stream early.
    StreamClose = 0xFF02,
    /// Asks for a stream's readiness eventcount.
    StreamReady = 0xFF03,
    /// Releases the badge it is sent on.
    SessionClose = 0xFF04,
    /// Asks for another badge of the same session.
    SessionDup = 0xFF08,
    /// Says that the badge it is sent on is used from another node from now
    /// on. A network server sends it before the badge leaves the node.
    SessionExported = 0xFF09,
}

impl ProtocolMethod {
    pub const ALL: [ProtocolMethod; 6] = [
        ProtocolMethod::StreamNext,
        ProtocolMethod::StreamClose,
        ProtocolMethod::StreamReady,
        ProtocolMethod::SessionClose,
        ProtocolMethod::SessionDup,
        ProtocolMethod::SessionExported,
    ];

    /// The method with this number, if this module knows it.
    pub fn from_number(method: u16) -> Option<ProtocolMethod> {
        ProtocolMethod::ALL
            .into_iter()
            .find(|m| m.number() == method)
    }

    pub fn number(self) -> u16 {
        self as u16
    }

    /// The name that text forms use under `aspis.rpc`.
    pub fn name(self) -> &'static str {
        match self {
            ProtocolMethod::StreamNext => "stream_next",
            ProtocolMethod::StreamClose => "stream_close",
            ProtocolMethod::StreamReady => "stream_ready",
            ProtocolMethod::SessionClose => "session_close",
            ProtocolMethod::SessionDup => "session_dup",
            ProtocolMethod::SessionExported => "session_exported",
        }
    }
}

/// A protocol method's request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolRequest {
    StreamNext {
        /// The stream, never 0.
        stream: u32,
        /// The position to continue after.
        after: u64,
        /// The credit: the most entries to answer with, never 0.
        max_items: u32,
    },
    StreamClose {
        stream: u32,
    },
    StreamReady {
        stream: u32,
    },
    SessionClose,
    SessionDup,
    SessionExported {
        /// The object ID of the node that uses the badge.
        peer: [u8; 32],
    },
}

impl ProtocolRequest {
    pub fn method(&self) -> ProtocolMethod {
        match self {
            ProtocolRequest::StreamNext { .. } => ProtocolMethod::StreamNext,
            ProtocolRequest::StreamClose { .. } => ProtocolMethod::StreamClose,
            ProtocolRequest::StreamReady { .. } => ProtocolMethod::StreamReady,
            ProtocolRequest::SessionClose => ProtocolMethod::SessionClose,
            ProtocolRequest::SessionDup => ProtocolMethod::SessionDup,
            ProtocolRequest::SessionExported { .. } => ProtocolMethod::SessionExported,
        }
    }

    /// Decodes a request's whole body. `caps` is how many capabilities
    /// came with it: none of these takes one.
    pub fn decode(method: ProtocolMethod, body: &[u8], caps: u8) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let request = match method {
            ProtocolMethod::StreamNext => ProtocolRequest::StreamNext {
                stream: stream_id(&mut r)?,
                after: field(r.u64())?,
                max_items: nonzero(field(r.u32())?).map_err(|_| Error::MaxItems)?,
            },
            ProtocolMethod::StreamClose => ProtocolRequest::StreamClose {
                stream: stream_id(&mut r)?,
            },
            ProtocolMethod::StreamReady => ProtocolRequest::StreamReady {
                stream: stream_id(&mut r)?,
            },
            ProtocolMethod::SessionClose => ProtocolRequest::SessionClose,
            ProtocolMethod::SessionDup => ProtocolRequest::SessionDup,
            ProtocolMethod::SessionExported => ProtocolRequest::SessionExported {
                peer: field(r.id())?,
            },
        };
        end(&r)?;
        no_caps(caps)?;
        Ok(request)
    }

    /// Writes the body. Stream 0, or a pull for 0 items, is
    /// [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match *self {
            ProtocolRequest::StreamNext {
                stream,
                after,
                max_items,
            } => {
                w.u32(nonzero_enc(stream)?)?;
                w.u64(after)?;
                w.u32(nonzero_enc(max_items)?)
            }
            ProtocolRequest::StreamClose { stream } | ProtocolRequest::StreamReady { stream } => {
                w.u32(nonzero_enc(stream)?)
            }
            ProtocolRequest::SessionClose | ProtocolRequest::SessionDup => Ok(()),
            ProtocolRequest::SessionExported { peer } => w.put(&peer),
        }
    }
}

/// The body of a reply to a protocol method.
///
/// `stream_next` has none: a stream item, a stream end or an error reply
/// answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolReply<'a> {
    /// No octets: the answer to `stream_close`, `session_close` and
    /// `session_exported`, which are always calls.
    Empty,
    /// One capability: `stream_ready`'s eventcount, with read, or
    /// `session_dup`'s new badge. The caller checks its kind and rights.
    Capability {
        /// Fields that a later minor adds, kept.
        unknown: Unknown<'a>,
    },
}

impl<'a> ProtocolReply<'a> {
    /// Decodes a reply's whole body. `caps` is how many capabilities came
    /// with it. A reply to `stream_next` is [`Error::Type`].
    pub fn decode(method: ProtocolMethod, body: &'a [u8], caps: u8) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        match method {
            ProtocolMethod::StreamNext => Err(Error::Type),
            ProtocolMethod::StreamClose
            | ProtocolMethod::SessionClose
            | ProtocolMethod::SessionExported => {
                end(&r)?;
                no_caps(caps)?;
                Ok(ProtocolReply::Empty)
            }
            ProtocolMethod::StreamReady | ProtocolMethod::SessionDup => {
                // The index of the one capability, which is field 1; then
                // a tail in which no optional field is known.
                let index = field(r.u8())?;
                let mut cx = DecodeCx::new(0, Mode::Tolerant, caps);
                let unknown = Tail::read_unknown(&mut r, &mut cx, 1).map_err(|_| Error::Tail)?;
                end(&r)?;
                if index != 0 || caps != 1 {
                    return Err(Error::Capabilities);
                }
                Ok(ProtocolReply::Capability { unknown })
            }
        }
    }

    /// Writes the body.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            ProtocolReply::Empty => Ok(()),
            ProtocolReply::Capability { unknown } => {
                // Field 1 is required, so it is never in the tail.
                if unknown.first_tag().is_some_and(|t| t <= 1) {
                    return Err(EncodeError::Unknown);
                }
                w.u8(0)?;
                let mut tail = w.tail()?;
                tail.unknown(w, unknown)?;
                tail.finish(w)
            }
        }
    }
}

/// Reads a stream's ID, which is never 0.
pub(crate) fn stream_id(r: &mut Reader<'_>) -> Result<u32, Error> {
    nonzero(field(r.u32())?).map_err(|_| Error::StreamId)
}

fn no_caps(caps: u8) -> Result<(), Error> {
    if caps == 0 {
        Ok(())
    } else {
        Err(Error::Capabilities)
    }
}
