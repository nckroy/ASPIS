// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The protocol methods that go between network servers only, on session 0,
//! and their bodies (ADR 0064, rule 8; ADR 0066, rule 4; docs/design/
//! call-language.md, "Protocol methods"). The ones that ride any session are
//! [`aspis_call::protocol`]'s.
//!
//! A body has no tail, so octets after its fields are malformed. The one
//! reply ends in a tail, for fields that later minors of `aspis.rpc` add.

use idl_rt::{
    view::Unknown,
    wire::{DecodeCx, EncodeError, Mode, Reader, Tail, Writer, nonzero, nonzero_enc},
};

use crate::{Error, end, field};

/// The most octets that one `export_read` asks for.
pub const MAX_READ: u32 = 65_536;

/// A method between network servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum PeerMethod {
    /// From the importer to the exporter: it has given up this many of the
    /// times that an export was sent to it.
    ExportRelease = 0xFF05,
    /// From the importer: a part of an immutable memory object.
    ExportRead = 0xFF06,
    /// From the exporter: what it exported is gone.
    ExportEnded = 0xFF07,
    /// The first message of each end on a connection. The number is Claude's
    /// default, as the whole method is.
    PeerHello = 0xFF0A,
}

impl PeerMethod {
    pub const ALL: [PeerMethod; 4] = [
        PeerMethod::ExportRelease,
        PeerMethod::ExportRead,
        PeerMethod::ExportEnded,
        PeerMethod::PeerHello,
    ];

    /// The method with this number, if it is one of these.
    pub fn from_number(method: u16) -> Option<PeerMethod> {
        PeerMethod::ALL.into_iter().find(|m| m.number() == method)
    }

    pub fn number(self) -> u16 {
        self as u16
    }

    /// The name that text forms use under `aspis.rpc`.
    pub fn name(self) -> &'static str {
        match self {
            PeerMethod::ExportRelease => "export_release",
            PeerMethod::ExportRead => "export_read",
            PeerMethod::ExportEnded => "export_ended",
            PeerMethod::PeerHello => "peer_hello",
        }
    }

    /// Whether nobody answers it, so that it goes on a stream in one
    /// direction.
    pub fn one_way(self) -> bool {
        self != PeerMethod::ExportRead
    }
}

/// The body of one of these methods' requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRequest {
    ExportRelease {
        export: u64,
        /// How many times, never 0.
        delta: u32,
    },
    ExportRead {
        export: u64,
        offset: u64,
        /// 1 to [`MAX_READ`].
        length: u32,
    },
    ExportEnded {
        export: u64,
    },
    PeerHello {
        /// The sender's number for all that it holds of this peer. Any
        /// octets are one.
        holds: [u8; 16],
    },
}

impl PeerRequest {
    pub fn method(&self) -> PeerMethod {
        match self {
            PeerRequest::ExportRelease { .. } => PeerMethod::ExportRelease,
            PeerRequest::ExportRead { .. } => PeerMethod::ExportRead,
            PeerRequest::ExportEnded { .. } => PeerMethod::ExportEnded,
            PeerRequest::PeerHello { .. } => PeerMethod::PeerHello,
        }
    }

    /// Decodes a request's whole body. `caps` is how many capabilities came
    /// with it: none of these takes one.
    pub fn decode(method: PeerMethod, body: &[u8], caps: u8) -> Result<PeerRequest, Error> {
        let mut r = Reader::new(body);
        let request = match method {
            PeerMethod::ExportRelease => PeerRequest::ExportRelease {
                export: field(r.u64())?,
                delta: nonzero(field(r.u32())?).map_err(|_| Error::Delta)?,
            },
            PeerMethod::ExportRead => PeerRequest::ExportRead {
                export: field(r.u64())?,
                offset: field(r.u64())?,
                length: Some(field(r.u32())?)
                    .filter(|n| (1..=MAX_READ).contains(n))
                    .ok_or(Error::ReadLength)?,
            },
            PeerMethod::ExportEnded => PeerRequest::ExportEnded {
                export: field(r.u64())?,
            },
            PeerMethod::PeerHello => PeerRequest::PeerHello {
                holds: field(r.uuid())?,
            },
        };
        end(&r)?;
        no_caps(caps)?;
        Ok(request)
    }

    /// Writes the body. A release of nothing, or a read of a length that
    /// can't be asked for, is [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match *self {
            PeerRequest::ExportRelease { export, delta } => {
                w.u64(export)?;
                w.u32(nonzero_enc(delta)?)
            }
            PeerRequest::ExportRead {
                export,
                offset,
                length,
            } => {
                if !(1..=MAX_READ).contains(&length) {
                    return Err(EncodeError::Bounds);
                }
                w.u64(export)?;
                w.u64(offset)?;
                w.u32(length)
            }
            PeerRequest::ExportEnded { export } => w.u64(export),
            PeerRequest::PeerHello { holds } => w.put(&holds),
        }
    }
}

/// The body of the reply to `export_read`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReadReply<'a> {
    /// At most [`MAX_READ`] of them. Whether they are as many as were asked
    /// for is for the caller to check.
    pub octets: &'a [u8],
    /// Fields that a later minor adds, kept.
    pub unknown: Unknown<'a>,
}

impl<'a> ExportReadReply<'a> {
    /// Decodes a reply's whole body, which came with `caps` capabilities. It
    /// takes none.
    pub fn decode(body: &'a [u8], caps: u8) -> Result<ExportReadReply<'a>, Error> {
        let mut r = Reader::new(body);
        let octets = field(r.octets())?;
        let mut cx = DecodeCx::new(0, Mode::Tolerant, caps);
        let unknown = Tail::read_unknown(&mut r, &mut cx, 1).map_err(|_| Error::Tail)?;
        end(&r)?;
        if octets.len() > MAX_READ as usize {
            return Err(Error::TooLarge);
        }
        no_caps(caps)?;
        Ok(ExportReadReply { octets, unknown })
    }

    /// Writes the body.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.octets.len() > MAX_READ as usize {
            return Err(EncodeError::Bounds);
        }
        // Field 1 is required, so it is never in the tail.
        if self.unknown.first_tag().is_some_and(|t| t <= 1) {
            return Err(EncodeError::Unknown);
        }
        w.octets(self.octets)?;
        let mut tail = w.tail()?;
        tail.unknown(w, &self.unknown)?;
        tail.finish(w)
    }
}

fn no_caps(caps: u8) -> Result<(), Error> {
    if caps == 0 {
        Ok(())
    } else {
        Err(Error::Capabilities)
    }
}
