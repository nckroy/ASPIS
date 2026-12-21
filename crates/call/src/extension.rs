// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Header extensions (ADR 0064, rule 10; docs/design/call-language.md,
//! "Header extensions").
//!
//! Extensions follow a request's fixed header. Each is a whole number of
//! words: a kind, the number of words after its first, then what the kind
//! defines. Bit 7 of the kind marks a critical one: a receiver that
//! doesn't know it refuses the request. Any other unknown kind is skipped,
//! and kept for re-encoding. Kind 0 is never assigned, and is malformed, so
//! a header of zeros isn't read as extensions.
//!
//! Protocol version 1 defines one kind, trace context. This crate carries
//! it and doesn't act on it: when it is set and sampled is D84's. Kind 2,
//! tracestate, is reserved without a layout, so it reads as unknown.

use idl_rt::wire::{EncodeError, Reader, Writer};

use crate::{
    Error, MAX_HEADER_WORDS, field,
    header::{REQUEST_WORDS, WORD},
};

/// The bit of a kind that marks it critical.
pub const CRITICAL: u8 = 0x80;
/// Trace context's kind.
pub const TRACE_CONTEXT: u8 = 0x01;
/// The most octets of extensions a request carries.
pub const MAX_LEN: usize = (MAX_HEADER_WORDS - REQUEST_WORDS) as usize * WORD;

/// W3C Trace Context's `traceparent`, version 0, in binary. Neither ID is
/// all zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext {
    flags: u8,
    trace_id: [u8; 16],
    parent_id: [u8; 8],
}

impl TraceContext {
    /// The block's length, 4 words.
    pub const LEN: usize = 32;
    /// The words after the block's first.
    const REST: u8 = 3;

    /// A trace context, or None if either ID is all zero, which no
    /// receiver accepts.
    pub fn new(flags: u8, trace_id: [u8; 16], parent_id: [u8; 8]) -> Option<TraceContext> {
        (trace_id != [0; 16] && parent_id != [0; 8]).then_some(TraceContext {
            flags,
            trace_id,
            parent_id,
        })
    }

    /// The trace-flags octet, with any bits this version doesn't name.
    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn trace_id(&self) -> &[u8; 16] {
        &self.trace_id
    }

    pub fn parent_id(&self) -> &[u8; 8] {
        &self.parent_id
    }

    /// Writes the extension block.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.put(&[TRACE_CONTEXT, TraceContext::REST, 0, self.flags])?;
        w.put(&[0; 4])?;
        w.put(&self.trace_id)?;
        w.put(&self.parent_id)
    }

    /// Reads a whole block of kind [`TRACE_CONTEXT`].
    fn decode(block: &[u8]) -> Result<TraceContext, Error> {
        let mut r = Reader::new(block);
        let mut read = || -> Result<_, idl_rt::wire::DecodeError> {
            let form = [r.u8()?, r.u8()?, r.u8()?];
            let flags = r.u8()?;
            let zero = r.u32()?;
            let trace_id = r.uuid()?;
            let parent_id = r.u64()?.to_be_bytes();
            Ok((form, flags, zero, trace_id, parent_id))
        };
        let (form, flags, zero, trace_id, parent_id) = read().map_err(|_| Error::TraceContext)?;
        if form != [TRACE_CONTEXT, TraceContext::REST, 0] || zero != 0 {
            return Err(Error::TraceContext);
        }
        TraceContext::new(flags, trace_id, parent_id).ok_or(Error::TraceContext)
    }
}

/// One extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extension<'a> {
    Trace(TraceContext),
    /// A kind this crate doesn't know, with its whole block.
    Unknown {
        kind: u8,
        block: &'a [u8],
    },
}

impl Extension<'_> {
    /// Whether a receiver must refuse the request: it is critical, and
    /// unknown.
    fn refused(&self) -> bool {
        matches!(self, Extension::Unknown { kind, .. } if kind & CRITICAL != 0)
    }
}

/// A request's extensions, checked and kept as they came.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Extensions<'a> {
    octets: &'a [u8],
}

impl<'a> Extensions<'a> {
    /// No extensions.
    pub const NONE: Extensions<'static> = Extensions { octets: &[] };

    /// Checks a request's extension blocks: from a message, or written by
    /// [`TraceContext::encode`]. An unknown critical kind is refused only
    /// when every block is well formed.
    pub fn decode(octets: &'a [u8]) -> Result<Extensions<'a>, Error> {
        if octets.len() > MAX_LEN {
            return Err(Error::HeaderWords);
        }
        let mut r = Reader::new(octets);
        let mut refused = false;
        while !r.is_empty() {
            refused |= next(&mut r)?.refused();
        }
        if refused {
            return Err(Error::CriticalExtension);
        }
        Ok(Extensions { octets })
    }

    /// The blocks' octets.
    pub fn octets(&self) -> &'a [u8] {
        self.octets
    }

    /// How many words of header they take.
    pub fn words(&self) -> usize {
        self.octets.len() / WORD
    }

    /// The extensions, in order.
    pub fn iter(&self) -> impl Iterator<Item = Extension<'a>> + use<'a> {
        let mut r = Reader::new(self.octets);
        // `decode` checked every block, so this ends only at their end.
        core::iter::from_fn(move || next(&mut r).ok())
    }

    /// The trace context. The grammar lets a kind repeat; the first one
    /// counts.
    pub fn trace(&self) -> Option<TraceContext> {
        self.iter().find_map(|e| match e {
            Extension::Trace(t) => Some(t),
            Extension::Unknown { .. } => None,
        })
    }
}

/// Reads one extension block.
fn next<'a>(r: &mut Reader<'a>) -> Result<Extension<'a>, Error> {
    let start = r.pos();
    let kind = field(r.u8())?;
    let rest = r.u8().map_err(|_| Error::Extension)?;
    let after = WORD - 2 + usize::from(rest) * WORD;
    r.take(after).map_err(|_| Error::Extension)?;
    let block = r.since(start);
    match kind {
        0 => Err(Error::Extension),
        TRACE_CONTEXT => Ok(Extension::Trace(TraceContext::decode(block)?)),
        _ => Ok(Extension::Unknown { kind, block }),
    }
}
