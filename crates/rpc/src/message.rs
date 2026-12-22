// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The messages in a frame (ADR 0064, rules 4, 6 and 12; docs/design/
//! call-language.md, "The RPC request", "Replies, errors and stream
//! messages").
//!
//! Word 0 is that of kernel IPC ([`aspis_call::header`]). A request differs
//! in two words: word 1 is the time that is left, not an absolute count, and
//! word 4 is the session ID. An answer is word 0 and its body, on both. There
//! is no cancel, and nothing spills.

use core::num::NonZeroU64;

use aspis_call::{
    MAX_HEADER_WORDS, VERSION,
    extension::Extensions,
    header::{Answer, Info, RESPONSE_WORDS, RequestId, ResponseHead, WORD, kind},
};
use idl_rt::{
    error::Outcome,
    wire::{EncodeError, Reader, Writer},
};

use crate::{Error, field};

/// The words of a request's header without extensions.
pub const REQUEST_WORDS: u8 = aspis_call::header::REQUEST_WORDS + 1;

/// The most octets of extensions that a request carries between nodes: a
/// word fewer than on kernel IPC, for the session ID.
pub const MAX_EXTENSIONS: usize = (MAX_HEADER_WORDS - REQUEST_WORDS) as usize * WORD;

/// The one must-understand flag there is between nodes, on a reply.
const STREAM: u8 = 0x02;

/// What a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    Request,
    Answer(Answer),
}

impl Type {
    /// Whether it can carry capabilities: a request, or a method's results.
    pub fn takes_caps(self) -> bool {
        matches!(self, Type::Request | Type::Answer(Answer::Reply { .. }))
    }
}

/// Word 0, checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word0 {
    pub ty: Type,
    pub info: Info,
    /// 0 only on an error reply.
    pub method: u16,
    /// The header's length in words.
    pub words: u8,
}

impl Word0 {
    /// The header's length in octets.
    pub fn header(&self) -> usize {
        usize::from(self.words) * WORD
    }

    /// Reads the first word of `octets`. The version comes first: nothing
    /// else is checked in a message of another.
    pub fn decode(octets: &[u8]) -> Result<Word0, Error> {
        let mut r = Reader::new(octets);
        if field(r.u8())? != VERSION {
            return Err(Error::Version);
        }
        let code = field(r.u8())?;
        let info = Info(field(r.u8())?);
        let flags = field(r.u8())?;
        let method = field(r.u16())?;
        let words = field(r.u8())?;
        let reserved = field(r.u8())?;

        let ty = match code {
            kind::REQUEST => Type::Request,
            kind::REPLY => Type::Answer(Answer::Reply {
                stream: flags & STREAM != 0,
            }),
            kind::ERROR => Type::Answer(Answer::Error),
            kind::ITEM => Type::Answer(Answer::Item),
            kind::END => Type::Answer(Answer::End),
            _ => return Err(Error::Type),
        };
        let known = if code == kind::REPLY { STREAM } else { 0 };
        if flags & !known != 0 {
            return Err(Error::Flags);
        }
        if !method_allowed(ty, method) {
            return Err(Error::Method);
        }
        let allowed = match ty {
            Type::Request => REQUEST_WORDS..=MAX_HEADER_WORDS,
            Type::Answer(_) => RESPONSE_WORDS..=RESPONSE_WORDS,
        };
        if !allowed.contains(&words) {
            return Err(Error::HeaderWords);
        }
        if reserved != 0 {
            return Err(Error::Reserved);
        }
        Ok(Word0 {
            ty,
            info,
            method,
            words,
        })
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if !method_allowed(self.ty, self.method) {
            return Err(EncodeError::Bounds);
        }
        let (code, flags) = match self.ty {
            Type::Request => (kind::REQUEST, 0),
            Type::Answer(Answer::Reply { stream: false }) => (kind::REPLY, 0),
            Type::Answer(Answer::Reply { stream: true }) => (kind::REPLY, STREAM),
            Type::Answer(Answer::Error) => (kind::ERROR, 0),
            Type::Answer(Answer::Item) => (kind::ITEM, 0),
            Type::Answer(Answer::End) => (kind::END, 0),
        };
        w.put(&[VERSION, code, self.info.0, flags])?;
        w.u16(self.method)?;
        w.put(&[self.words, 0])
    }
}

/// Method 0 is for an error reply only, to a request whose method is 0 or
/// missing.
fn method_allowed(ty: Type, method: u16) -> bool {
    method != 0 || ty == Type::Answer(Answer::Error)
}

/// A request's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestHead<'a> {
    pub info: Info,
    pub method: u16,
    /// The nanoseconds until the deadline.
    pub remaining: NonZeroU64,
    /// Never all zero.
    pub id: RequestId,
    /// The session, by the number that the node which serves it gave it. 0
    /// is that node's network server itself.
    pub session: u64,
    /// At most [`MAX_EXTENSIONS`] octets.
    pub extensions: Extensions<'a>,
}

impl<'a> RequestHead<'a> {
    /// The header's length in octets.
    pub fn octets(&self) -> usize {
        usize::from(REQUEST_WORDS) * WORD + self.extensions.octets().len()
    }

    /// Decodes a request's whole header, word 0 to its last extension.
    pub fn decode(header: &'a [u8]) -> Result<RequestHead<'a>, Error> {
        let first = Word0::decode(header)?;
        if first.ty != Type::Request {
            return Err(Error::Type);
        }
        match header.len() {
            n if n < first.header() => return Err(Error::Truncated),
            n if n > first.header() => return Err(Error::Trailing),
            _ => {}
        }
        let mut r = Reader::new(header);
        field(r.take(WORD))?;
        let remaining = NonZeroU64::new(field(r.u64())?).ok_or(Error::Remaining)?;
        let id = RequestId(field(r.uuid())?);
        let session = field(r.u64())?;
        let blocks = field(r.take(header.len().saturating_sub(r.pos())))?;
        let extensions = Extensions::decode(blocks).map_err(extension)?;
        // Last, since the grammar takes it.
        if id == RequestId::KERNEL {
            return Err(Error::RequestId);
        }
        Ok(RequestHead {
            info: first.info,
            method: first.method,
            remaining,
            id,
            session,
            extensions,
        })
    }

    /// Writes the header. Method 0, a request ID of all zeros and too many
    /// extensions are [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.id == RequestId::KERNEL || self.extensions.octets().len() > MAX_EXTENSIONS {
            return Err(EncodeError::Bounds);
        }
        let words = u8::try_from(self.octets() / WORD).map_err(|_| EncodeError::Bounds)?;
        Word0 {
            ty: Type::Request,
            info: self.info,
            method: self.method,
            words,
        }
        .encode(w)?;
        w.u64(self.remaining.get())?;
        w.put(&self.id.0)?;
        w.u64(self.session)?;
        w.put(self.extensions.octets())
    }
}

/// A refused extension, by this crate's names.
fn extension(e: aspis_call::Error) -> Error {
    match e {
        aspis_call::Error::CriticalExtension => Error::CriticalExtension,
        aspis_call::Error::TraceContext => Error::TraceContext,
        aspis_call::Error::HeaderWords => Error::HeaderWords,
        _ => Error::Extension,
    }
}

/// A message's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Head<'a> {
    Request(RequestHead<'a>),
    /// Word 0, as on kernel IPC.
    Answer(ResponseHead),
}

impl Head<'_> {
    pub fn ty(&self) -> Type {
        match self {
            Head::Request(_) => Type::Request,
            Head::Answer(h) => Type::Answer(h.answer),
        }
    }

    pub fn method(&self) -> u16 {
        match self {
            Head::Request(h) => h.method,
            Head::Answer(h) => h.method,
        }
    }

    /// The header's length in octets.
    pub fn octets(&self) -> usize {
        match self {
            Head::Request(h) => h.octets(),
            Head::Answer(_) => ResponseHead::OCTETS,
        }
    }

    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Head::Request(h) => h.encode(w),
            Head::Answer(h) => Word0 {
                ty: Type::Answer(h.answer),
                info: h.info,
                method: h.method,
                words: RESPONSE_WORDS,
            }
            .encode(w),
        }
    }
}

/// A whole message: the grammar's `rpc-message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    pub head: Head<'a>,
    /// All of the body, as the binding that made it wrote it.
    pub body: &'a [u8],
}

impl<'a> Message<'a> {
    /// Decodes a whole message.
    pub fn decode(octets: &'a [u8]) -> Result<Message<'a>, Error> {
        let first = Word0::decode(octets)?;
        let (header, body) = octets
            .split_at_checked(first.header())
            .ok_or(Error::Truncated)?;
        let head = match first.ty {
            Type::Request => Head::Request(RequestHead::decode(header)?),
            Type::Answer(answer) => Head::Answer(ResponseHead {
                answer,
                info: first.info,
                method: first.method,
            }),
        };
        Ok(Message { head, body })
    }
}

/// The outcome of an error reply: the first octet of its envelope, which is
/// all that a network server reads of any body. None if it says none.
pub fn error_outcome(envelope: &[u8]) -> Option<Outcome> {
    Outcome::from_u8(*envelope.first()?)
}
