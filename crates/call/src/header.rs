// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The messages of kernel IPC (ADR 0064, rules 2 to 7; docs/design/
//! call-language.md, "Message types", "Word 0", "Flags", "The IPC
//! request", "Replies, errors and stream messages", "Cancel").
//!
//! Every message starts with word 0:
//!
//! | Octet | Field |
//! |---:|---|
//! | 0 | protocol version, 1 |
//! | 1 | type |
//! | 2 | informational flags: an unknown one is ignored, and kept |
//! | 3 | must-understand flags: an unknown one refuses the message |
//! | 4 | method, big-endian; 0 only on an error reply |
//! | 6 | header length in words |
//! | 7 | reserved, 0 |
//!
//! A request adds a deadline, a request ID and any extensions. A cancel
//! adds the canceled call's request ID, and has no body. The others are
//! word 0, then the body.
//!
//! [`Message::decode`] reads any of them, and its parts' `encode` write
//! them back. A sender that writes its body in place writes only the head
//! ([`RequestHead::encode`], [`ResponseHead::encode`]), then the body; a
//! spilled message's head takes the descriptor and writes it too.
//! [`ResponseHead::error_to`] makes the header of the error reply to any
//! request, refused or not.
//!
//! What a message means is the caller's: whether a server may be sent this
//! type at all, whether an all-zero request ID came from the kernel,
//! whether a deadline has passed, and whether an answer echoes the method
//! that was called.

use idl_rt::wire::{EncodeError, Reader, Writer};

use crate::{
    Error, MAX_CAPS, MAX_HEADER_WORDS, VERSION, end, extension::Extensions, field, spill::SpillRef,
};

/// A word's octets.
pub const WORD: usize = 8;
/// The words of a request's header without extensions.
pub const REQUEST_WORDS: u8 = 4;
/// The words of every answer's header: word 0.
pub const RESPONSE_WORDS: u8 = 1;
/// The words of a cancel, which is only a header.
pub const CANCEL_WORDS: u8 = 3;

/// The message type codes.
pub mod kind {
    pub const REQUEST: u8 = 1;
    pub const REPLY: u8 = 2;
    pub const ERROR: u8 = 3;
    pub const CANCEL: u8 = 4;
    pub const ITEM: u8 = 5;
    pub const END: u8 = 6;
}

/// The must-understand flags, octet 3.
const SPILLED: u8 = 0x01;
const STREAM: u8 = 0x02;

/// The informational flags, octet 2 of every message. A receiver ignores
/// the ones it doesn't know (ADR 0064, rule 4); they are kept for
/// re-encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Info(pub u8);

impl Info {
    pub const NONE: Info = Info(0);
    /// The server answered from its reply cache. Set on a reply or an
    /// error reply.
    pub const REPLAYED: Info = Info(0x01);

    pub fn replayed(self) -> bool {
        self.0 & Info::REPLAYED.0 != 0
    }
}

/// A request ID: opaque, and compared only for equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestId(pub [u8; 16]);

impl RequestId {
    /// The ID of every request the kernel sends, and of no other.
    pub const KERNEL: RequestId = RequestId([0; 16]);
}

/// A message's body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body<'a> {
    /// The body's octets.
    Inline(&'a [u8]),
    /// The body is in the memory object that is the message's last
    /// capability.
    Spilled(SpillRef),
}

impl<'a> Body<'a> {
    /// Reads what follows a header of `header` octets.
    fn decode(octets: &'a [u8], spilled: bool, header: usize) -> Result<Body<'a>, Error> {
        if !spilled {
            return Ok(Body::Inline(octets));
        }
        let s = SpillRef::decode(octets)?;
        if !s.within_limit(header) {
            return Err(Error::TooLarge);
        }
        Ok(Body::Spilled(s))
    }

    /// The inline body's octets: none when it spilled.
    pub fn inline(&self) -> &'a [u8] {
        match self {
            Body::Inline(b) => b,
            Body::Spilled(_) => &[],
        }
    }

    /// The descriptor of a spilled body.
    pub fn spill(&self) -> Option<&SpillRef> {
        match self {
            Body::Inline(_) => None,
            Body::Spilled(s) => Some(s),
        }
    }

    pub fn is_spilled(&self) -> bool {
        self.spill().is_some()
    }

    /// How many of the `received` capabilities the body's own parameters
    /// name: all of them, less a spilled body's memory object. That is the
    /// last one, so this count is also its index.
    fn own_caps(&self, received: u8) -> Result<u8, Error> {
        if received > MAX_CAPS {
            return Err(Error::Capabilities);
        }
        match self {
            Body::Inline(_) => Ok(received),
            Body::Spilled(_) => received.checked_sub(1).ok_or(Error::Capabilities),
        }
    }
}

/// A request's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestHead<'a> {
    pub info: Info,
    pub method: u16,
    /// An absolute value of the node's virtual count, or 0 for none.
    pub deadline: u64,
    pub id: RequestId,
    pub extensions: Extensions<'a>,
}

impl RequestHead<'_> {
    /// The header's length in octets.
    pub fn octets(&self) -> usize {
        (usize::from(REQUEST_WORDS) + self.extensions.words()) * WORD
    }

    /// Writes the header. The body follows it; for a body that spilled,
    /// this writes the descriptor `spill` too, and the message is whole.
    /// Method 0, and a spilled body that makes the message longer than
    /// [`MAX_MESSAGE`](crate::MAX_MESSAGE), are [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>, spill: Option<&SpillRef>) -> Result<(), EncodeError> {
        // `Extensions` holds at most 28 words, so this fits.
        let words = u8::try_from(self.octets() / WORD).map_err(|_| EncodeError::Bounds)?;
        let flags = spill_flag(spill, self.octets())?;
        word0(w, kind::REQUEST, self.info, flags, self.method, words)?;
        w.u64(self.deadline)?;
        w.put(&self.id.0)?;
        w.put(self.extensions.octets())?;
        spill.map_or(Ok(()), |s| s.encode(w))
    }
}

/// A request: a call, or a one-way message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub head: RequestHead<'a>,
    pub body: Body<'a>,
}

impl Request<'_> {
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.head.encode(w, self.body.spill())?;
        w.put(self.body.inline())
    }

    /// How many capabilities the body's parameters name, of the `received`
    /// that came with the request. A spilled body's memory object is the
    /// one after them.
    pub fn own_caps(&self, received: u8) -> Result<u8, Error> {
        self.body.own_caps(received)
    }
}

/// What an answer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// A method's results. With `stream`, it opens a stream, and its body
    /// starts with a [`StreamOpen`](crate::stream::StreamOpen).
    Reply { stream: bool },
    /// An error envelope (`idl_rt::envelope`).
    Error,
    /// A [`StreamBatch`](crate::stream::StreamBatch).
    Item,
    /// A [`StreamEnd`](crate::stream::StreamEnd).
    End,
}

impl Answer {
    fn code(self) -> u8 {
        match self {
            Answer::Reply { .. } => kind::REPLY,
            Answer::Error => kind::ERROR,
            Answer::Item => kind::ITEM,
            Answer::End => kind::END,
        }
    }

    /// Whether its body may spill.
    fn spills(self) -> bool {
        matches!(self, Answer::Reply { .. } | Answer::Item)
    }
}

/// An answer's header: word 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseHead {
    pub answer: Answer,
    pub info: Info,
    /// The method of the request it answers. Only an error reply's may be
    /// 0: the request's method was 0 or missing.
    pub method: u16,
}

impl ResponseHead {
    /// The header's length in octets.
    pub const OCTETS: usize = RESPONSE_WORDS as usize * WORD;

    /// The header of an error reply to `request`, the octets of a message
    /// that may be refused, or not decoded yet. It echoes the method
    /// ([`peek`]), or 0 when that is 0 or the octets end before it does, so
    /// a server can answer every request.
    pub fn error_to(request: &[u8]) -> ResponseHead {
        ResponseHead {
            answer: Answer::Error,
            info: Info::NONE,
            method: peek(request).map_or(0, |p| p.method),
        }
    }

    /// Writes the header. The body follows it; for a body that spilled,
    /// this writes the descriptor `spill` too, and the message is whole.
    /// Each of these is [`EncodeError::Bounds`]: method 0 on anything but
    /// an error reply; a spill on an error reply or a stream end; and a
    /// spilled body that makes the message longer than
    /// [`MAX_MESSAGE`](crate::MAX_MESSAGE).
    pub fn encode(&self, w: &mut Writer<'_>, spill: Option<&SpillRef>) -> Result<(), EncodeError> {
        if spill.is_some() && !self.answer.spills() {
            return Err(EncodeError::Bounds);
        }
        let mut flags = spill_flag(spill, ResponseHead::OCTETS)?;
        if self.answer == (Answer::Reply { stream: true }) {
            flags |= STREAM;
        }
        let code = self.answer.code();
        word0(w, code, self.info, flags, self.method, RESPONSE_WORDS)?;
        spill.map_or(Ok(()), |s| s.encode(w))
    }
}

/// A server's answer: a reply, an error reply, a stream item or a stream
/// end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response<'a> {
    pub head: ResponseHead,
    pub body: Body<'a>,
}

impl Response<'_> {
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.head.encode(w, self.body.spill())?;
        w.put(self.body.inline())
    }

    /// How many capabilities the body's parameters name, of the `received`
    /// that came with the answer. Only a reply's body names any: a stream
    /// item carries at most its spilled body's memory object, and an error
    /// reply or a stream end carries nothing.
    pub fn own_caps(&self, received: u8) -> Result<u8, Error> {
        let own = self.body.own_caps(received)?;
        if own > 0 && !matches!(self.head.answer, Answer::Reply { .. }) {
            return Err(Error::Capabilities);
        }
        Ok(own)
    }
}

/// A cancel: advice that the caller of a request has stopped waiting. It
/// carries no capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancel {
    /// No flag is defined for a cancel yet.
    pub info: Info,
    /// The canceled request's method.
    pub method: u16,
    /// The canceled request's ID.
    pub id: RequestId,
}

impl Cancel {
    /// A cancel's length in octets.
    pub const LEN: usize = CANCEL_WORDS as usize * WORD;

    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let code = kind::CANCEL;
        word0(w, code, self.info, 0, self.method, CANCEL_WORDS)?;
        w.put(&self.id.0)
    }

    /// Checks that none of the `received` capabilities came with it:
    /// always 0, or a refusal.
    pub fn own_caps(&self, received: u8) -> Result<u8, Error> {
        if received == 0 {
            Ok(0)
        } else {
            Err(Error::Capabilities)
        }
    }
}

/// Any message on kernel IPC: the grammar's `ipc-message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message<'a> {
    Request(Request<'a>),
    Response(Response<'a>),
    Cancel(Cancel),
}

impl<'a> Message<'a> {
    /// Decodes a whole message. The version comes first: nothing else is
    /// checked in a message of a version this crate doesn't know.
    pub fn decode(octets: &'a [u8]) -> Result<Message<'a>, Error> {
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

        let (known, min, max) = match code {
            kind::REQUEST => (SPILLED, REQUEST_WORDS, MAX_HEADER_WORDS),
            kind::REPLY => (SPILLED | STREAM, RESPONSE_WORDS, RESPONSE_WORDS),
            kind::ITEM => (SPILLED, RESPONSE_WORDS, RESPONSE_WORDS),
            kind::ERROR | kind::END => (0, RESPONSE_WORDS, RESPONSE_WORDS),
            kind::CANCEL => (0, CANCEL_WORDS, CANCEL_WORDS),
            _ => return Err(Error::Type),
        };
        // Only must-understand flags refuse a message (ADR 0064, rule 4).
        if flags & !known != 0 {
            return Err(Error::Flags);
        }
        if !method_allowed(code, method) {
            return Err(Error::Method);
        }
        if !(min..=max).contains(&words) {
            return Err(Error::HeaderWords);
        }
        if reserved != 0 {
            return Err(Error::Reserved);
        }
        // The rest of the header, then the body.
        let header = usize::from(words) * WORD;
        let mut head = Reader::new(field(r.take(header - WORD))?);
        let rest = octets.get(header..).unwrap_or(&[]);
        let spilled = flags & SPILLED != 0;

        let answer = match code {
            kind::REQUEST => {
                let deadline = field(head.u64())?;
                let id = RequestId(field(head.uuid())?);
                let at = head.pos();
                let blocks = header - WORD - at;
                let extensions = Extensions::decode(field(head.take(blocks))?)?;
                return Ok(Message::Request(Request {
                    head: RequestHead {
                        info,
                        method,
                        deadline,
                        id,
                        extensions,
                    },
                    body: Body::decode(rest, spilled, header)?,
                }));
            }
            kind::CANCEL => {
                let id = RequestId(field(head.uuid())?);
                end(&Reader::new(rest))?;
                return Ok(Message::Cancel(Cancel { info, method, id }));
            }
            kind::REPLY => Answer::Reply {
                stream: flags & STREAM != 0,
            },
            kind::ERROR => Answer::Error,
            kind::ITEM => Answer::Item,
            _ => Answer::End,
        };
        Ok(Message::Response(Response {
            head: ResponseHead {
                answer,
                info,
                method,
            },
            body: Body::decode(rest, spilled, header)?,
        }))
    }

    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Message::Request(m) => m.encode(w),
            Message::Response(m) => m.encode(w),
            Message::Cancel(m) => m.encode(w),
        }
    }

    /// How many capabilities the body's parameters name, of the `received`
    /// that came with the message: [`Request::own_caps`],
    /// [`Response::own_caps`] or [`Cancel::own_caps`]. A receiver checks
    /// it, since `decode` sees no capabilities.
    pub fn own_caps(&self, received: u8) -> Result<u8, Error> {
        match self {
            Message::Request(m) => m.own_caps(received),
            Message::Response(m) => m.own_caps(received),
            Message::Cancel(m) => m.own_caps(received),
        }
    }
}

/// What [`peek`] reads, unchecked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peek {
    /// The message type's code ([`kind`]), or any other octet.
    pub code: u8,
    /// The method. A request's may be 0, which an error reply echoes.
    pub method: u16,
}

/// Reads a message's type and method, and refuses nothing. It is for the
/// error reply to a request that [`Message::decode`] refuses, or that a
/// server refuses before it decodes: the reply echoes the method
/// ([`ResponseHead::error_to`]). None if the octets end before the method
/// does.
///
/// It reads the same octets whatever the protocol version. Word 0, with the
/// version, the type and the method, is common to every message (ADR 0064,
/// rule 4), so a request of a version this crate doesn't know has its
/// method there too. Nothing else of such a message is read.
pub fn peek(octets: &[u8]) -> Option<Peek> {
    let mut r = Reader::new(octets);
    r.u8().ok()?;
    let code = r.u8().ok()?;
    r.u16().ok()?;
    let method = r.u16().ok()?;
    Some(Peek { code, method })
}

/// The spilled flag for a message with a header of `header` octets, if its
/// body spilled and is within the limit.
fn spill_flag(spill: Option<&SpillRef>, header: usize) -> Result<u8, EncodeError> {
    match spill {
        None => Ok(0),
        Some(s) if s.within_limit(header) => Ok(SPILLED),
        Some(_) => Err(EncodeError::Bounds),
    }
}

/// Whether a message of type `code` may carry `method`. Method 0 is for an
/// error reply only, to a request whose method is 0 or missing.
fn method_allowed(code: u8, method: u16) -> bool {
    method != 0 || code == kind::ERROR
}

/// Writes word 0.
fn word0(
    w: &mut Writer<'_>,
    code: u8,
    info: Info,
    flags: u8,
    method: u16,
    words: u8,
) -> Result<(), EncodeError> {
    if !method_allowed(code, method) {
        return Err(EncodeError::Bounds);
    }
    w.put(&[VERSION, code, info.0, flags])?;
    w.u16(method)?;
    w.put(&[words, 0])
}
