// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! From kernel IPC to RPC, and from RPC to kernel IPC (ADR 0064, rule 13;
//! docs/design/call-language.md, "What network servers translate").
//!
//! These functions have the message, the direction, and the descriptors that
//! stand for its capabilities. They change three things:
//!
//! - word 0's header length, by the one word that only a request between
//!   nodes has, and its spilled bit, which only kernel IPC has;
//! - word 1: an absolute deadline here, the time that is left there;
//! - word 4, the session ID, which is there and not here.
//!
//! The method, the request ID, every other flag, the extensions and the body
//! stay as they are. **No body is an argument here,** but for its length, and
//! where it is.
//!
//! A message that goes out: [`request_out`] or [`answer_out`], then
//! [`Front::encode`], then the body. One that comes in: [`request_in`] or
//! [`answer_in`], then [`Incoming::encode`], then the body, if it is inline.

use core::num::NonZeroU64;

use aspis_call::{
    MAX_CAPS, MAX_INLINE, MAX_MESSAGE,
    extension::Extensions,
    header::{self as ipc, Answer, Body, RequestId, ResponseHead},
    spill::SpillRef,
};
use idl_rt::wire::{EncodeError, Writer};

use crate::{
    Error,
    cap::Caps,
    frame::Front,
    message::{Head, MAX_EXTENSIONS, RequestHead, Type},
};

/// A message of kernel IPC that goes to another node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outgoing<'a> {
    /// All of its frame but the body.
    pub front: Front<'a>,
    /// Where its body is: in the message, or in the memory object that was
    /// its last capability. In the frame, it follows the front either way.
    pub body: Body<'a>,
}

/// A request that a local client sent, for the session `session` of another
/// node, with `remaining` nanoseconds to go there
/// ([`deadline::to_send`](crate::deadline::to_send)).
///
/// `received` is how many capabilities came with it, the memory object of a
/// spilled body among them, and `caps` the descriptors of the others.
/// `limit` is the longest body that is sent.
pub fn request_out<'a>(
    request: &ipc::Request<'a>,
    received: u8,
    caps: Caps,
    session: u64,
    remaining: NonZeroU64,
    limit: u32,
) -> Result<Outgoing<'a>, Error> {
    let own = request.own_caps(received);
    let h = &request.head;
    if h.id == RequestId::KERNEL {
        return Err(Error::RequestId);
    }
    if h.extensions.octets().len() > MAX_EXTENSIONS {
        return Err(Error::HeaderFull);
    }
    let head = Head::Request(RequestHead {
        info: h.info,
        method: h.method,
        remaining,
        id: h.id,
        session,
        extensions: h.extensions,
    });
    outgoing(head, request.body, own, caps, limit)
}

/// An answer that a local manager gave, for a caller on another node. The
/// arguments are as for [`request_out`].
pub fn answer_out<'a>(
    response: &ipc::Response<'a>,
    received: u8,
    caps: Caps,
    limit: u32,
) -> Result<Outgoing<'a>, Error> {
    let own = response.own_caps(received);
    outgoing(Head::Answer(response.head), response.body, own, caps, limit)
}

fn outgoing<'a>(
    head: Head<'a>,
    body: Body<'a>,
    own: Result<u8, aspis_call::Error>,
    caps: Caps,
    limit: u32,
) -> Result<Outgoing<'a>, Error> {
    if own != Ok(caps.count()) {
        return Err(Error::Capabilities);
    }
    let length = match body {
        Body::Inline(b) => b.len(),
        Body::Spilled(s) => usize::try_from(s.length).map_err(|_| Error::TooLarge)?,
    };
    // A session ID may be the word that is too much for the protocol's own
    // limit.
    let whole = length.saturating_add(head.octets());
    if length > limit as usize || whole > MAX_MESSAGE as usize {
        return Err(Error::TooLarge);
    }
    let front = Front {
        caps,
        head,
        body: length,
    };
    Ok(Outgoing { front, body })
}

/// Where the body of a message that came from another node goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Behind the header.
    Inline,
    /// In a memory object, which is the message's last capability.
    Spilled,
}

/// A message's header on kernel IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcHead<'a> {
    Request(ipc::RequestHead<'a>),
    Answer(ResponseHead),
}

/// A message of another node that goes to a local manager or client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Incoming<'a> {
    pub head: IpcHead<'a>,
    pub place: Place,
    /// How long the body is.
    pub body: usize,
}

/// A request from another node, for a local manager: `head` and the length
/// of its body, with `caps` capabilities. `deadline` is the local count at
/// which its time ends ([`deadline::to_run`](crate::deadline::to_run)).
///
/// The session ID isn't in what comes out: it said which capability the
/// request goes to.
pub fn request_in<'a>(
    head: &RequestHead<'a>,
    body: usize,
    caps: u8,
    deadline: NonZeroU64,
) -> Result<Incoming<'a>, Error> {
    let extensions: Extensions<'a> = head.extensions;
    let head = ipc::RequestHead {
        info: head.info,
        method: head.method,
        deadline: deadline.get(),
        id: head.id,
        extensions,
    };
    Ok(Incoming {
        place: place(Type::Request, head.octets(), body, caps)?,
        head: IpcHead::Request(head),
        body,
    })
}

/// An answer from another node, for a local client.
pub fn answer_in(head: &ResponseHead, body: usize, caps: u8) -> Result<Incoming<'static>, Error> {
    Ok(Incoming {
        place: place(Type::Answer(head.answer), ResponseHead::OCTETS, body, caps)?,
        head: IpcHead::Answer(*head),
        body,
    })
}

/// Where a body goes that comes behind a header of `header` octets, beside
/// `caps` capabilities. The peer chose all of it, so what no honest one
/// sends is refused: the IDL's compiler leaves room for each body's memory
/// object.
fn place(ty: Type, header: usize, body: usize, caps: u8) -> Result<Place, Error> {
    if caps > MAX_CAPS || (caps > 0 && !ty.takes_caps()) {
        return Err(Error::Capabilities);
    }
    let whole = header.saturating_add(body);
    if whole <= MAX_INLINE {
        return Ok(Place::Inline);
    }
    if whole > MAX_MESSAGE as usize {
        return Err(Error::TooLarge);
    }
    let spills = !matches!(ty, Type::Answer(Answer::Error | Answer::End));
    if !spills || caps == MAX_CAPS {
        return Err(Error::NoSpill);
    }
    Ok(Place::Spilled)
}

impl Incoming<'_> {
    /// Writes the message's header, and the descriptor of a body that
    /// spilled. A body that is inline follows.
    ///
    /// `spill` says where the body is in its memory object, just when
    /// [`Incoming::place`] says that it is in one. Anything else, and another
    /// length, is [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>, spill: Option<&SpillRef>) -> Result<(), EncodeError> {
        let agrees = match (self.place, spill) {
            (Place::Inline, None) => true,
            (Place::Spilled, Some(s)) => s.length == self.body as u64,
            _ => false,
        };
        if !agrees {
            return Err(EncodeError::Bounds);
        }
        match &self.head {
            IpcHead::Request(h) => h.encode(w, spill),
            IpcHead::Answer(h) => h.encode(w, spill),
        }
    }
}
