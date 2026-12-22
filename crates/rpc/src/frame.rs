// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Frames: one message on a QUIC stream (ADR 0064, rule 12; docs/design/
//! call-language.md, "QUIC framing").
//!
//! | Octet | Field |
//! |---:|---|
//! | 0 | the octets that follow, u32 |
//! | 4 | the number of capabilities, 0 to 3 |
//! | 5 | three reserved octets, 0 |
//! | 8 | a descriptor for each capability ([`CapDesc`]) |
//! | then | the message ([`crate::message`]) |
//!
//! **The head comes first.** [`HeadReader`] takes the octets as they come, in
//! pieces of any size, up to and with the message's first word: at most
//! [`FrameHead::MAX_LEN`] octets, in a place of its own. It checks each part
//! as soon as it is there. Only then does its caller know how long the
//! message is, and that the length is within the limit, and only then does it
//! need a place for the rest.

use aspis_call::{MAX_MESSAGE, header::WORD};
use idl_rt::wire::{EncodeError, Reader, Writer};

use crate::{
    Error, MAX_HEADER,
    cap::{CapDesc, Caps, MAX_CAPS},
    field,
    message::{Head, Message, Word0},
};

/// The octets of the frame's length.
const LENGTH: usize = 4;
/// The octets in front of the descriptors.
const FIXED: usize = 8;

/// The longest frame, less its length's own octets: the grammar's bound for
/// `frame-length`.
pub const MAX_FRAME: u32 = (FIXED - LENGTH + MAX_CAPS * CapDesc::LEN) as u32 + MAX_MESSAGE;

/// What a frame says in front of its message's second word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHead {
    caps: Caps,
    word: [u8; WORD],
    first: Word0,
    message: u32,
}

impl FrameHead {
    /// The most octets that it takes.
    pub const MAX_LEN: usize = FIXED + MAX_CAPS * CapDesc::LEN + WORD;

    pub fn caps(&self) -> &Caps {
        &self.caps
    }

    /// The message's first word, which is part of the message.
    pub fn first(&self) -> &Word0 {
        &self.first
    }

    /// The first word's octets, which the reader has taken from the stream.
    pub fn first_octets(&self) -> &[u8; WORD] {
        &self.word
    }

    /// The whole message's octets, the first word among them.
    pub fn message_len(&self) -> usize {
        self.message as usize
    }

    /// The body's octets.
    pub fn body_len(&self) -> usize {
        self.message_len().saturating_sub(self.first.header())
    }

    /// The octets of this frame that are still to come.
    pub fn rest(&self) -> usize {
        self.message_len().saturating_sub(WORD)
    }
}

/// How far a [`HeadReader`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Waits for the frame's length.
    Length,
    /// Waits for the number of capabilities.
    Count {
        length: u32,
    },
    /// Waits for descriptors, `left` of them, and then for the message, of
    /// this length.
    Caps {
        left: u8,
        message: u32,
    },
    /// Waits for the message's first word.
    Word {
        message: u32,
    },
    Done(FrameHead),
    Refused(Error),
}

/// Reads a frame's head, in pieces of any size.
#[derive(Debug, Clone)]
pub struct HeadReader {
    /// The longest body that is admitted.
    limit: u32,
    step: Step,
    /// The part that is read now, and how much of it is there.
    part: [u8; CapDesc::LEN],
    have: usize,
    caps: Caps,
}

impl HeadReader {
    /// A reader for one frame whose body is at most `limit` octets. The
    /// protocol's own limit, [`MAX_MESSAGE`] for the whole message, always
    /// holds too.
    pub const fn new(limit: u32) -> HeadReader {
        HeadReader {
            limit,
            step: Step::Length,
            part: [0; CapDesc::LEN],
            have: 0,
            caps: Caps::NONE,
        }
    }

    /// Takes what it needs from the front of `octets`: how many it took, and
    /// the head once it is whole. The octets after those are the message's
    /// second word and the rest. After a refusal it takes nothing more, and
    /// says the same again.
    pub fn read(&mut self, octets: &[u8]) -> Result<(usize, Option<FrameHead>), Error> {
        let mut taken = 0;
        loop {
            let want = match self.step {
                Step::Length | Step::Count { .. } => LENGTH,
                Step::Caps { .. } => CapDesc::LEN,
                Step::Word { .. } => WORD,
                Step::Done(head) => return Ok((taken, Some(head))),
                Step::Refused(e) => return Err(e),
            };
            let missing = want.saturating_sub(self.have);
            let more = octets.get(taken..).unwrap_or(&[]);
            let more = more.get(..missing).unwrap_or(more);
            for (to, from) in self.part.iter_mut().skip(self.have).zip(more) {
                *to = *from;
            }
            self.have += more.len();
            taken += more.len();
            if more.len() < missing {
                return Ok((taken, None));
            }
            self.have = 0;
            self.step = match self.next() {
                Ok(step) => step,
                Err(e) => Step::Refused(e),
            };
        }
    }

    /// The longest message that is admitted, whatever its header's length.
    fn longest(&self) -> u32 {
        self.limit.saturating_add(MAX_HEADER).min(MAX_MESSAGE)
    }

    /// Checks the part that is there now, and says what comes next.
    fn next(&mut self) -> Result<Step, Error> {
        let mut r = Reader::new(&self.part);
        match self.step {
            Step::Length => {
                let length = field(r.u32())?;
                // Whatever the number of capabilities turns out to be.
                if length > self.longest().saturating_add(MAX_FRAME - MAX_MESSAGE) {
                    return Err(Error::TooLarge);
                }
                Ok(Step::Count { length })
            }
            Step::Count { length } => {
                let count = field(r.u8())?;
                if usize::from(count) > MAX_CAPS {
                    return Err(Error::CapCount);
                }
                if field(r.take(3))? != [0; 3] {
                    return Err(Error::FrameReserved);
                }
                let before = (FIXED - LENGTH) as u32 + u32::from(count) * CapDesc::LEN as u32;
                let message = length
                    .checked_sub(before)
                    .filter(|&m| m >= WORD as u32)
                    .ok_or(Error::Truncated)?;
                if message > self.longest() {
                    return Err(Error::TooLarge);
                }
                Ok(after_caps(count, message))
            }
            Step::Caps { left, message } => {
                let d = CapDesc::read(&mut r)?;
                self.caps.push(d).ok_or(Error::CapCount)?;
                Ok(after_caps(left.saturating_sub(1), message))
            }
            Step::Word { message } => {
                let octets = field(r.take(WORD))?;
                let first = Word0::decode(octets)?;
                let mut word = [0; WORD];
                word.copy_from_slice(octets);
                let body = (message as usize)
                    .checked_sub(first.header())
                    .ok_or(Error::Truncated)?;
                if body > self.limit as usize {
                    return Err(Error::TooLarge);
                }
                if !self.caps.is_empty() && !first.ty.takes_caps() {
                    return Err(Error::Capabilities);
                }
                Ok(Step::Done(FrameHead {
                    caps: self.caps,
                    word,
                    first,
                    message,
                }))
            }
            step @ (Step::Done(_) | Step::Refused(_)) => Ok(step),
        }
    }
}

/// What a reader waits for once `left` descriptors are still to come.
fn after_caps(left: u8, message: u32) -> Step {
    if left == 0 {
        Step::Word { message }
    } else {
        Step::Caps { left, message }
    }
}

/// A whole frame: the grammar's `rpc-frame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub caps: Caps,
    pub message: Message<'a>,
}

impl<'a> Frame<'a> {
    /// Decodes a whole frame whose body is at most `limit` octets.
    pub fn decode(octets: &'a [u8], limit: u32) -> Result<Frame<'a>, Error> {
        let (taken, head) = HeadReader::new(limit).read(octets)?;
        let head = head.ok_or(Error::Truncated)?;
        let start = taken.saturating_sub(WORD);
        let message = octets.get(start..).unwrap_or(&[]);
        if message.len() < head.message_len() {
            return Err(Error::Truncated);
        }
        if message.len() > head.message_len() {
            return Err(Error::Trailing);
        }
        Ok(Frame {
            caps: *head.caps(),
            message: Message::decode(message)?,
        })
    }

    /// Writes the frame.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        Front {
            caps: self.caps,
            head: self.message.head,
            body: self.message.body.len(),
        }
        .encode(w)?;
        w.put(self.message.body)
    }
}

/// All of a frame that stands in front of the body, for a sender whose body
/// is somewhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Front<'a> {
    pub caps: Caps,
    pub head: Head<'a>,
    /// The octets of the body, which follows.
    pub body: usize,
}

impl Front<'_> {
    /// The most octets that it takes.
    pub const MAX_LEN: usize = FIXED + MAX_CAPS * CapDesc::LEN + MAX_HEADER as usize;

    /// Its length in octets, the frame's length field among them.
    pub fn octets(&self) -> usize {
        FIXED + self.caps.octets() + self.head.octets()
    }

    /// Writes it. A message over [`MAX_MESSAGE`], and capabilities on a
    /// message that can't carry any, are [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if !self.caps.is_empty() && !self.head.ty().takes_caps() {
            return Err(EncodeError::Bounds);
        }
        let message = self
            .head
            .octets()
            .checked_add(self.body)
            .filter(|&n| n <= MAX_MESSAGE as usize)
            .ok_or(EncodeError::Bounds)?;
        // Within the bound of `MAX_FRAME`, so it fits.
        let length = (FIXED - LENGTH + self.caps.octets()).saturating_add(message);
        w.u32(u32::try_from(length).map_err(|_| EncodeError::Bounds)?)?;
        w.put(&[self.caps.count(), 0, 0, 0])?;
        for d in self.caps.iter() {
            d.encode(w)?;
        }
        self.head.encode(w)
    }
}
