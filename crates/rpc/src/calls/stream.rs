// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One frame on one stream: written as quinn takes it, and read as it
//! comes.
//!
//! **Long frames can't block each other.** quinn gives a connection's credit
//! back when a stream is read. So a frame that nobody reads takes credit
//! that another may need to end. Three rules prevent that:
//!
//! 1. A short frame ([`SHORT`]) is read as it comes, always.
//! 2. A sender writes one long frame at a time on a connection, requests and
//!    answers in one order. The next begins when quinn has taken the whole
//!    of the one before, which it does only within the peer's credit.
//! 3. A receiver has one place for each peer ([`Place`]), gives it to one
//!    long frame at a time, and reads that one as it comes. Others wait
//!    unread.
//!
//! So whatever waits unread is behind a frame that needs no more credit, and
//! that frame always ends.

use alloc::vec;
use alloc::vec::Vec;

use aspis_quic::quinn_proto::{
    Connection, Dir, FinishError, ReadError, StreamId, VarInt, WriteError,
};
use idl_rt::wire::Writer;

use super::limits::{PIECE, SHORT};
use super::local::Local;
use crate::codes::Reset;
use crate::frame::{FrameHead, Front, HeadReader};
use crate::peers::LinkId;
use crate::{BODY_LIMIT, Error};

/// Where a frame's body is, when it isn't behind the front.
#[derive(Debug)]
pub(super) enum Rest<C> {
    None,
    /// In a client's memory object, from this octet.
    Memory(C, u64),
    /// In a worker's buffer.
    Worker(usize),
}

/// A frame that goes out.
#[derive(Debug)]
pub(super) struct Frame<C> {
    /// The front, and the body too if that is short.
    front: Vec<u8>,
    pub(super) rest: Rest<C>,
    /// The octets of the rest.
    len: usize,
    /// How many of all are with quinn.
    at: usize,
    /// All are, and the end.
    pub(super) whole: bool,
}

/// How far a write got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Wrote {
    /// quinn has the whole frame.
    Whole,
    /// quinn takes no more for now.
    Blocked,
    /// This turn has copied enough.
    Later,
    /// The peer reads no more.
    Stopped,
    /// The stream is no more.
    Gone,
    /// The body isn't where it should be.
    Unread,
}

/// A front's octets. It always has room.
pub(super) fn front(front: &Front<'_>) -> Option<Vec<u8>> {
    let mut octets = [0; Front::MAX_LEN];
    let mut w = Writer::new(&mut octets);
    front.encode(&mut w).ok()?;
    Some(w.written().to_vec())
}

impl<C> Frame<C> {
    pub(super) fn is_long(&self) -> bool {
        !matches!(self.rest, Rest::None)
    }
}

impl<C: Copy> Frame<C> {
    /// A frame whose body is short, or long and somewhere else.
    pub(super) fn new(mut front: Vec<u8>, body: &[u8], rest: Rest<C>, len: usize) -> Frame<C> {
        front.extend_from_slice(body);
        Frame {
            front,
            rest,
            len,
            at: 0,
            whole: false,
        }
    }

    /// Gives quinn what it takes.
    pub(super) fn write<L: Local<Cap = C>>(
        &mut self,
        quic: &mut Connection,
        stream: StreamId,
        local: &mut L,
        pieces: &mut usize,
    ) -> Wrote {
        if self.whole {
            return Wrote::Whole;
        }
        let mut to = quic.send_stream(stream);
        while let Some(more) = self.front.get(self.at..).filter(|m| !m.is_empty()) {
            match to.write(more) {
                Ok(n) => self.at += n,
                Err(e) => return failed(&e),
            }
        }
        let end = self.front.len() + self.len;
        while self.at < end {
            if *pieces == 0 {
                return Wrote::Later;
            }
            // Whether there is room at all. One that waits for it costs no
            // copy and no piece, or a turn with many of them would follow
            // another for ever.
            if let Err(e) = to.write(&[]) {
                return failed(&e);
            }
            *pieces -= 1;
            let from = self.at - self.front.len();
            let mut piece = vec![0; (end - self.at).min(PIECE)];
            let there = match self.rest {
                Rest::None => false,
                Rest::Memory(cap, offset) => {
                    local.fetch(cap, offset.saturating_add(from as u64), &mut piece)
                }
                Rest::Worker(worker) => local.read(worker, from, &mut piece),
            };
            if !there {
                return Wrote::Unread;
            }
            match to.write(&piece) {
                Ok(n) => self.at += n,
                Err(e) => return failed(&e),
            }
        }
        match to.finish() {
            Ok(()) => {
                self.whole = true;
                // The call may wait for long.
                self.front = Vec::new();
                Wrote::Whole
            }
            Err(FinishError::Stopped(_)) => Wrote::Stopped,
            Err(FinishError::ClosedStream) => Wrote::Gone,
        }
    }
}

fn failed(e: &WriteError) -> Wrote {
    match e {
        WriteError::Blocked => Wrote::Blocked,
        WriteError::Stopped(_) => Wrote::Stopped,
        WriteError::ClosedStream => Wrote::Gone,
    }
}

/// What the peer has done with a frame that is whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fate {
    /// Nothing yet.
    Sent,
    /// It has every octet.
    Taken,
    /// It doesn't want it.
    Refused,
}

pub(super) fn fate(quic: &mut Connection, stream: StreamId) -> Fate {
    match quic.send_stream(stream).stopped() {
        Ok(None) => Fate::Sent,
        Ok(Some(_)) => Fate::Refused,
        // quinn forgets a stream when all of it is acknowledged.
        Err(_) => Fate::Taken,
    }
}

fn code(why: Reset) -> VarInt {
    VarInt::try_from(why.code()).unwrap_or_default()
}

/// Gives up a stream that the peer writes to, and what this end would have
/// answered on it, whatever is left of both.
pub(super) fn give_up(quic: &mut Connection, stream: StreamId, why: Reset) {
    let _ = quic.recv_stream(stream).stop(code(why));
    if stream.dir() == Dir::Bi {
        reset(quic, stream, why);
    }
}

/// Asks the peer to write no more to a stream, and goes on reading it. What
/// comes says whether the peer had written all of it.
pub(super) fn ask_to_stop(quic: &mut Connection, stream: StreamId, why: Reset) {
    let _ = quic.recv_stream(stream).ask_to_stop(code(why));
}

/// Writes no more to a stream.
pub(super) fn reset(quic: &mut Connection, stream: StreamId, why: Reset) {
    let _ = quic.send_stream(stream).reset(code(why));
}

/// A peer's place for one long message.
#[derive(Debug)]
pub(super) struct Place {
    pub(super) of: (LinkId, StreamId),
    pub(super) since: u64,
    /// All of it is there.
    pub(super) there: bool,
    /// The message so far, its first word among them.
    pub(super) octets: Vec<u8>,
}

/// How far a frame has come.
#[derive(Debug)]
pub(super) enum Reading {
    Head(HeadReader),
    Short(FrameHead, Vec<u8>),
    /// A long one, which waits for the peer's place with the few octets that
    /// came with its head.
    Waits(FrameHead, Vec<u8>),
    /// It has the place.
    Long(FrameHead),
    /// All of a long one is there.
    There(FrameHead),
    /// Nobody wants a long one, and so many of its octets have come.
    Unwanted(FrameHead, usize),
}

/// What a read brought.
#[derive(Debug)]
pub(super) enum Read {
    /// More is still to come.
    Blocked,
    /// This turn has copied enough.
    Later,
    /// The whole message of a short frame, its first word included.
    Short(FrameHead, Vec<u8>),
    /// The message of a long one, in the peer's place.
    Long(FrameHead),
    Reset(u64),
    Bad(Error),
    /// The stream is no more.
    Gone,
}

impl Reading {
    pub(super) fn new() -> Reading {
        Reading::within(BODY_LIMIT)
    }

    /// A frame whose body has at most so many octets.
    pub(super) fn within(limit: u32) -> Reading {
        Reading::Head(HeadReader::new(limit))
    }

    /// Reads what there is. `place` is the peer's, taken or not.
    pub(super) fn read(
        &mut self,
        quic: &mut Connection,
        of: (LinkId, StreamId),
        now: u64,
        place: &mut Option<Place>,
        pieces: &mut usize,
    ) -> Read {
        if let Reading::There(head) = self {
            return Read::Long(*head);
        }
        self.settle(of, now, place);
        let mut stream = quic.recv_stream(of.1);
        let Ok(mut chunks) = stream.read(true) else {
            return Read::Gone;
        };
        let read = loop {
            let most = match self {
                // The head's octets first, and a little of what follows.
                Reading::Head(_) => 64,
                Reading::Short(head, octets) => left(head, octets),
                Reading::Long(head) => {
                    let Some(place) = place else {
                        break Read::Gone;
                    };
                    if *pieces == 0 {
                        break Read::Later;
                    }
                    left(head, &place.octets).min(PIECE)
                }
                Reading::Unwanted(head, got) => {
                    if *pieces == 0 {
                        break Read::Later;
                    }
                    head.message_len().saturating_sub(*got).min(PIECE) + 1
                }
                Reading::Waits(..) => break Read::Blocked,
                Reading::There(head) => break Read::Long(*head),
            };
            let is_long = matches!(self, Reading::Long(_) | Reading::Unwanted(..));
            let chunk = match chunks.next(most) {
                Ok(Some(chunk)) => chunk.bytes,
                Ok(None) => break self.end(place),
                Err(ReadError::Blocked) => break Read::Blocked,
                Err(ReadError::Reset(code)) => break Read::Reset(code.into_inner()),
            };
            if is_long {
                // Only what was there counts, as in `Frame::write`.
                *pieces = pieces.saturating_sub(1);
            }
            if let Err(e) = self.take(&chunk, of, now, place) {
                break Read::Bad(e);
            }
        };
        let _ = chunks.finalize();
        read
    }

    /// Keeps no more of a long frame, whose place is free then. It is still
    /// read, so that this end knows when all of it is there, as the peer
    /// does. Whether that changed anything.
    pub(super) fn skip(&mut self, of: (LinkId, StreamId), place: &mut Option<Place>) -> bool {
        let (head, got) = match self {
            Reading::Waits(head, first) => (*head, first.len()),
            Reading::Long(head) => {
                let taken = place.take_if(|p| p.of == of);
                (*head, taken.map_or(0, |p| p.octets.len()))
            }
            _ => return false,
        };
        *self = Reading::Unwanted(head, got);
        true
    }

    /// Takes the peer's place for a long frame, if it is free.
    fn settle(&mut self, of: (LinkId, StreamId), now: u64, place: &mut Option<Place>) {
        let Reading::Waits(head, first) = self else {
            return;
        };
        if place.is_some() {
            return;
        }
        let mut octets = Vec::with_capacity(head.message_len());
        octets.extend_from_slice(first);
        *place = Some(Place {
            of,
            since: now,
            there: false,
            octets,
        });
        *self = Reading::Long(*head);
    }

    /// Takes octets that came.
    fn take(
        &mut self,
        mut chunk: &[u8],
        of: (LinkId, StreamId),
        now: u64,
        place: &mut Option<Place>,
    ) -> Result<(), Error> {
        if let Reading::Head(reader) = self {
            let (taken, head) = reader.read(chunk)?;
            let Some(head) = head else {
                return Ok(());
            };
            chunk = chunk.get(taken..).unwrap_or(&[]);
            let first = head.first_octets();
            if head.body_len() > SHORT {
                // The chunk is shorter than such a body.
                *self = Reading::Waits(head, [first.as_slice(), chunk].concat());
                self.settle(of, now, place);
                return Ok(());
            }
            let mut octets = Vec::with_capacity(head.message_len());
            octets.extend_from_slice(first);
            *self = Reading::Short(head, octets);
        }
        if let Reading::Unwanted(head, got) = self {
            *got = got.saturating_add(chunk.len());
            return if *got > head.message_len() {
                Err(Error::Trailing)
            } else {
                Ok(())
            };
        }
        let (head, octets) = match (self, place) {
            (Reading::Short(head, octets), _) => (head, octets),
            (Reading::Long(head), Some(place)) => (head, &mut place.octets),
            _ => return Err(Error::Trailing),
        };
        if chunk.len() > head.message_len().saturating_sub(octets.len()) {
            return Err(Error::Trailing);
        }
        octets.extend_from_slice(chunk);
        Ok(())
    }

    fn end(&mut self, place: &mut Option<Place>) -> Read {
        match (&mut *self, place) {
            (Reading::Short(head, octets), _) if octets.len() == head.message_len() => {
                Read::Short(*head, core::mem::take(octets))
            }
            (Reading::Unwanted(head, got), _) if *got == head.message_len() => Read::Long(*head),
            (Reading::Long(head), Some(p)) if p.octets.len() == head.message_len() => {
                p.there = true;
                let head = *head;
                *self = Reading::There(head);
                Read::Long(head)
            }
            _ => Read::Bad(Error::Truncated),
        }
    }
}

/// What may still come, and one octet that mustn't.
fn left(head: &FrameHead, octets: &[u8]) -> usize {
    head.message_len().saturating_sub(octets.len()) + 1
}
