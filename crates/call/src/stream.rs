// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Stream messages (ADR 0066, rules 6 to 8; docs/design/call-language.md,
//! "Server streams in the IDL", "Stream messages", "Local pull with
//! credit").
//!
//! - [`StreamOpen`] starts the body of the reply that opens a stream. The
//!   method's results follow it.
//! - [`StreamBatch`] is a stream item's body: a count, then that many
//!   entries, whose positions strictly rise. [`BatchWriter`] writes one.
//! - [`StreamEnd`] is a stream end's body: a reason, and an error envelope
//!   when the reason is an error.
//!
//! An item's octets are opaque here: the IDL's bindings decode them.

use idl_rt::{
    envelope::{self, Fields},
    error::RawError,
    wire::{EncodeError, Reader, Writer, nonzero_enc},
};

use crate::{Error, end, field, protocol::stream_id};

/// The octets that an item entry adds to its item: kind, position and
/// length.
pub const ITEM_OVERHEAD: usize = 13;

const ITEM: u8 = 1;
const PROGRESS: u8 = 2;
const LOST: u8 = 3;

/// The start of an opening reply's body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOpen {
    /// The stream's ID, never 0, unique within the session.
    pub stream: u32,
    /// The position that the first pull continues after.
    pub start: u64,
}

impl StreamOpen {
    /// The prefix's length.
    pub const LEN: usize = 12;

    /// Reads the prefix, and gives the method's results after it.
    pub fn decode(body: &[u8]) -> Result<(StreamOpen, &[u8]), Error> {
        let mut r = Reader::new(body);
        let open = StreamOpen {
            stream: stream_id(&mut r)?,
            start: field(r.u64())?,
        };
        Ok((open, body.get(StreamOpen::LEN..).unwrap_or(&[])))
    }

    /// Writes the prefix. Stream 0 is [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u32(nonzero_enc(self.stream)?)?;
        w.u64(self.start)
    }
}

/// One entry of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEntry<'a> {
    /// An item, as the IDL encodes it.
    Item { position: u64, item: &'a [u8] },
    /// The stream has nothing up to this position.
    Progress { position: u64 },
    /// This many items before this position are gone.
    Lost { position: u64, count: u64 },
}

impl<'a> StreamEntry<'a> {
    pub fn position(&self) -> u64 {
        match *self {
            StreamEntry::Item { position, .. }
            | StreamEntry::Progress { position }
            | StreamEntry::Lost { position, .. } => position,
        }
    }

    fn decode(r: &mut Reader<'a>) -> Result<StreamEntry<'a>, Error> {
        let kind = field(r.u8())?;
        if !(ITEM..=LOST).contains(&kind) {
            return Err(Error::EntryKind);
        }
        let position = field(r.u64())?;
        Ok(match kind {
            ITEM => StreamEntry::Item {
                position,
                item: field(r.octets())?,
            },
            PROGRESS => StreamEntry::Progress { position },
            _ => StreamEntry::Lost {
                position,
                count: field(r.u64())?,
            },
        })
    }
}

/// A stream item's body, checked and kept as it came. With no entries, it
/// answers a pull that found nothing yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamBatch<'a> {
    count: u32,
    last: Option<u64>,
    entries: &'a [u8],
}

impl<'a> StreamBatch<'a> {
    /// Decodes a whole body, every entry included.
    ///
    /// A client also checks what only it knows: that the entries are no
    /// more than its credit, and that the first one's position is above
    /// the one it continues after.
    pub fn decode(body: &'a [u8]) -> Result<StreamBatch<'a>, Error> {
        let mut r = Reader::new(body);
        let count = field(r.u32())?;
        let start = r.pos();
        let mut last = None;
        // Every entry takes octets, so a false count ends at the body's.
        for _ in 0..count {
            let position = StreamEntry::decode(&mut r)?.position();
            if last.is_some_and(|l| position <= l) {
                return Err(Error::Position);
            }
            last = Some(position);
        }
        end(&r)?;
        Ok(StreamBatch {
            count,
            last,
            entries: r.since(start),
        })
    }

    /// How many entries it has.
    pub fn len(&self) -> u32 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The last entry's position: what the next pull continues after.
    pub fn last_position(&self) -> Option<u64> {
        self.last
    }

    /// The entries, in order.
    pub fn iter(&self) -> impl Iterator<Item = StreamEntry<'a>> + use<'a> {
        let mut r = Reader::new(self.entries);
        // `decode` checked every entry, so this ends only at their end.
        core::iter::from_fn(move || StreamEntry::decode(&mut r).ok())
    }

    /// Writes the body back as it came.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u32(self.count)?;
        w.put(self.entries)
    }
}

/// Writes a batch, entry by entry, into a buffer that holds nothing else.
/// An entry that is refused leaves the batch as it was, so a server adds
/// entries until one doesn't fit, and sends what it has.
#[derive(Debug)]
pub struct BatchWriter<'b> {
    buf: &'b mut [u8],
    len: usize,
    count: u32,
    credit: u32,
    last: Option<u64>,
    cramped: bool,
}

impl<'b> BatchWriter<'b> {
    /// An empty batch. A buffer without room for its count is
    /// [`EncodeError::Overflow`].
    pub fn new(buf: &'b mut [u8]) -> Result<BatchWriter<'b>, EncodeError> {
        BatchWriter::with_credit(buf, u32::MAX)
    }

    /// The same, for at most `credit` entries: the `max_items` of the pull
    /// it answers. One more is [`EncodeError::Overflow`].
    pub fn with_credit(buf: &'b mut [u8], credit: u32) -> Result<BatchWriter<'b>, EncodeError> {
        let mut w = Writer::new(buf);
        w.u32(0)?;
        let len = w.len();
        Ok(BatchWriter {
            buf,
            len,
            count: 0,
            credit,
            last: None,
            cramped: false,
        })
    }

    /// Adds an item, which `item` writes.
    pub fn item(
        &mut self,
        position: u64,
        item: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        self.entry(ITEM, position, &mut |w| {
            let at = w.begin_len()?;
            item(w)?;
            w.end_len(at)
        })
    }

    /// Adds a bookmark: nothing for this stream up to `position`.
    pub fn progress(&mut self, position: u64) -> Result<(), EncodeError> {
        self.entry(PROGRESS, position, &mut |_| Ok(()))
    }

    /// Adds a gap: `count` items before `position` are gone.
    pub fn lost(&mut self, position: u64, count: u64) -> Result<(), EncodeError> {
        self.entry(LOST, position, &mut |w| w.u64(count))
    }

    /// Adds an entry. One whose position isn't above the last one's is
    /// [`EncodeError::Bounds`], and one that doesn't fit
    /// [`EncodeError::Overflow`].
    fn entry(
        &mut self,
        kind: u8,
        position: u64,
        rest: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        if self.last.is_some_and(|l| position <= l) {
            return Err(EncodeError::Bounds);
        }
        if self.count >= self.credit {
            return Err(EncodeError::Overflow);
        }
        let count = self.count.checked_add(1).ok_or(EncodeError::Bounds)?;
        let free = self.buf.get_mut(self.len..).unwrap_or(&mut []);
        let mut w = Writer::new(free);
        let written = w
            .u8(kind)
            .and_then(|()| w.u64(position))
            .and_then(|()| rest(&mut w));
        self.cramped |= written == Err(EncodeError::Overflow);
        written?;
        self.len += w.len();
        self.count = count;
        self.last = Some(position);
        Ok(())
    }

    /// How many entries it has.
    pub fn len(&self) -> u32 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Whether an entry was refused because the buffer has no room for it,
    /// rather than for want of credit.
    pub fn is_cramped(&self) -> bool {
        self.cramped
    }

    /// Writes the count, and gives the body's length in the buffer.
    pub fn finish(self) -> Result<usize, EncodeError> {
        Writer::new(self.buf).u32(self.count)?;
        Ok(self.len)
    }
}

/// Why a stream ended. Open: a later minor may add reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndReason(pub u8);

impl EndReason {
    /// Every item was delivered.
    pub const COMPLETE: EndReason = EndReason(0);
    /// The server closed it: reopen it, or give up.
    pub const CLOSED: EndReason = EndReason(1);
    /// The server no longer keeps what follows the position: list again.
    pub const EXPIRED: EndReason = EndReason(2);
    /// The session ended, and its streams with it.
    pub const SESSION_ENDED: EndReason = EndReason(3);
    /// An error, whose envelope follows.
    pub const ERROR: EndReason = EndReason(4);
    /// Superseded.
    pub const SUPERSEDED: EndReason = EndReason(5);

    /// What a client acts on: an unknown reason reads as
    /// [`EndReason::CLOSED`].
    pub fn read(self) -> EndReason {
        if self.0 <= EndReason::SUPERSEDED.0 {
            self
        } else {
            EndReason::CLOSED
        }
    }
}

/// A stream end's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEnd<'a> {
    /// The reason as it came, unknown or not ([`EndReason::read`]).
    pub reason: EndReason,
    /// The error, if and only if the reason is [`EndReason::ERROR`].
    pub error: Option<RawError<'a>>,
}

impl<'a> StreamEnd<'a> {
    /// An end without an error.
    pub fn new(reason: EndReason) -> StreamEnd<'static> {
        StreamEnd {
            reason,
            error: None,
        }
    }

    /// Decodes a whole body.
    pub fn decode(body: &'a [u8]) -> Result<StreamEnd<'a>, Error> {
        let mut r = Reader::new(body);
        let reason = EndReason(field(r.u8())?);
        if reason != EndReason::ERROR {
            end(&r)?;
            return Ok(StreamEnd::new(reason));
        }
        let octets = body.get(r.pos()..).unwrap_or(&[]);
        let error = envelope::decode(octets).map_err(|_| Error::Envelope)?;
        Ok(StreamEnd {
            reason,
            error: Some(error),
        })
    }

    /// Writes the body back, its error's octets unchanged. An error
    /// without its reason, or the reverse, is [`EncodeError::Bounds`].
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if (self.reason == EndReason::ERROR) != self.error.is_some() {
            return Err(EncodeError::Bounds);
        }
        w.u8(self.reason.0)?;
        self.error.as_ref().map_or(Ok(()), |e| w.put(e.octets))
    }

    /// Writes the body of an end for an error of the server's own.
    pub fn encode_error(
        w: &mut Writer<'_>,
        fields: &Fields<'_>,
        detail: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        w.u8(EndReason::ERROR.0)?;
        envelope::encode(w, fields, detail)
    }
}
