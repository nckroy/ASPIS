// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Spilling (ADR 0064, rule 11; docs/design/call-language.md, "Spilling").
//!
//! A request, reply or stream item too big for kernel IPC sends its body
//! in a memory object, which travels as the message's last capability. The
//! inline body is then exactly this descriptor: where the body is in that
//! object. Error replies and stream ends never spill.

use idl_rt::wire::{EncodeError, Reader, Writer};

use crate::{Error, MAX_MESSAGE};

/// Where a spilled body is in its memory object: the grammar's
/// `spill-ref`. Its range isn't checked against the object, which only the
/// receiver can measure: see [`SpillRef::fits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpillRef {
    /// The body's first octet.
    pub offset: u64,
    /// The body's length in octets, at most [`MAX_MESSAGE`].
    pub length: u64,
}

impl SpillRef {
    /// The descriptor's length.
    pub const LEN: usize = 16;

    /// Decodes an inline body that is a descriptor.
    pub fn decode(body: &[u8]) -> Result<SpillRef, Error> {
        if body.len() != SpillRef::LEN {
            return Err(Error::SpillDescriptor);
        }
        let mut r = Reader::new(body);
        let offset = r.u64().map_err(|_| Error::SpillDescriptor)?;
        let length = r.u64().map_err(|_| Error::SpillDescriptor)?;
        if length > u64::from(MAX_MESSAGE) {
            return Err(Error::TooLarge);
        }
        Ok(SpillRef { offset, length })
    }

    /// Writes the descriptor alone. A length over the limit is
    /// [`EncodeError::Bounds`]. A message's header counts against the limit
    /// too, so a sender gives the descriptor to the head's `encode`
    /// ([`RequestHead`](crate::header::RequestHead),
    /// [`ResponseHead`](crate::header::ResponseHead)), which checks both.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.length > u64::from(MAX_MESSAGE) {
            return Err(EncodeError::Bounds);
        }
        w.u64(self.offset)?;
        w.u64(self.length)
    }

    /// Whether the body lies within an object of `size` octets. A receiver
    /// checks this before it reads: the sender chose both numbers, and
    /// their sum may overflow.
    pub fn fits(&self, size: u64) -> bool {
        self.offset
            .checked_add(self.length)
            .is_some_and(|end| end <= size)
    }

    /// Whether the message, with a header of `header` octets, is within
    /// [`MAX_MESSAGE`], which counts the header and the body.
    pub(crate) fn within_limit(&self, header: usize) -> bool {
        self.length
            .checked_add(header as u64)
            .is_some_and(|n| n <= u64::from(MAX_MESSAGE))
    }
}
