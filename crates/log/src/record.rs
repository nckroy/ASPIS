// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A record in its slot: how long its text may be, and its encoding.
//!
//! A slot has [`RECORD`] octets for a record. A text of [`TEXT`] octets fits
//! beside everything but a call, whose action, object and request are worth
//! more than the end of a sentence. So the text is cut to what the rest
//! leaves, and **no record is dropped for its length.** [`LEAST_TEXT`]
//! octets are left in any case.

use aspis_interfaces::aspis::log::v1::{MINOR, consts::MAX_ACTION, types::Written};
use idl_rt::wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Mode, Writer, decode_all};

use crate::ring::RECORD;

/// The longest text of a server's record, in octets.
pub const TEXT: usize = 384;
/// The octets that a text has at least, whatever else is in the record.
pub const LEAST_TEXT: usize = 128;

/// `at`, `level`, `run`, the text's length, and the count of what may be
/// missing.
const FIXED: usize = 8 + 1 + 2 + 4 + 4;
/// The tag and the length before each part that may be missing.
const PART: usize = 2 + 4;
const EVENT: usize = PART + 4;
const DATE: usize = PART + 8 + 4;
/// The longest call: its action, an object's ID, the request's ID, the
/// outcome and a trace.
const CALL: usize =
    PART + (4 + MAX_ACTION as usize + 4) + (PART + 32) + (PART + 16) + EVENT + (PART + 16 + 8 + 1);

/// The longest record without its text.
pub const MOST_BESIDE: usize = FIXED + EVENT + DATE + CALL;

const _: () = assert!(MOST_BESIDE + LEAST_TEXT <= RECORD);
const _: () = assert!(FIXED + EVENT + DATE + TEXT <= RECORD);

/// How many octets of text go with this record, whose text is empty.
pub fn room(record: &Written<'_>) -> usize {
    let mut w = Writer::measure();
    match record.encode(&mut w, &EncodeCx::ANY) {
        Ok(()) => RECORD.saturating_sub(w.len()).min(TEXT),
        Err(_) => 0,
    }
}

/// Writes the record into `to`, and gives its length.
pub fn encode(record: &Written<'_>, to: &mut [u8; RECORD]) -> Result<usize, EncodeError> {
    let mut w = Writer::new(to);
    record.encode(&mut w, &EncodeCx::ANY)?;
    Ok(w.len())
}

/// Reads a record of any server. What a newer one has more is kept unread.
pub fn decode(octets: &[u8]) -> Result<Written<'_>, DecodeError> {
    let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
    decode_all(octets, &mut cx, Written::decode)
}
