// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The text form of an ID (ADR 0070, rule 2), and of a UUID.
//!
//! An ID's text is 72 characters, 64 lowercase hex digits and 8
//! hyphens: the authority as an RFC 9562 UUID string, then a `-` before
//! each of the sequence, the version, the class and the random field.
//! `grammars/object-id.abnf` gives it as `object-id-text`:
//!
//! ```text
//! ffffffff-ffff-ffff-ffff-ffffffffffff-0000000000000001-01-0006-0000000000
//! └────────────── authority ─────────┘ └─ sequence ───┘ └┘ └──┘ └────────┘
//!                                                   version  class  random
//! ```
//!
//! The form is positional. Each octet becomes two hex digits, in order,
//! and the hyphens sit at [`ID_HYPHENS`]. So every 32 octets have exactly
//! one text and every text that matches has exactly one value, and,
//! since `-` sorts below `0`–`9` and `a`–`f` and the hyphens never move,
//! bytewise text order is binary order (ADR 0001, rule 2).
//!
//! The parser is a trust-boundary parser, fuzzed as `object-id-text`
//! (ADR 0068, rule 4). It refuses any other length, uppercase, and a
//! hyphen anywhere else, and its error names the first octet at fault
//! ([`TextError`]).

use core::{fmt, str::FromStr};

use crate::{ObjectId, Uuid};

/// Where the hyphens sit in an ID's text (ADR 0070, rule 2).
pub const ID_HYPHENS: [usize; 8] = [8, 13, 18, 23, 36, 53, 56, 61];

/// Where the hyphens sit in a UUID's text (RFC 9562, section 4).
pub const UUID_HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// Why a text isn't an ID's or a UUID's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TextError {
    /// The offset of the octet at fault, at most the input's length. For
    /// [`TextErrorKind::Length`] it is the shorter of the input's length
    /// and the form's: where an octet was missing or one too many began.
    pub at: usize,
    /// What is wrong there.
    pub kind: TextErrorKind,
}

/// What is wrong with a text. The parser judges the length first, then
/// each octet from left to right, and reports the first fault.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TextErrorKind {
    /// The text isn't the form's length: 72 for an ID, 36 for a UUID.
    Length,
    /// An uppercase hex digit, `A` to `F`, where a digit belongs. The form
    /// is lowercase only, so a value has one text.
    Uppercase,
    /// Something other than a hex digit where a digit belongs, a hyphen
    /// included.
    NotHexDigit,
    /// Something other than `-` where a hyphen belongs.
    MissingHyphen,
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            TextErrorKind::Length => "the wrong length",
            TextErrorKind::Uppercase => "an uppercase hex digit",
            TextErrorKind::NotHexDigit => "not a hex digit",
            TextErrorKind::MissingHyphen => "not the hyphen expected",
        };
        write!(f, "offset {}: {what}", self.at)
    }
}

/// The lowercase hex digit of a nibble.
const fn digit(nibble: u8) -> u8 {
    match nibble & 0x0f {
        n @ 0..=9 => b'0' + n,
        n => b'a' + (n - 10),
    }
}

/// Writes `octets` as hex into `out`, with a `-` at each offset in
/// `hyphens`. `out` is `2 * octets.len() + hyphens.len()` long.
fn encode(octets: &[u8], hyphens: &[usize], out: &mut [u8]) {
    let mut digits = octets
        .iter()
        .flat_map(|&b| [digit(b >> 4), digit(b & 0x0f)]);
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = if hyphens.contains(&i) {
            b'-'
        } else {
            digits.next().unwrap_or(b'0')
        };
    }
}

/// Reads `input` as hex into `out`, with a `-` at each offset in
/// `hyphens`, judging the length first and then each octet in order.
fn decode(input: &[u8], hyphens: &[usize], out: &mut [u8]) -> Result<(), TextError> {
    let len = 2 * out.len() + hyphens.len();
    if input.len() != len {
        return Err(TextError {
            at: input.len().min(len),
            kind: TextErrorKind::Length,
        });
    }
    let mut slots = out.iter_mut();
    let mut high: Option<u8> = None;
    for (at, &c) in input.iter().enumerate() {
        let fail = |kind| Err(TextError { at, kind });
        if hyphens.contains(&at) {
            if c != b'-' {
                return fail(TextErrorKind::MissingHyphen);
            }
            continue;
        }
        let nibble = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => return fail(TextErrorKind::Uppercase),
            _ => return fail(TextErrorKind::NotHexDigit),
        };
        match high.take() {
            None => high = Some(nibble),
            Some(h) => {
                if let Some(slot) = slots.next() {
                    *slot = (h << 4) | nibble;
                }
            }
        }
    }
    Ok(())
}

impl ObjectId {
    /// The ID's text form (ADR 0070, rule 2), as ASCII octets.
    pub fn to_text(&self) -> [u8; Self::TEXT_LEN] {
        let mut out = [0; Self::TEXT_LEN];
        encode(self.as_octets(), &ID_HYPHENS, &mut out);
        out
    }

    /// Parses an ID's text form (ADR 0070, rule 2): exactly 72 octets,
    /// lowercase hex with hyphens at [`ID_HYPHENS`]. Any value of each
    /// field is accepted, the version included: the form doesn't read
    /// it.
    pub fn parse_text(input: &[u8]) -> Result<Self, TextError> {
        let mut octets = [0; Self::LEN];
        decode(input, &ID_HYPHENS, &mut octets)?;
        Ok(Self::from_octets(octets))
    }
}

impl FromStr for ObjectId {
    type Err = TextError;

    fn from_str(s: &str) -> Result<Self, TextError> {
        Self::parse_text(s.as_bytes())
    }
}

impl Uuid {
    /// The UUID's text form (RFC 9562, section 4), lowercase, as ASCII
    /// octets.
    pub fn to_text(&self) -> [u8; Self::TEXT_LEN] {
        let mut out = [0; Self::TEXT_LEN];
        encode(self.as_octets(), &UUID_HYPHENS, &mut out);
        out
    }

    /// Parses a UUID's text form as an ID's authority is written
    /// (`id-authority-text`): exactly 36 octets, lowercase hex, hyphens
    /// at [`UUID_HYPHENS`]. RFC 9562 also accepts uppercase on input;
    /// ASPIS doesn't, so a value has one text.
    pub fn parse_text(input: &[u8]) -> Result<Self, TextError> {
        let mut octets = [0; Self::LEN];
        decode(input, &UUID_HYPHENS, &mut octets)?;
        Ok(Self::from_octets(octets))
    }
}

impl FromStr for Uuid {
    type Err = TextError;

    fn from_str(s: &str) -> Result<Self, TextError> {
        Self::parse_text(s.as_bytes())
    }
}
