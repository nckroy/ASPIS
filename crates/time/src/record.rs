// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Record`], what the time service stores between two runs: the floor, how
//! far the hardware clock is to be trusted, and whether the realm vouched for
//! it (`aspis.time.control/1`'s `record`).
//!
//! It is an attribute of the node's object `0xf002`. Whoever can write to
//! the disk can write any octets there, so [`Record::decode`] refuses what
//! the service would never have written.

use aspis_interfaces::aspis::time::control::v1::{MINOR, types};
use idl_rt::wire::{DecodeCx, EncodeCx, EncodeError, Mode, Writer, decode_all};

use crate::{Date, clock::LARGEST_OFFSET_ERROR};

/// The longest record, in octets: the floor, the presence octet, the offset
/// and its error, and the hops.
pub const RECORD_MAX: usize = 22;

/// [`Record::hops`] of a time that a person or public servers vouched for on
/// this node.
pub const FIRST_HAND: u8 = 0;
/// Of one that the realm vouched for.
pub const FROM_REALM: u8 = 1;

/// Nanoseconds in a millisecond.
pub(crate) const MILLISECOND: u64 = 1_000_000;

/// How far to trust the hardware clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust {
    /// Milliseconds to add to what it says.
    pub offset_ms: i64,
    /// How wrong that may be, in milliseconds, rounded up.
    pub error_ms: u32,
}

/// What is stored (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// Whole seconds since 1970. The date was never earlier than this.
    pub floor: i64,
    /// None when nobody vouched for the hardware clock.
    pub trust: Option<Trust>,
    /// Who vouched for the time last: [`FIRST_HAND`] or [`FROM_REALM`].
    pub hops: u8,
}

/// Why octets are no [`Record`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadRecord {
    /// They aren't what the interface's type looks like.
    Malformed,
    /// The floor is before 1970 or after 9999.
    Floor,
    /// The offset's error is more than a confirmation can leave
    /// ([`LARGEST_OFFSET_ERROR`]).
    Error,
    /// The time is further from its source than any that a node takes.
    Hops,
}

/// A record's octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Encoded {
    octets: [u8; RECORD_MAX],
    len: usize,
}

impl Encoded {
    pub fn octets(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or_default()
    }
}

impl Record {
    /// Reads a stored record.
    pub fn decode(octets: &[u8]) -> Result<Record, BadRecord> {
        let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
        let r =
            decode_all(octets, &mut cx, types::Record::decode).map_err(|_| BadRecord::Malformed)?;
        Date::new(r.floor, 0).map_err(|_| BadRecord::Floor)?;
        let trust = r.trust.map(|t| Trust {
            offset_ms: t.offset_ms,
            error_ms: t.error_ms,
        });
        if trust.is_some_and(|t| t.error() > LARGEST_OFFSET_ERROR) {
            return Err(BadRecord::Error);
        }
        if r.hops > FROM_REALM {
            return Err(BadRecord::Hops);
        }
        Ok(Record {
            floor: r.floor,
            trust,
            hops: r.hops,
        })
    }

    /// The octets to store. An error can't come of a value of this type,
    /// and is the generated encoder's.
    pub fn encode(&self) -> Result<Encoded, EncodeError> {
        let mut octets = [0; RECORD_MAX];
        let mut w = Writer::new(&mut octets);
        types::Record {
            floor: self.floor,
            trust: self.trust.map(|t| types::Trust {
                offset_ms: t.offset_ms,
                error_ms: t.error_ms,
            }),
            hops: self.hops,
        }
        .encode(&mut w, &EncodeCx::ANY)?;
        let len = w.len();
        Ok(Encoded { octets, len })
    }
}

impl Trust {
    /// The offset in nanoseconds.
    pub(crate) fn offset(self) -> i128 {
        i128::from(self.offset_ms).saturating_mul(MILLISECOND.into())
    }

    /// Its error in nanoseconds.
    pub(crate) fn error(self) -> u64 {
        u64::from(self.error_ms).saturating_mul(MILLISECOND)
    }

    /// The trust in a clock that is off by this many nanoseconds, give or
    /// take `error`. The offset is rounded to a millisecond, and the error
    /// up, with what the rounding took.
    pub(crate) fn new(offset: i128, error: u64) -> Trust {
        let ms = i128::from(MILLISECOND);
        let rounded = offset.saturating_add(ms / 2).div_euclid(ms);
        let lost = offset.saturating_sub(rounded.saturating_mul(ms));
        // At most half a millisecond.
        let lost = u64::try_from(lost.unsigned_abs()).unwrap_or(MILLISECOND);
        Trust {
            // Two dates are at most 2.6 * 10^14 ms apart.
            offset_ms: i64::try_from(rounded).unwrap_or(i64::MAX),
            error_ms: u32::try_from(error.saturating_add(lost).div_ceil(MILLISECOND))
                .unwrap_or(u32::MAX),
        }
    }
}
