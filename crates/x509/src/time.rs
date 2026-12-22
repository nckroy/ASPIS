// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Times and validity periods (ADR 0083, rule 8).

use x509_cert::time::Time;

use crate::{DecodeError, NumberError};

/// Seconds since 1970-01-01T00:00:00Z, leap seconds not counted, from there
/// to the end of the year 9999.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(i64);

impl UnixTime {
    /// 9999-12-31T23:59:59Z, the last second DER can write.
    pub const MAX: UnixTime = UnixTime(253_402_300_799);

    /// The time `seconds` after the start of 1970.
    pub const fn new(seconds: i64) -> Result<Self, NumberError> {
        if seconds < 0 || seconds > Self::MAX.0 {
            return Err(NumberError::Time);
        }
        Ok(Self(seconds))
    }

    /// The seconds since the start of 1970.
    pub const fn seconds(self) -> i64 {
        self.0
    }

    /// The time `seconds` later, or earlier if negative.
    pub const fn plus(self, seconds: i64) -> Result<Self, NumberError> {
        match self.0.checked_add(seconds) {
            Some(sum) => Self::new(sum),
            None => Err(NumberError::Time),
        }
    }

    /// A decoded `Time`. RFC 5280, section 4.1.2.5 writes a date through
    /// 2049 as UTCTime and a later one as GeneralizedTime. Decoding a
    /// certificate enforces that by the comparison of octets, but decoding a
    /// CRL doesn't, so it is checked here for both.
    pub(crate) fn from_decoded(time: &Time) -> Result<Self, DecodeError> {
        if matches!(time, Time::GeneralTime(t) if t.to_date_time().year() < 2050) {
            return Err(DecodeError::Time);
        }
        i64::try_from(time.to_unix_duration().as_secs())
            .ok()
            .and_then(|s| Self::new(s).ok())
            .ok_or(DecodeError::Time)
    }
}

/// How long each kind of certificate lives, in seconds (ADR 0083, rule 8).
pub mod life {
    /// A day.
    pub const DAY: i64 = 86_400;
    /// The root: 20 years.
    pub const ROOT: i64 = 7_305 * DAY;
    /// A CA, or the tree-signing key: 3 years.
    pub const CA: i64 = 1_096 * DAY;
    /// A node, an HTTPS server, or the founding node's first certificate: 7
    /// days, which is also the most any leaf may have (ADR 0020, rule 7).
    pub const NODE: i64 = 7 * DAY;
    /// A workload: 1 day.
    pub const WORKLOAD: i64 = DAY;
    /// How long before it is issued a certificate starts, for clocks that
    /// differ. It is part of the life.
    pub const BACKDATE: i64 = 60;
}

/// The period a certificate is valid for, both ends included (RFC 5280,
/// section 4.1.2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Validity {
    not_before: UnixTime,
    not_after: UnixTime,
}

impl Validity {
    /// The period from `not_before` to `not_after`, or `None` if they are
    /// out of order.
    pub fn new(not_before: UnixTime, not_after: UnixTime) -> Option<Self> {
        (not_before <= not_after).then_some(Self {
            not_before,
            not_after,
        })
    }

    /// The period of a certificate issued at `now` that lives `life`
    /// seconds, at least 1: it starts [`life::BACKDATE`] seconds before
    /// `now`, inside the life. Gives [`NumberError::Time`] if an end is out
    /// of range.
    pub fn issued(now: UnixTime, life: i64) -> Result<Self, NumberError> {
        let not_before = now.plus(-life::BACKDATE)?;
        let not_after = not_before.plus(life.checked_sub(1).ok_or(NumberError::Time)?)?;
        Self::new(not_before, not_after).ok_or(NumberError::Time)
    }

    /// The first second.
    pub const fn not_before(&self) -> UnixTime {
        self.not_before
    }

    /// The last second.
    pub const fn not_after(&self) -> UnixTime {
        self.not_after
    }

    /// The length in seconds. Both ends count, so it is at least 1.
    pub const fn seconds(&self) -> i64 {
        // Both are from 0 to UnixTime::MAX, so this can't overflow.
        self.not_after.0 - self.not_before.0 + 1
    }

    /// Whether `now` is in the period.
    pub fn contains(&self, now: UnixTime) -> bool {
        self.not_before <= now && now <= self.not_after
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use der::Decode;

    /// A CRL's dates aren't compared after decoding, so this is what
    /// refuses the wrong form there.
    #[test]
    fn a_date_before_2050_is_a_utc_time() {
        let read = |der: &[u8]| UnixTime::from_decoded(&Time::from_der(der).unwrap());
        assert_eq!(read(b"\x17\x0d300101000000Z"), Ok(UnixTime(1_893_456_000)));
        assert_eq!(read(b"\x18\x0f20300101000000Z"), Err(DecodeError::Time));
        assert_eq!(read(b"\x18\x0f20491231235959Z"), Err(DecodeError::Time));
        assert_eq!(
            read(b"\x18\x0f20500101000000Z"),
            Ok(UnixTime(2_524_608_000))
        );
        assert_eq!(read(b"\x18\x0f99991231235959Z"), Ok(UnixTime::MAX));
    }
}
