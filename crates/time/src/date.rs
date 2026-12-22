// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Date`], a date in Coordinated Universal Time (UTC) from 1970 to the
//! end of 9999.
//!
//! The interfaces' type, `aspis.time.date/1`'s `date`, can't say that its
//! nanoseconds are below 10^9, and it takes any number of seconds. So
//! whoever reads one makes a [`Date`] of it. Each interface that imports
//! the type has its own copy in Rust, and [`Date`] converts from those of
//! the time service's interfaces. For another interface's copy there is
//! [`Date::new`].
//!
//! The range is `aspis-x509`'s, whose certificates can't name a later year.

use aspis_interfaces::aspis::time::{control, date, v1 as time};

use crate::SECOND;

/// `SECOND`, for a date's own sums.
const NANOS: i128 = SECOND as i128;

/// Why two numbers are no [`Date`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotADate {
    /// 10^9 nanoseconds or more.
    Nanos,
    /// Before 1970, or after 9999.
    Range,
}

/// A date (module docs). Leap seconds aren't counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    seconds: i64,
    nanos: u32,
}

impl Date {
    /// The start of 1970.
    pub const MIN: Date = Date {
        seconds: 0,
        nanos: 0,
    };
    /// The last nanosecond of 9999.
    pub const MAX: Date = Date {
        seconds: 253_402_300_799,
        nanos: 999_999_999,
    };

    /// The date this long after the start of 1970.
    pub const fn new(seconds: i64, nanos: u32) -> Result<Date, NotADate> {
        if nanos as u64 >= SECOND {
            return Err(NotADate::Nanos);
        }
        if seconds < Date::MIN.seconds || seconds > Date::MAX.seconds {
            return Err(NotADate::Range);
        }
        Ok(Date { seconds, nanos })
    }

    /// The date that a 32-bit count of seconds since 1970 says. It ends in
    /// February 2106.
    pub const fn from_seconds(seconds: u32) -> Date {
        Date {
            seconds: seconds as i64,
            nanos: 0,
        }
    }

    /// The date this many nanoseconds after the start of 1970.
    pub fn from_nanos(nanos: i128) -> Result<Date, NotADate> {
        // The remainder is from 0 to 10^9 - 1, whatever the sign.
        let rest = u32::try_from(nanos.rem_euclid(NANOS)).map_err(|_| NotADate::Nanos)?;
        let seconds = i64::try_from(nanos.div_euclid(NANOS)).map_err(|_| NotADate::Range)?;
        Date::new(seconds, rest)
    }

    /// Whole seconds since the start of 1970.
    pub const fn seconds(self) -> i64 {
        self.seconds
    }

    /// The nanoseconds after them, below 10^9.
    pub const fn nanos(self) -> u32 {
        self.nanos
    }

    /// Nanoseconds since the start of 1970.
    pub const fn as_nanos(self) -> i128 {
        // Both are far below what an i128 holds.
        (self.seconds as i128)
            .saturating_mul(NANOS)
            .saturating_add(self.nanos as i128)
    }

    /// The date this many nanoseconds later. An error past the end of 9999.
    pub fn plus(self, nanos: u64) -> Result<Date, NotADate> {
        Date::from_nanos(self.as_nanos().saturating_add(nanos.into()))
    }
}

/// The conversions with each interface's copy of the type.
macro_rules! copies {
    ($($copy:ty),+ $(,)?) => {$(
        impl TryFrom<$copy> for Date {
            type Error = NotADate;

            fn try_from(d: $copy) -> Result<Date, NotADate> {
                Date::new(d.seconds, d.nanos)
            }
        }

        impl From<Date> for $copy {
            fn from(d: Date) -> $copy {
                Self {
                    seconds: d.seconds,
                    nanos: d.nanos,
                }
            }
        }
    )+};
}

copies!(
    date::v1::types::Date,
    time::types::u1::Date,
    control::v1::types::u1::Date,
);
