// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Dates and times as a person types them, and as a pipe has them, in UTC:
//! `2026-12-24`, `14:05:00`, or both as `2026-12-24T14:05:00Z`. The seconds may
//! be left out.

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }
}

/// A date with its time. **As a pipe has it:** `2026-12-24T14:02:11Z`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment {
    pub date: Date,
    pub time: Time,
}

const DAY: i64 = 86_400;
/// The days of 400 years, after which the calendar begins again, and those from
/// 1 March of the year 0 to 1970.
const ERA: i64 = 146_097;
const BEFORE_1970: i64 = 719_468;

impl Moment {
    /// The moment so many seconds after 1970 began, in UTC, or none before that
    /// and after the year 9999, which no pipe has a form for.
    pub fn from_seconds(seconds: i64) -> Option<Self> {
        if seconds < 0 {
            return None;
        }
        // Counted from a 1 March, so that a leap day is a year's last.
        let days = seconds / DAY + BEFORE_1970;
        let (era, day) = (days / ERA, days % ERA);
        let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let date = Date {
            year: u16::try_from(400 * era + year + i64::from(month >= 10)).ok()?,
            month: (if month < 10 { month + 3 } else { month - 9 }) as u8,
            day: (day - (153 * month + 2) / 5 + 1) as u8,
        };
        let second = seconds % DAY;
        let time = Time {
            hour: (second / 3_600) as u8,
            minute: (second / 60 % 60) as u8,
            second: (second % 60) as u8,
        };
        (date.year <= 9_999).then_some(Moment { date, time })
    }

    /// The seconds since 1970 began, in UTC.
    pub fn seconds(self) -> i64 {
        let (Date { year, month, day }, time) = (self.date, self.time);
        let (month, day) = (i64::from(month), i64::from(day));
        let year = i64::from(year) - i64::from(month <= 2);
        let from_march = if month > 2 { month - 3 } else { month + 9 };
        let day = (153 * from_march + 2) / 5 + day - 1 + 365 * (year % 400);
        let day = day + year % 400 / 4 - year % 400 / 100;
        let days = year / 400 * ERA + day - BEFORE_1970;
        let (hour, minute) = (i64::from(time.hour), i64::from(time.minute));
        days * DAY + hour * 3_600 + minute * 60 + i64::from(time.second)
    }

    /// Reads the form of a pipe.
    pub fn read(text: &[u8]) -> Option<Self> {
        let When { date, time } = read(text)?;
        Some(Moment {
            date: date?,
            time: time?,
        })
    }
}

impl fmt::Display for Moment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}T{}Z", self.date, self.time)
    }
}

/// What was typed: at least one of the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct When {
    pub date: Option<Date>,
    pub time: Option<Time>,
}

/// Reads one word.
pub fn read(text: &[u8]) -> Option<When> {
    let (date, time) = match text.iter().position(|c| *c == b'T') {
        Some(at) => {
            let (date, time) = text.split_at_checked(at)?;
            let time = time.strip_prefix(b"T")?.strip_suffix(b"Z")?;
            (Some(date), Some(time))
        }
        None if text.contains(&b':') => (None, Some(text)),
        None => (Some(text), None),
    };
    Some(When {
        date: match date {
            Some(date) => Some(self::date(date)?),
            None => None,
        },
        time: match time {
            Some(time) => Some(self::time(time)?),
            None => None,
        },
    })
}

/// Exactly `digits` digits.
fn number(text: &[u8], digits: usize) -> Option<u16> {
    let fits = text.len() == digits && text.iter().all(u8::is_ascii_digit);
    fits.then(|| {
        text.iter()
            .fold(0, |n, c| n * 10 + u16::from(c.saturating_sub(b'0')))
    })
}

fn date(text: &[u8]) -> Option<Date> {
    let mut parts = text.split(|c| *c == b'-');
    let year = number(parts.next()?, 4)?;
    let month = number(parts.next()?, 2)? as u8;
    let day = number(parts.next()?, 2)? as u8;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + u8::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    // Nothing on a node is older, and the time service counts from there.
    let fits = parts.next().is_none() && year >= 1970 && (1..=days).contains(&day);
    fits.then_some(Date { year, month, day })
}

fn time(text: &[u8]) -> Option<Time> {
    let mut parts = text.split(|c| *c == b':');
    let hour = number(parts.next()?, 2)? as u8;
    let minute = number(parts.next()?, 2)? as u8;
    let second = parts.next().map_or(Some(0), |part| number(part, 2))? as u8;
    // UTC's leap seconds aren't counted here, as in `aspis.time.date`.
    let fits = parts.next().is_none() && hour < 24 && minute < 60 && second < 60;
    fits.then_some(Time {
        hour,
        minute,
        second,
    })
}
