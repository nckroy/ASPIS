// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Dates and times as a person types them, and as a pipe has them, in UTC:
//! `2026-12-24`, `14:05:00`, or both as `2026-12-24T14:05:00Z`. The seconds may
//! be left out.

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
