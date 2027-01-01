// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a copy's head is shown to people.

use aspis_crash_copy::places::DISK_DAYS;
use aspis_crash_copy::types::{CrashHead, Date, EndKind, KeyKind};

/// Above the lines of [`line`].
pub const HEADING: &str =
    "  #  Server                            Made (UTC)           Ended      Octets     Opens with";

/// One copy in the list.
pub fn line(number: usize, head: &CrashHead<'_>) -> String {
    let keys: Vec<&str> = head
        .keys
        .iter()
        .map(|key| match key.kind {
            KeyKind::Administrator => "the passphrase",
            KeyKind::Emergency => "the emergency key",
        })
        .collect();
    let ended = match head.ended {
        EndKind::Fault => "fault",
        EndKind::Hang => "hang",
        EndKind::Exit => "exit",
        EndKind::NotReady => "not ready",
    };
    let made = head.time.as_ref().map_or("not known".into(), |time| {
        civil(time).map_or("no real date".into(), |(year, month, day)| {
            let second = time.seconds.rem_euclid(86_400);
            let (hour, minute) = (second / 3_600, second / 60 % 60);
            format!(
                "{year}-{month:02}-{day:02} {hour:02}:{minute:02}:{:02}",
                second % 60
            )
        })
    });
    format!(
        "{number:>3}  {:<32}  {made:<19}  {ended:<9}  {:<9}  {}",
        clean(&head.server),
        grouped(head.core_length.into()),
        keys.join(" or ")
    )
}

/// How many copies eschatology has room for, and for how many days it keeps
/// them, as far as it knows.
pub fn kept(places: usize, days: Option<u32>) -> String {
    let kept = match days {
        Some(days) if days <= DISK_DAYS => format!("They are kept for {days} days."),
        Some(days) => format!(
            "They are kept for {days} days, and those of the storage server for {DISK_DAYS}."
        ),
        None => format!(
            "For how many days they are kept isn't known. Until it is, none goes for its age but \
             those of the storage server, after {DISK_DAYS} days."
        ),
    };
    let copies = if places == 1 { "copy" } else { "copies" };
    format!(
        "Eschatology, the partition that is set aside for these copies, has room for {places} \
         {copies}.\n{kept}"
    )
}

/// How a server ended, after "which".
pub fn ended(kind: EndKind) -> &'static str {
    match kind {
        EndKind::Fault => "ended with a fault",
        EndKind::Hang => "didn't answer in time",
        EndKind::Exit => "ended by itself and wasn't to",
        EndKind::NotReady => "never said that it was ready",
    }
}

/// Which passphrase opens a copy that was made then.
pub fn which_passphrase(time: Option<&Date>) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let when = time.and_then(civil).map_or(
        "when the copy was made (the node didn't know the date)".into(),
        |(year, month, day)| {
            let month = MONTHS.get(month as usize - 1).copied().unwrap_or_default();
            format!("on {day} {month} {year}")
        },
    );
    format!("This copy opens with the node's passphrase that was in force {when}.")
}

/// The year, the month from 1 and the day from 1 of a date from 1970 to 9999.
fn civil(time: &Date) -> Option<(i64, i64, i64)> {
    // Up to the last second of 9999.
    if !(0..=253_402_300_799).contains(&time.seconds) {
        return None;
    }
    // Years begin in March here, so that a leap day is the last of one. The
    // days are counted from 1 March of the year 0, and 400 years have 146,097.
    let days = time.seconds / 86_400 + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let date = day - (153 * month + 2) / 5 + 1;
    let (month, later) = match month {
        0..=9 => (month + 3, 0),
        _ => (month - 9, 1),
    };
    Some((era * 400 + year + later, month, date))
}

/// A text from the disk without anything that a terminal might obey, or that
/// could look like something else.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            ' '..='~' => c.to_string(),
            c => c.escape_unicode().to_string(),
        })
        .collect()
}

/// A number with a comma before each group of three digits.
pub fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i != 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        let of = |seconds| civil(&Date { seconds, nanos: 0 });
        assert_eq!(of(0), Some((1970, 1, 1)));
        assert_eq!(of(951_782_399), Some((2000, 2, 28)));
        assert_eq!(of(951_782_400), Some((2000, 2, 29)));
        assert_eq!(of(951_868_800), Some((2000, 3, 1)));
        assert_eq!(of(1_798_761_599), Some((2026, 12, 31)));
        assert_eq!(of(1_798_761_600), Some((2027, 1, 1)));
        assert_eq!(of(4_107_542_400), Some((2100, 3, 1)));
        assert_eq!(of(4_107_542_399), Some((2100, 2, 28)));
        assert_eq!(of(253_402_300_799), Some((9999, 12, 31)));
        for seconds in [-1, 253_402_300_800, i64::MIN, i64::MAX] {
            assert_eq!(of(seconds), None);
        }
        // Each day follows the one before it, for 400 years.
        let mut before = (1969, 12, 31);
        for day in 0..146_097 {
            let now = of(day * 86_400).unwrap();
            let next_day = now == (before.0, before.1, before.2 + 1);
            let next_month = now == (before.0, before.1 + 1, 1) && before.2 >= 28;
            let next_year = now == (before.0 + 1, 1, 1) && (before.1, before.2) == (12, 31);
            assert!(next_day || next_month || next_year, "{before:?}, {now:?}");
            before = now;
        }
        assert_eq!(before, (2369, 12, 31));
    }

    #[test]
    fn what_a_terminal_gets() {
        assert_eq!(clean("key-service"), "key-service");
        assert_eq!(clean("a\x1b[2J\u{202e}é"), "a\\u{1b}[2J\\u{202e}\\u{e9}");
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(8_323_072), "8,323,072");
        let known = which_passphrase(Some(&Date {
            seconds: 1_798_934_400,
            nanos: 0,
        }));
        assert!(known.ends_with("in force on 3 January 2027."), "{known}");
        assert!(which_passphrase(None).contains("didn't know"));
    }
}
