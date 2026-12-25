// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The waits after wrong tries, against the numbers that the record names.

use aspis_provider::{
    numbers::{CODE_S, LOGIN_S, NAME, PAD, SECOND},
    waits::{Count, seconds},
};
use aspis_tree_replica::Time;

fn after(wrong: u32) -> u64 {
    NAME.after(wrong) / SECOND
}

#[test]
fn five_tries_are_free_and_then_the_wait_doubles() {
    let waits: Vec<_> = (0..16).map(after).collect();
    assert_eq!(
        waits,
        [0, 0, 0, 0, 0, 0, 5, 10, 20, 40, 80, 160, 300, 300, 300, 300]
    );
    // It never ends in a lock, and never goes back to nothing.
    for wrong in [22, 23, 24, 70, 71, 1 << 16, u32::MAX - 1, u32::MAX] {
        assert_eq!(after(wrong), 300, "{wrong}");
    }
    assert_eq!(PAD.after(20), 0);
    assert_eq!(PAD.after(21), 5 * SECOND);
    assert_eq!(PAD.after(u32::MAX), 300 * SECOND);
}

/// So many tries a day are left to somebody who never stops.
#[test]
fn a_day_has_at_most_288_tries_and_the_free_ones() {
    let (mut now, mut tries) = (0, 0);
    while now < 24 * 3_600 && tries < 10_000 {
        tries += 1;
        now += after(tries);
    }
    assert!((288..=302).contains(&tries), "{tries}");
}

#[test]
fn the_other_numbers_are_those_of_the_record() {
    assert_eq!(CODE_S, 604_800);
    assert_eq!(aspis_provider::numbers::CODE_BACK_S, 3_600);
    assert_eq!(LOGIN_S, 86_400);
    assert_eq!(aspis_provider::numbers::ACCESS_S, 600);
    assert_eq!(aspis_provider::numbers::PROGRAM_S, 3_600);
}

#[test]
fn what_is_left_is_rounded_up() {
    let since = Time(10 * SECOND);
    let left = |now| seconds(NAME.left(6, since, Time(now)));
    assert_eq!(left(10 * SECOND), 5);
    assert_eq!(left(10 * SECOND + 1), 5);
    assert_eq!(left(15 * SECOND - 1), 1);
    assert_eq!(left(15 * SECOND), 0);
    // A clock that stood still, or went back, ends no wait early.
    assert_eq!(left(0), 5);
}

#[test]
fn only_time_lowers_a_count() {
    const FALL: u64 = 300 * SECOND;
    let start = Time(50 * SECOND);
    let mut pad = Count::stored(0, start);
    assert_eq!(pad.falls_at(), None);
    for _ in 0..25 {
        pad = pad.and_one(start);
    }
    assert_eq!(pad.wrong(), 25);
    assert_eq!(pad.left(&PAD, start), PAD.after(25));
    assert_eq!(pad.falls_at(), Some(start.after(FALL)));
    assert_eq!(pad.fallen(start.after(FALL - 1)).wrong(), 25);
    assert_eq!(pad.fallen(start.after(FALL)).wrong(), 24);
    assert_eq!(pad.fallen(start.after(10 * FALL + 5)).wrong(), 15);
    assert_eq!(pad.fallen(start.after(1_000 * FALL)).wrong(), 0);
    // Looking often doesn't make it fall faster, nor slower.
    let mut often = pad;
    for n in 0..=100 {
        often = often.fallen(start.after(n * FALL / 10));
    }
    assert_eq!(often.wrong(), 15);
    // Nor does a try in between.
    let later = pad.and_one(start.after(FALL - 1));
    assert_eq!(later.wrong(), 26);
    assert_eq!(later.fallen(start.after(FALL)).wrong(), 25);
    // The first try after a quiet time has its whole time.
    let first = Count::stored(0, start).and_one(start.after(FALL - 1));
    assert_eq!(first.fallen(start.after(FALL)).wrong(), 1);
}

/// The counts fall, and still whoever never stops gets no more tries than the
/// longest wait allows, and the free ones.
#[test]
fn a_count_that_falls_gives_no_try_more() {
    let begin = Time(0);
    let (mut now, mut count, mut tries) = (begin, Count::stored(0, begin), 0);
    while now.since(begin) < 24 * 3_600 * SECOND && tries < 10_000 {
        count = count.and_one(now);
        tries += 1;
        // The next at the very moment at which the wait is over. It may end
        // when the count falls.
        let mut steps = 0;
        while count.left(&NAME, now) > 0 && steps < 10_000 {
            now = now.after(SECOND);
            steps += 1;
        }
    }
    assert!((288..=302).contains(&tries), "{tries}");
}
