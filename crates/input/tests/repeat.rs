// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A held key repeats by the time given, and at most one repeat waits.

use aspis_input::keys::To;
use aspis_input::layout::Text;
use aspis_input::repeat::{DELAY, INTERVAL, Press, Repeat};
use aspis_input::usage::{Modifiers, Usage, keys};

fn press(usage: Usage) -> Press {
    Press {
        usage,
        modifiers: Modifiers::NONE,
        text: Text::one('a'),
        to: To::Focus,
    }
}

#[test]
fn it_starts_after_the_delay_and_goes_on_thirty_times_a_second() {
    let mut repeat = Repeat::new();
    assert_eq!(repeat.next(), None);
    assert_eq!(repeat.due(u64::MAX), None);
    repeat.start(&press(keys::A), 7);
    assert_eq!(repeat.next(), Some(7 + DELAY));
    assert_eq!(repeat.due(7 + DELAY - 1), None);
    let mut now = 7 + DELAY;
    let mut count = 0;
    while now < 7 + DELAY + 1_000_000_000 {
        assert_eq!(repeat.due(now), Some(press(keys::A)));
        repeat.taken();
        count += 1;
        now = repeat.next().unwrap();
        assert!(repeat.due(now - 1).is_none());
        assert!(count < 100);
    }
    // The first one, and those of a second. A 30th of one isn't whole
    // nanoseconds.
    assert_eq!(count, 31);
}

#[test]
fn however_late_it_is_asked_for_there_is_one() {
    let mut repeat = Repeat::new();
    repeat.start(&press(keys::A), 0);
    let late = 1_000 * DELAY;
    assert!(repeat.due(late).is_some());
    // Nobody took it: no other, and nothing to wake up for.
    assert_eq!(repeat.next(), None);
    assert_eq!(repeat.due(2 * late), None);
    repeat.taken();
    // Then one, not all that were missed.
    assert_eq!(repeat.next(), Some(late + INTERVAL));
    assert!(repeat.due(2 * late).is_some());
    repeat.taken();
    assert_eq!(repeat.due(2 * late), None);
    assert_eq!(repeat.next(), Some(2 * late + INTERVAL));
}

#[test]
fn a_repeat_that_waits_holds_up_the_next_key_s_too() {
    let mut repeat = Repeat::new();
    repeat.start(&press(keys::A), 0);
    assert!(repeat.due(DELAY).is_some());
    repeat.start(&press(keys::B), DELAY);
    assert_eq!(repeat.next(), None);
    assert_eq!(repeat.due(3 * DELAY), None);
    repeat.taken();
    assert_eq!(repeat.due(3 * DELAY), Some(press(keys::B)));
}

#[test]
fn another_key_or_its_own_up_ends_it() {
    let mut repeat = Repeat::new();
    repeat.start(&press(keys::A), 0);
    repeat.up(keys::B);
    assert_eq!(repeat.next(), Some(DELAY));
    repeat.up(keys::A);
    assert_eq!(repeat.next(), None);
    repeat.start(&press(keys::A), 0);
    repeat.start(&press(keys::B), 1);
    repeat.up(keys::A);
    assert_eq!(repeat.due(1 + DELAY), Some(press(keys::B)));
    repeat.taken();
    repeat.stop();
    assert_eq!(repeat.due(u64::MAX), None);
}

#[test]
fn modifiers_and_locks_never_repeat_but_end_the_one_before() {
    let modifiers = (0xe0..=0xe7).map(Usage::key);
    let locks = [keys::CAPS_LOCK, keys::NUM_LOCK, keys::SCROLL_LOCK];
    for usage in modifiers.chain(locks) {
        let mut repeat = Repeat::new();
        repeat.start(&press(keys::A), 0);
        repeat.start(&press(usage), 0);
        assert_eq!(repeat.next(), None);
        assert_eq!(repeat.due(u64::MAX), None);
    }
}

#[test]
fn the_end_of_time_is_no_trouble() {
    let mut repeat = Repeat::new();
    repeat.start(&press(keys::A), u64::MAX - 1);
    assert_eq!(repeat.next(), Some(u64::MAX));
    assert_eq!(repeat.due(u64::MAX - 1), None);
    assert!(repeat.due(u64::MAX).is_some());
    assert_eq!(repeat.due(u64::MAX), None);
}
