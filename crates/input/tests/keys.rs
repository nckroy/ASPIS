// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The rules by which no key stays down, one by one. `tests/random.rs` has
//! them together.

use aspis_input::keys::{HELD, HOST_REPEAT, Keys, SILENCE, SOURCES, To, Up};
use aspis_input::usage::{Modifiers, Usage, keys};

/// One down, as `Input` does it. What went up, and whether it came out.
fn down(keys: &mut Keys, source: usize, usage: Usage, now: u64) -> (Option<Usage>, bool) {
    keys.sign(source, now);
    let down = keys.down(source, usage, now);
    let out = down.press && keys.press(source, usage, Some(To::Focus), now);
    (down.lifted.map(|up| up.usage), out)
}

fn up(usage: Usage) -> Option<Up> {
    Some(Up {
        usage,
        to: To::Focus,
    })
}

const NOTHING: (Option<Usage>, bool) = (None, false);
const PRESS: (Option<Usage>, bool) = (None, true);

#[test]
fn an_up_without_a_down_does_nothing() {
    let mut keys = Keys::new();
    assert_eq!(keys.up(0, keys::A), None);
    assert_eq!(down(&mut keys, 0, keys::A, 0), PRESS);
    assert_eq!(keys.up(1, keys::A), None, "another source's");
    assert_eq!(keys.up(0, keys::A), up(keys::A));
    assert_eq!(keys.up(0, keys::A), None);
}

#[test]
fn a_key_that_two_keyboards_hold_goes_up_with_the_last() {
    let mut keys = Keys::new();
    assert_eq!(down(&mut keys, 0, keys::LEFT_SHIFT, 0), PRESS);
    assert_eq!(down(&mut keys, 1, keys::LEFT_SHIFT, 0), NOTHING);
    assert_eq!(keys.up(0, keys::LEFT_SHIFT), None);
    assert!(keys.modifiers().any(Modifiers::SHIFT));
    assert_eq!(keys.up(1, keys::LEFT_SHIFT), up(keys::LEFT_SHIFT));
    assert_eq!(keys.modifiers(), Modifiers::NONE);
}

#[test]
fn a_second_down_is_a_repeat_or_a_new_press() {
    let mut keys = Keys::new();
    let mut now = 5;
    assert_eq!(down(&mut keys, 0, keys::A, now), PRESS);
    // The host's repeats, each a sign for the next one.
    for _ in 0..100 {
        now += HOST_REPEAT;
        assert_eq!(down(&mut keys, 0, keys::A, now), NOTHING);
    }
    now += HOST_REPEAT + 1;
    assert_eq!(down(&mut keys, 0, keys::A, now), (Some(keys::A), true));
    // A device that says `held` gives the same sign.
    now += HOST_REPEAT;
    keys.still(0, keys::A, now);
    now += HOST_REPEAT;
    assert_eq!(down(&mut keys, 0, keys::A, now), NOTHING);
    // Another key isn't a sign of this one.
    assert_eq!(down(&mut keys, 0, keys::B, now), PRESS);
    now += HOST_REPEAT + 1;
    assert_eq!(down(&mut keys, 0, keys::B, now), (Some(keys::B), true));
    assert_eq!(down(&mut keys, 0, keys::A, now), (Some(keys::A), true));
    // A modifier only stays down.
    assert_eq!(down(&mut keys, 0, keys::RIGHT_ALT, now), PRESS);
    now += SILENCE - 1;
    assert_eq!(down(&mut keys, 0, keys::RIGHT_ALT, now), NOTHING);
}

/// While another keyboard holds the key, a lost up can't be shown, and the
/// key still goes up once.
#[test]
fn a_new_press_of_a_key_that_another_keyboard_holds_does_not_come_out() {
    let mut keys = Keys::new();
    down(&mut keys, 0, keys::A, 0);
    down(&mut keys, 1, keys::A, 0);
    assert_eq!(down(&mut keys, 0, keys::A, HOST_REPEAT + 1), NOTHING);
    assert_eq!(keys.up(1, keys::A), None);
    assert_eq!(keys.up(0, keys::A), up(keys::A));
}

#[test]
fn a_silent_source_gets_stale_and_a_sign_puts_it_off() {
    let mut keys = Keys::new();
    keys.sign(2, 0);
    assert_eq!(keys.next_stale(), None);
    assert!(!keys.is_stale(2, u64::MAX), "it holds nothing");
    down(&mut keys, 2, keys::LEFT_SHIFT, 0);
    down(&mut keys, 5, keys::B, 7);
    assert_eq!(keys.next_stale(), Some(SILENCE));
    assert!(!keys.is_stale(2, SILENCE - 1));
    assert!(keys.is_stale(2, SILENCE));
    keys.sign(2, 10);
    assert!(!keys.is_stale(2, SILENCE + 9));
    assert_eq!(keys.next_stale(), Some(SILENCE + 7));
    assert_eq!(keys.lift_next(2, |_| false), Some(up(keys::LEFT_SHIFT)));
    assert_eq!(keys.lift_next(2, |_| false), None);
    assert!(!keys.is_stale(2, u64::MAX));
    // At the end of time too.
    down(&mut keys, 2, keys::A, u64::MAX - 1);
    assert_eq!(keys.lift_next(5, |_| false), Some(up(keys::B)));
    assert_eq!(keys.next_stale(), Some(u64::MAX));
}

#[test]
fn after_a_release_a_held_key_counts_for_nobody() {
    let mut keys = Keys::new();
    for source in [0, 1] {
        down(&mut keys, source, keys::LEFT_ALT, 0);
        down(&mut keys, source, keys::A, 0);
    }
    // Each goes up once, though two sources hold it.
    let mut ups = Vec::new();
    while let Some(next) = keys.release_next() {
        ups.extend(next.map(|up| up.usage));
    }
    assert!(ups == [keys::LEFT_ALT, keys::A]);
    assert_eq!(keys.modifiers(), Modifiers::NONE);
    assert!(keys.held().any(Modifiers::ALT), "it is really held");
    // The host's repeats don't count, and the ups say nothing.
    assert_eq!(down(&mut keys, 0, keys::A, HOST_REPEAT), NOTHING);
    assert_eq!(down(&mut keys, 0, keys::LEFT_ALT, HOST_REPEAT), NOTHING);
    assert_eq!(keys.up(0, keys::A), None);
    // Pressed again, it counts, and so it does when only its up was lost.
    assert_eq!(down(&mut keys, 0, keys::A, HOST_REPEAT), PRESS);
    assert_eq!(keys.up(1, keys::A), None);
    assert_eq!(keys.up(0, keys::A), up(keys::A));
    assert_eq!(down(&mut keys, 1, keys::LEFT_ALT, 3 * HOST_REPEAT), PRESS);
    assert!(keys.modifiers().any(Modifiers::ALT));
}

/// Where the caller says so, a key that was lifted is still known, and only a
/// down that can't be the host's repeat is a press.
#[test]
fn a_key_that_is_kept_counts_for_nobody_until_it_is_pressed_again() {
    let mut keys = Keys::new();
    let known = |usage: Usage| !usage.is_modifier();
    let lift = |keys: &mut Keys| {
        let mut ups = Vec::new();
        while let Some(next) = keys.lift_next(0, known) {
            ups.extend(next.map(|up| up.usage));
        }
        ups
    };
    down(&mut keys, 0, keys::LEFT_CONTROL, 0);
    down(&mut keys, 0, keys::C, 0);
    down(&mut keys, 0, keys::A, 0);
    assert!(lift(&mut keys) == [keys::LEFT_CONTROL, keys::C, keys::A]);
    assert!(lift(&mut keys).is_empty(), "once each");
    assert_eq!(keys.held(), Modifiers::NONE);
    // Each repeat is a sign for the next one.
    for sign in 1..=3 {
        keys.forget_old(sign * HOST_REPEAT);
        assert_eq!(down(&mut keys, 0, keys::C, sign * HOST_REPEAT), NOTHING);
    }
    // A was silent for too long, and C went up.
    assert_eq!(down(&mut keys, 0, keys::A, 3 * HOST_REPEAT), PRESS);
    assert_eq!(keys.up(0, keys::C), None);
    assert_eq!(down(&mut keys, 0, keys::C, 3 * HOST_REPEAT), PRESS);
    // After a while nothing is known, but for what counts and the modifiers.
    down(&mut keys, 0, keys::LEFT_SHIFT, 3 * HOST_REPEAT);
    while keys.release_next().is_some() {}
    keys.forget_old(4 * HOST_REPEAT);
    assert!(keys.up(0, keys::B).is_none() && !keys.is_empty(0));
    keys.forget_old(4 * HOST_REPEAT + 1);
    assert!(keys.held().any(Modifiers::SHIFT));
    keys.up(0, keys::LEFT_SHIFT);
    assert!(keys.is_empty(0));
    down(&mut keys, 0, keys::B, 0);
    keys.clear(0);
    assert!(keys.is_empty(0) && keys.is_empty(SOURCES));
}

#[test]
fn an_up_goes_where_the_down_went() {
    let mut keys = Keys::new();
    assert!(keys.press(0, keys::TAB, Some(To::Dm), 0));
    // The second keyboard's press would have gone elsewhere.
    assert!(!keys.press(1, keys::TAB, Some(To::Focus), 0));
    assert_eq!(keys.up(0, keys::TAB), None);
    assert_eq!(
        keys.up(1, keys::TAB),
        Some(Up {
            usage: keys::TAB,
            to: To::Dm
        })
    );
    // One that goes to nobody has no up.
    assert!(!keys.press(0, keys::ESCAPE, None, 0));
    assert_eq!(keys.up(0, keys::ESCAPE), None);
}

#[test]
fn a_source_with_too_many_keys_lifts_the_oldest() {
    let mut keys = Keys::new();
    for id in 0xe0..=0xe7 {
        assert_eq!(down(&mut keys, 0, Usage::key(id), 0), PRESS);
    }
    let key = |at: usize| Usage::key(u8::try_from(0x04 + at).unwrap());
    for at in 0..HELD {
        assert_eq!(down(&mut keys, 0, key(at), 1), PRESS);
    }
    // The first one gave a sign since, so the second one is the oldest.
    keys.still(0, key(0), 2);
    assert_eq!(down(&mut keys, 0, key(HELD), 2), (Some(key(1)), true));
    assert_eq!(down(&mut keys, 0, key(1), 2), (Some(key(2)), true));
    // The modifiers have places of their own.
    assert_eq!(keys.held(), Modifiers::from_bits(0xff));
    let mut left = 0;
    while let Some(next) = keys.lift_next(0, |_| false) {
        assert!(next.is_some());
        left += 1;
    }
    assert_eq!(left, HELD + 8);
}

#[test]
fn a_source_that_does_not_exist_holds_nothing() {
    let mut keys = Keys::new();
    assert_eq!(down(&mut keys, 8, keys::A, 0), NOTHING);
    assert_eq!(keys.up(8, keys::A), None);
    assert_eq!(keys.lift_next(usize::MAX, |_| true), None);
    assert!(!keys.is_stale(8, u64::MAX));
}
