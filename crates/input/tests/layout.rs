// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What keys type: the American table, the locks and the modifiers, and dead
//! keys with a small layout that exists only here.

use std::collections::BTreeSet;

use aspis_input::layout::{AMERICAN, Join, Key, Layout, Lock, Locks, Sign, Text, Typing};
use aspis_input::usage::{Modifiers, Usage, keys};

const PLAIN: Modifiers = Modifiers::NONE;
const LEFT_SHIFT: Modifiers = Modifiers::from_bits(0x02);
const RIGHT_SHIFT: Modifiers = Modifiers::from_bits(0x20);

fn text(typing: &mut Typing, layout: &Layout, usage: Usage, modifiers: Modifiers) -> String {
    typing
        .press(layout, usage, modifiers)
        .chars()
        .iter()
        .collect()
}

/// A layout with one dead key, the acute accent on the apostrophe's key.
const ACUTE: Layout = Layout {
    name: "a test's",
    keys: &[
        Key {
            usage: keys::APOSTROPHE,
            plain: Sign::Dead('\u{b4}'),
            shifted: Sign::Dead('"'),
            lock: Lock::None,
        },
        Key {
            usage: keys::E,
            plain: Sign::Char('e'),
            shifted: Sign::Char('E'),
            lock: Lock::Caps,
        },
        Key {
            usage: keys::X,
            plain: Sign::Char('x'),
            shifted: Sign::None,
            lock: Lock::Caps,
        },
        Key {
            usage: keys::SPACE,
            plain: Sign::Char(' '),
            shifted: Sign::Char(' '),
            lock: Lock::None,
        },
    ],
    joins: &[
        Join {
            dead: '\u{b4}',
            with: 'e',
            gives: '\u{e9}',
        },
        Join {
            dead: '\u{b4}',
            with: 'E',
            gives: '\u{c9}',
        },
        Join {
            dead: '\u{b4}',
            with: ' ',
            gives: '\u{b4}',
        },
        Join {
            dead: '\u{b4}',
            with: '\u{b4}',
            gives: '\u{b4}',
        },
    ],
};

/// What every layout has to keep to.
fn check(layout: &Layout) {
    let mut seen = BTreeSet::new();
    let mut dead = BTreeSet::new();
    for key in layout.keys {
        assert!(key.usage.is_key() && !key.usage.is_modifier() && !key.usage.is_lock());
        assert!(seen.insert(key.usage), "a key is there twice");
        for sign in [key.plain, key.shifted] {
            match sign {
                Sign::Char(char) => assert!(!char.is_control()),
                Sign::Dead(char) => {
                    assert!(!char.is_control());
                    dead.insert(char);
                }
                Sign::None => {}
            }
        }
    }
    let mut joins = BTreeSet::new();
    for join in layout.joins {
        assert!(dead.contains(&join.dead), "no key has this accent");
        assert!(!join.gives.is_control());
        assert!(joins.insert((join.dead, join.with)), "two answers");
    }
}

#[test]
fn the_tables_are_in_order() {
    check(&AMERICAN);
    check(&ACUTE);
    // With its two rows of keys the American layout types all of ASCII.
    let typed: BTreeSet<char> = AMERICAN
        .keys
        .iter()
        .flat_map(|key| [key.plain, key.shifted])
        .filter_map(|sign| match sign {
            Sign::Char(char) => Some(char),
            _ => None,
        })
        .collect();
    assert!(typed.into_iter().eq(' '..='~'));
}

#[test]
fn caps_lock_is_for_letters_alone() {
    let mut typing = Typing::new();
    typing.toggle(keys::CAPS_LOCK);
    let mut text = |usage, modifiers| text(&mut typing, &AMERICAN, usage, modifiers);
    assert_eq!(text(keys::Q, PLAIN), "Q");
    assert_eq!(text(keys::Q, LEFT_SHIFT), "q");
    assert_eq!(text(keys::Q, RIGHT_SHIFT), "q");
    assert_eq!(text(keys::DIGIT_1, PLAIN), "1");
    assert_eq!(text(keys::DIGIT_1, LEFT_SHIFT), "!");
    assert_eq!(text(keys::SEMICOLON, PLAIN), ";");
    assert_eq!(text(keys::KEYPAD_1, PLAIN), "1");
}

#[test]
fn the_keypad_types_digits_while_num_lock_is_on() {
    let mut typing = Typing::new();
    assert_eq!(typing.locks(), Locks::START);
    assert_eq!(text(&mut typing, &AMERICAN, keys::KEYPAD_7, PLAIN), "7");
    assert_eq!(
        text(&mut typing, &AMERICAN, keys::KEYPAD_7, LEFT_SHIFT),
        "7"
    );
    typing.toggle(keys::NUM_LOCK);
    assert_eq!(text(&mut typing, &AMERICAN, keys::KEYPAD_7, PLAIN), "");
    assert_eq!(text(&mut typing, &AMERICAN, keys::KEYPAD_7, LEFT_SHIFT), "");
    assert_eq!(text(&mut typing, &AMERICAN, keys::KEYPAD_PLUS, PLAIN), "+");
    assert_eq!(text(&mut typing, &AMERICAN, keys::DIGIT_7, PLAIN), "7");
    typing.toggle(keys::NUM_LOCK);
    assert_eq!(text(&mut typing, &AMERICAN, keys::KEYPAD_7, PLAIN), "7");
    // Scroll Lock only has a light, and no other key turns anything.
    typing.toggle(keys::SCROLL_LOCK);
    typing.toggle(keys::A);
    let on = Locks {
        scroll: true,
        ..Locks::START
    };
    assert_eq!(typing.locks(), on);
}

#[test]
fn nothing_is_typed_with_control_alt_or_gui() {
    let mut typing = Typing::new();
    for key in AMERICAN.keys {
        for bits in 0..=0xff_u8 {
            let modifiers = Modifiers::from_bits(bits);
            let typed = typing.press(&AMERICAN, key.usage, modifiers);
            // All but the two Shift keys.
            assert_eq!(typed == Text::NONE, bits & 0xdd != 0);
        }
    }
}

#[test]
fn keys_that_do_something_type_nothing() {
    let mut typing = Typing::new();
    for usage in [
        keys::ENTER,
        keys::KEYPAD_ENTER,
        keys::TAB,
        keys::BACKSPACE,
        keys::DELETE,
        keys::ESCAPE,
        keys::LEFT,
        keys::F1,
        keys::LEFT_SHIFT,
        keys::CAPS_LOCK,
        Usage::key(0),
    ] {
        assert_eq!(text(&mut typing, &AMERICAN, usage, PLAIN), "");
        assert_eq!(text(&mut typing, &AMERICAN, usage, LEFT_SHIFT), "");
    }
}

#[test]
fn a_dead_key_joins_with_the_next_one() {
    let mut typing = Typing::new();
    let mut text = |usage, modifiers| text(&mut typing, &ACUTE, usage, modifiers);
    assert_eq!(text(keys::APOSTROPHE, PLAIN), "");
    assert_eq!(text(keys::E, PLAIN), "\u{e9}");
    assert_eq!(text(keys::E, PLAIN), "e", "it is used up");
    // Shift in between doesn't end it, nor does a lock.
    assert_eq!(text(keys::APOSTROPHE, PLAIN), "");
    assert_eq!(text(keys::LEFT_SHIFT, LEFT_SHIFT), "");
    assert_eq!(text(keys::CAPS_LOCK, LEFT_SHIFT), "");
    assert_eq!(text(keys::E, LEFT_SHIFT), "\u{c9}");
    // Twice, and with a space, it is the accent itself.
    assert_eq!(text(keys::APOSTROPHE, PLAIN), "");
    assert_eq!(text(keys::APOSTROPHE, PLAIN), "\u{b4}");
    assert_eq!(text(keys::APOSTROPHE, PLAIN), "");
    assert_eq!(text(keys::SPACE, PLAIN), "\u{b4}");
    assert_eq!(text(keys::SPACE, PLAIN), " ");
}

#[test]
fn a_dead_key_that_does_not_join_is_typed_too() {
    let mut typing = Typing::new();
    let mut press = |usage, modifiers| typing.press(&ACUTE, usage, modifiers);
    press(keys::APOSTROPHE, PLAIN);
    let both = press(keys::X, PLAIN);
    assert!(both.chars() == ['\u{b4}', 'x']);
    assert!(both.last() == Text::one('x'), "that is what repeats");
    // Two accents that don't join: neither waits any more.
    press(keys::APOSTROPHE, PLAIN);
    assert!(press(keys::APOSTROPHE, LEFT_SHIFT).chars() == ['\u{b4}', '"']);
    assert!(press(keys::E, PLAIN) == Text::one('e'));
}

#[test]
fn a_key_without_text_drops_a_dead_key() {
    let mut typing = Typing::new();
    for (usage, modifiers) in [
        (keys::BACKSPACE, PLAIN),
        (keys::ENTER, PLAIN),
        (keys::X, LEFT_SHIFT),
        (keys::E, Modifiers::CONTROL),
    ] {
        assert_eq!(text(&mut typing, &ACUTE, keys::APOSTROPHE, PLAIN), "");
        assert_eq!(text(&mut typing, &ACUTE, usage, modifiers), "");
        assert_eq!(text(&mut typing, &ACUTE, keys::E, PLAIN), "e");
    }
    text(&mut typing, &ACUTE, keys::APOSTROPHE, PLAIN);
    typing.drop_dead();
    assert_eq!(text(&mut typing, &ACUTE, keys::E, PLAIN), "e");
}
