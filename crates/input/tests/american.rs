// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The American table against another author's: `pc-keyboard` 0.9.0, which
//! reads the numbers of the HID Usage Tables itself. Each key is typed with
//! and without Shift, Caps Lock and Num Lock, and each difference is named.

use aspis_input::layout::{AMERICAN, Typing};
use aspis_input::usage::{Modifiers, Usage, keys};
use pc_keyboard::layouts::Us104Key;
use pc_keyboard::{DecodedKey, HandleControl, UsbBootKeyboardReport, UsbKeyboard};

const LEFT_SHIFT: u8 = 0x02;

/// What theirs types. It starts with Num Lock on, as ours does.
fn theirs(key: u8, shift: bool, caps: bool, num: bool) -> Option<char> {
    let mut keyboard = UsbKeyboard::new(Us104Key, HandleControl::Ignore);
    let mut report = |modifiers, key| {
        let mut keys = [0; 6];
        keys[0] = key;
        let report = UsbBootKeyboardReport { modifiers, keys };
        let typed: Vec<char> = keyboard
            .handle_report(&report)
            .filter_map(|decoded| match decoded {
                DecodedKey::Unicode(char) => Some(char),
                DecodedKey::RawKey(_) => None,
            })
            .collect();
        assert!(typed.len() <= 1);
        typed.first().copied()
    };
    for (press, key) in [(caps, 0x39), (!num, 0x53)] {
        if press {
            assert_eq!(report(0, key), None);
            assert_eq!(report(0, 0), None);
        }
    }
    let modifiers = if shift { LEFT_SHIFT } else { 0 };
    assert_eq!(report(modifiers, 0), None);
    report(modifiers, key)
}

fn ours(key: u8, shift: bool, caps: bool, num: bool) -> Option<char> {
    let mut typing = Typing::new();
    if caps {
        typing.toggle(keys::CAPS_LOCK);
    }
    if !num {
        typing.toggle(keys::NUM_LOCK);
    }
    let modifiers = Modifiers::from_bits(if shift { LEFT_SHIFT } else { 0 });
    let text = typing.press(&AMERICAN, Usage::key(key), modifiers);
    assert!(text.chars().len() <= 1, "no dead key");
    text.chars().first().copied()
}

/// Why the two differ on this key, if they may, and what ours is.
fn difference(key: Usage, shift: bool, num: bool) -> Option<(Option<char>, &'static str)> {
    Some(match key {
        keys::ENTER
        | keys::KEYPAD_ENTER
        | keys::ESCAPE
        | keys::BACKSPACE
        | keys::TAB
        | keys::DELETE => (None, "theirs is a control character, and text has none"),
        keys::KEYPAD_PERIOD if !num => (None, "theirs is Delete's control character"),
        keys::KEYPAD_5 if !num => (None, "no digit is typed without Num Lock"),
        keys::NON_US_BACKSLASH => (
            Some(if shift { '|' } else { '\\' }),
            "theirs has no such key: an American keyboard has none",
        ),
        keys::KEYPAD_EQUAL | keys::KEYPAD_EQUAL_SIGN => (Some('='), "theirs doesn't know it"),
        keys::KEYPAD_COMMA => (Some(','), "theirs doesn't know it"),
        keys::KEYPAD_LEFT_PARENTHESIS => (Some('('), "theirs doesn't know it"),
        keys::KEYPAD_RIGHT_PARENTHESIS => (Some(')'), "theirs doesn't know it"),
        _ => return None,
    })
}

#[test]
fn it_types_what_another_author_s_does() {
    let mut same = 0;
    for key in 0x04..=0xe7 {
        for (shift, caps, num) in (0..8).map(|n| (n & 1 != 0, n & 2 != 0, n & 4 != 0)) {
            let ours = ours(key, shift, caps, num);
            let theirs = theirs(key, shift, caps, num);
            let case = format!("{key:#04x}, Shift {shift}, Caps Lock {caps}, Num Lock {num}");
            match difference(Usage::key(key), shift, num) {
                Some((expected, why)) => {
                    assert_eq!(ours, expected, "{case}: {why}");
                    assert_ne!(ours, theirs, "{case} is no difference");
                }
                None => {
                    assert_eq!(ours, theirs, "{case}");
                    same += usize::from(ours.is_some());
                }
            }
        }
    }
    // 26 letters, 10 digits, the space bar, 12 keys with signs, four of the
    // keypad and its ten digits' and one period's half: with Num Lock.
    assert_eq!(same, (26 + 10 + 1 + 12 + 4) * 8 + 11 * 4);
}
