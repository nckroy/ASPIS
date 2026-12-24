// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The system's own keys, over every usage and every set of modifiers.

use aspis_input::input::{Device, Input, Output};
use aspis_input::keys::To;
use aspis_input::system::{KEYS, Means, means};
use aspis_input::usage::{DOWN, Event, UP, Usage, keys};

#[test]
fn f12_is_attention_and_the_other_function_keys_are_dm_s() {
    for page in [0, 1, 7, 9, 0x0c, 0xffff] {
        for id in 0..=0xffff {
            let expected = match (page, id) {
                (7, 0x45) => Some(Means::Attention),
                (7, 0x3a..=0x44 | 0x68..=0x73) => Some(Means::Dm),
                _ => None,
            };
            let key = Usage::new(page, id);
            assert_eq!(means(key), expected, "page {page:#x}, usage {id:#x}");
        }
    }
    // F1 to F11, F12, and F13 to F24.
    let sizes = KEYS
        .iter()
        .map(|row| 1 + row.last.id() - row.first.id())
        .collect::<Vec<_>>();
    assert_eq!(sizes, [11, 1, 12]);
}

/// Every key with every set of modifiers held: only dm sees the system's
/// keys, and the focus gets all others, also with Control and Alt.
#[test]
fn it_makes_no_difference_what_else_is_held() {
    let keyboard = Device {
        keyboard: true,
        pointer: None,
    };
    for held in 0..=0xff_u8 {
        for id in 0..=0xdd {
            let key = Usage::key(id);
            if !key.is_key() {
                continue;
            }
            let mut input = Input::new(1, 1);
            let source = input.open(keyboard).unwrap();
            let modifiers: Vec<Event> = (0..8)
                .filter(|bit| held & 1 << bit != 0)
                .map(|bit| Event::new(Usage::key(0xe0 + bit), DOWN))
                .collect();
            input.events(source, 0, &modifiers, &mut |_| {}).unwrap();
            let press = [Event::new(key, DOWN), Event::new(key, UP)];
            let mut downs = Vec::new();
            let mut attention = 0;
            input
                .events(source, 0, &press, &mut |output| match output {
                    Output::Down(press) => {
                        assert!(press.usage == key);
                        assert_eq!(press.modifiers.bits(), held);
                        downs.push(press.to);
                    }
                    Output::Attention => attention += 1,
                    _ => {}
                })
                .unwrap();
            let expected: (&[To], u32) = match means(key) {
                Some(Means::Attention) => (&[], 1),
                Some(Means::Dm) => (&[To::Dm], 0),
                None => (&[To::Focus], 0),
            };
            let got = (&downs[..], attention);
            assert_eq!(got, expected, "modifiers {held:#04x}, key {id:#04x}");
        }
    }
    assert_eq!(means(keys::ESCAPE), None);
}
