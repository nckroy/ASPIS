// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! No `Debug` output shows a key or a text: whatever was typed, each type
//! prints the same.

use aspis_input::evdev::{Reader, meaning};
use aspis_input::keys::{Keys, To};
use aspis_input::layout::{AMERICAN, Text, Typing};
use aspis_input::repeat::{Press, Repeat};
use aspis_input::usage::{BUTTON, Event, KEYBOARD, Modifiers, Usage};

/// All of these print the same.
fn same<T: core::fmt::Debug>(what: &str, all: impl IntoIterator<Item = T>) {
    let mut first = None;
    for (at, one) in all.into_iter().enumerate() {
        let (plain, pretty) = (format!("{one:?}"), format!("{one:#?}"));
        let first = first.get_or_insert_with(|| (plain.clone(), pretty.clone()));
        assert!(*first == (plain, pretty), "{what}: number {at} shows");
    }
    assert!(first.is_some(), "{what}: nothing to compare");
}

#[test]
fn usages_events_and_modifiers_show_nothing() {
    same("usage", (0..=0xffff).map(|id| Usage::new(KEYBOARD, id)));
    same("button", (0..=0xff).map(|id| Usage::new(BUTTON, id)));
    same(
        "event",
        (0..=0xe7).flat_map(|id| (0..3).map(move |value| Event::new(Usage::key(id), value))),
    );
    same("modifiers", (0..=0xff).map(Modifiers::from_bits));
}

#[test]
fn a_driver_s_table_and_reader_show_nothing() {
    same("meaning", (0..=0x2ff).map(|code| meaning(1, code)));
    same(
        "reader",
        (0..=0xff).map(|code| {
            let mut reader = Reader::new(false);
            reader.read(&[1, 0, code, 0, 1, 0, 0, 0]);
            reader
        }),
    );
}

#[test]
fn the_keys_that_are_down_show_nothing() {
    let all = || (0x04..=0xe7).map(Usage::key);
    let held = |usage| {
        let mut keys = Keys::new();
        keys.press(0, usage, Some(To::Focus), 0);
        keys
    };
    same("keys", all().map(held));
    // A modifier only stays down, so its second down isn't a press.
    same(
        "down",
        (0x04..0xe0)
            .map(Usage::key)
            .map(|usage| held(usage).down(0, usage, u64::MAX)),
    );
    same("up", all().map(|usage| held(usage).up(0, usage)));
}

#[test]
fn text_and_a_dead_key_that_waits_show_nothing() {
    same("text", ('a'..='z').map(Text::one).chain([Text::NONE]));
    same(
        "typing",
        [Typing::new(), {
            let mut typing = Typing::new();
            typing.toggle(aspis_input::usage::keys::CAPS_LOCK);
            typing
        }],
    );
    let mut typing = Typing::new();
    same(
        "what a key typed",
        (0..=0xdf).map(|id| typing.press(&AMERICAN, Usage::key(id), Modifiers::NONE)),
    );
}

#[test]
fn a_key_that_repeats_shows_nothing() {
    let press = |id: u8| Press {
        usage: Usage::key(id),
        modifiers: Modifiers::from_bits(id),
        text: Text::one(char::from(id)),
        to: To::Focus,
    };
    same("press", (4..0xa0).map(press));
    same(
        "repeat",
        (4..0xa0).map(|id| {
            let mut repeat = Repeat::new();
            repeat.start(&press(id), 0);
            repeat
        }),
    );
}
