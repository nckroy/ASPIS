// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! No `Debug` output shows a key or a text: whatever was typed, each type
//! prints the same.

use aspis_input::evdev::{Reader, meaning};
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
