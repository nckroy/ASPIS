// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The table of the pad's own keys: what may stand in it, and a few rows.

use std::collections::HashSet;

use aspis_pad::{
    edit::{Motion, Reach},
    taste::{ALT, Action, CONTROL, KEYS, Look, META, SHIFT, action, is_copied, look},
    transcript::Who,
};

const PAGE: u32 = 0x0007_0000;

#[test]
fn no_key_does_two_things() {
    let mut keys = HashSet::new();
    for (usage, modifiers, does) in KEYS {
        assert!(keys.insert((usage, modifiers)), "{usage:x} {modifiers}");
        assert_eq!(action(*usage, *modifiers), Some(*does));
        // The locks make no difference.
        assert_eq!(action(*usage, *modifiers | 16 | 32), Some(*does));
        assert_eq!(action(*usage, *modifiers | META), None);
        assert_eq!(usage & 0xffff_0000, PAGE);
    }
}

/// F1 to F12 and F13 to F24 are dm's and Display SVG's, whatever is held. The
/// modifiers themselves do nothing.
#[test]
fn function_keys_are_never_a_pads() {
    for usage in (0x3a..=0x45).chain(0x68..=0x73).chain(0xe0..=0xe7) {
        for modifiers in 0..64 {
            assert_eq!(action(PAGE | usage, modifiers), None, "{usage:x}");
        }
    }
}

/// A letter, a digit, a sign or the space is typed, with Shift or without.
#[test]
fn what_types_is_text() {
    let types = |usage: u32| matches!(usage, 0x04..=0x27 | 0x2c..=0x38 | 0x54..=0x57 | 0x59..=0x63);
    for usage in (0..256).filter(|u| types(*u)) {
        for modifiers in [0, SHIFT] {
            assert_eq!(action(PAGE | usage, modifiers), None, "{usage:x}");
        }
    }
    // The same number on another page is another key.
    assert_eq!(action(0x0009_0028, 0), None);
    assert_eq!(action(0x28, 0), None);
}

#[test]
fn some_keys() {
    for (usage, modifiers, does) in [
        (0x28, 0, Action::Enter),
        (0x04, CONTROL, Action::Go(Motion::LineStart)),
        (0x17, CONTROL, Action::First),
        (0x14, CONTROL, Action::Stop),
        (0x1b, CONTROL, Action::Cancel),
        (0x52, 0, Action::Up),
        (0x52, SHIFT, Action::Lines(-1)),
        (0x52, ALT, Action::IntoTranscript),
        (0x50, SHIFT, Action::Columns(-10)),
        (0x4c, ALT, Action::Remove(Reach::WordAt)),
    ] {
        assert_eq!(action(PAGE | usage, modifiers), Some(does));
    }
    assert_eq!(action(PAGE | 0x52, SHIFT | ALT), None);
}

#[test]
fn dms_lines_look_like_nobody_elses() {
    assert_eq!(look(Who::Dm), Look::Title);
    assert_eq!(look(Who::Program), Look::Text);
    assert_eq!(look(Who::Person), Look::Text);
    assert!(is_copied(Reach::WordAt) && !is_copied(Reach::At));
}
