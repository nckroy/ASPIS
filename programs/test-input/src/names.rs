// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What people call the keys, by where they are on an American keyboard.

use core::fmt;

use aspis_input::usage::{Modifiers, Usage};

/// The keys 0x04 to 0x65 of HID's page Keyboard/Keypad.
#[rustfmt::skip]
const NAMES: [&str; 0x62] = [
    "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M",
    "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z",
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "0",
    "Enter", "Escape", "Backspace", "Tab", "Space",
    "-", "=", "[", "]", "\\", "Europe 1", ";", "'", "`", ",", ".", "/",
    "Caps Lock",
    "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11", "F12",
    "Print Screen", "Scroll Lock", "Pause",
    "Insert", "Home", "Page Up", "Delete", "End", "Page Down",
    "Right", "Left", "Down", "Up",
    "Num Lock", "Keypad /", "Keypad *", "Keypad -", "Keypad +", "Keypad Enter",
    "Keypad 1", "Keypad 2", "Keypad 3", "Keypad 4", "Keypad 5",
    "Keypad 6", "Keypad 7", "Keypad 8", "Keypad 9", "Keypad 0", "Keypad .",
    "Europe 2", "Application",
];

/// The keys 0x68 to 0x73, which a large Mac keyboard has some of.
#[rustfmt::skip]
const MORE: [&str; 12] = [
    "F13", "F14", "F15", "F16", "F17", "F18", "F19", "F20", "F21", "F22", "F23", "F24",
];

/// The modifiers, from 0xe0 on, as a Mac's keyboard has them. Option is Alt.
#[rustfmt::skip]
const MODIFIERS: [&str; 8] = [
    "Left Control", "Left Shift", "Left Option", "Left Command",
    "Right Control", "Right Shift", "Right Option", "Right Command",
];

/// A key's name.
pub fn name(key: Usage) -> &'static str {
    let id = usize::from(key.id());
    let of = |names: &[&'static str], first: usize| names.get(id.checked_sub(first)?).copied();
    of(&MODIFIERS, 0xe0)
        .or_else(|| of(&NAMES, 0x04))
        .or_else(|| of(&MORE, 0x68))
        .unwrap_or("a key without a name")
}

/// Says which modifiers are held, such as ` with Control and Shift`, or
/// nothing.
pub fn with(f: &mut fmt::Formatter<'_>, held: Modifiers) -> fmt::Result {
    let kinds = [
        (Modifiers::CONTROL, "Control"),
        (Modifiers::SHIFT, "Shift"),
        (Modifiers::ALT, "Option"),
        (Modifiers::GUI, "Command"),
    ];
    let mut before = " with ";
    for (_, name) in kinds.iter().filter(|(kind, _)| held.any(*kind)) {
        write!(f, "{before}{name}")?;
        before = " and ";
    }
    Ok(())
}
