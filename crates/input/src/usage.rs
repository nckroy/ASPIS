// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a driver pushes: usages of the HID Usage Tables 1.7 (usb.org, 26
//! January 2026), each with a value.
//!
//! A usage is a page and a number on it. Three pages count here: Generic
//! Desktop (0x01) for the pointer's axes and wheel, Keyboard/Keypad (0x07)
//! for keys, and Button (0x09). Everything else is ignored.
//!
//! **A key's usage says where it is, not what it types.** That is the
//! layout's part.

use core::fmt;

use zeroize::Zeroize;

/// The page of axes and wheels.
pub const GENERIC_DESKTOP: u16 = 0x01;
/// The page of keys.
pub const KEYBOARD: u16 = 0x07;
/// The page of a pointer's buttons.
pub const BUTTON: u16 = 0x09;

/// How many buttons of a pointer count, from button 1 on.
pub const BUTTONS: u16 = 8;

/// The first modifier's number on the keyboard page. There are eight.
const FIRST_MODIFIER: u16 = 0xe0;

/// One key, button or axis. Its `Debug` doesn't say which.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Usage {
    page: u16,
    id: u16,
}

impl Usage {
    /// No usage: where nothing is held.
    pub(crate) const NONE: Usage = Usage { page: 0, id: 0 };

    /// Any usage, also one that doesn't count here.
    pub const fn new(page: u16, id: u16) -> Usage {
        Usage { page, id }
    }

    /// A key, by its number on the keyboard page.
    pub const fn key(id: u8) -> Usage {
        // `From` isn't for constants.
        Usage::new(KEYBOARD, id as u16)
    }

    /// A pointer's button, from 1.
    pub const fn button(number: u8) -> Usage {
        Usage::new(BUTTON, number as u16)
    }

    /// Its page.
    pub const fn page(self) -> u16 {
        self.page
    }

    /// Its number on the page.
    pub const fn id(self) -> u16 {
        self.id
    }

    /// Whether it is a key. The numbers 0 to 3 aren't: a keyboard reports
    /// its own errors with them. Nor are the reserved ones.
    pub const fn is_key(self) -> bool {
        self.page == KEYBOARD && matches!(self.id, 0x04..=0xa4 | 0xb0..=0xdd | 0xe0..=0xe7)
    }

    /// Whether it is a button that counts here.
    pub const fn is_button(self) -> bool {
        self.page == BUTTON && self.id >= 1 && self.id <= BUTTONS
    }

    /// Whether it is one of the eight modifiers.
    pub const fn is_modifier(self) -> bool {
        self.page == KEYBOARD && self.id >= FIRST_MODIFIER && self.id < FIRST_MODIFIER + 8
    }

    /// Whether it is one of the three keys that turn something on and off.
    pub fn is_lock(self) -> bool {
        self == keys::CAPS_LOCK || self == keys::NUM_LOCK || self == keys::SCROLL_LOCK
    }
}

/// Says only what kind of usage it is: which key it was may be a secret.
impl fmt::Debug for Usage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.page {
            KEYBOARD => "Usage(a key)",
            BUTTON => "Usage(a button)",
            GENERIC_DESKTOP => "Usage(an axis)",
            _ => "Usage(another)",
        })
    }
}

impl Zeroize for Usage {
    fn zeroize(&mut self) {
        self.page.zeroize();
        self.id.zeroize();
    }
}

/// A set of modifiers, in the order of HID's report: bit 0 is the usage
/// 0xE0. Its `Debug` doesn't say which.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Modifiers(u8);

impl Modifiers {
    /// None.
    pub const NONE: Modifiers = Modifiers(0);
    /// Either Control key.
    pub const CONTROL: Modifiers = Modifiers(0x11);
    /// Either Shift key.
    pub const SHIFT: Modifiers = Modifiers(0x22);
    /// Either Alt key.
    pub const ALT: Modifiers = Modifiers(0x44);
    /// Either GUI key: Command on a Mac.
    pub const GUI: Modifiers = Modifiers(0x88);

    /// From HID's bits.
    pub const fn from_bits(bits: u8) -> Modifiers {
        Modifiers(bits)
    }

    /// HID's bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// The one that this key is, or none.
    pub const fn of(usage: Usage) -> Modifiers {
        if usage.is_modifier() {
            Modifiers(1 << (usage.id - FIRST_MODIFIER))
        } else {
            Modifiers::NONE
        }
    }

    /// These and the others.
    #[must_use]
    pub const fn with(self, others: Modifiers) -> Modifiers {
        Modifiers(self.0 | others.0)
    }

    /// Whether one of these is held: `modifiers.any(Modifiers::ALT)` is true
    /// for the left Alt key and for the right one.
    pub const fn any(self, of: Modifiers) -> bool {
        self.0 & of.0 != 0
    }
}

impl fmt::Debug for Modifiers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Modifiers(..)")
    }
}

impl Zeroize for Modifiers {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// A key or button that went up.
pub const UP: i32 = 0;
/// One that went down, or a host's repeat of one that is held.
pub const DOWN: i32 = 1;
/// One that is still held, from a device that tells its own repeats from
/// presses. It is a sign of the key, and never a press.
pub const HELD: i32 = 2;

/// What a driver pushes: a usage and its value.
///
/// A key's or button's value is [`UP`], [`DOWN`] or [`HELD`]. An axis's is
/// its position, or for a relative pointer how far it moved. The wheel's is
/// its steps, positive away from the person.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// What.
    pub usage: Usage,
    /// How much.
    pub value: i32,
}

impl Event {
    /// Nothing: a blank place.
    pub const NONE: Event = Event {
        usage: Usage::NONE,
        value: 0,
    };

    /// An event.
    pub const fn new(usage: Usage, value: i32) -> Event {
        Event { usage, value }
    }
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Event({:?}, ..)", self.usage)
    }
}

impl Zeroize for Event {
    fn zeroize(&mut self) {
        self.usage.zeroize();
        self.value.zeroize();
    }
}

/// The pointer's axes and wheel, on the page Generic Desktop.
pub mod axes {
    use super::{GENERIC_DESKTOP, Usage};

    /// Left to right.
    pub const X: Usage = Usage::new(GENERIC_DESKTOP, 0x30);
    /// Top to bottom.
    pub const Y: Usage = Usage::new(GENERIC_DESKTOP, 0x31);
    /// The wheel.
    pub const WHEEL: Usage = Usage::new(GENERIC_DESKTOP, 0x38);
}

/// The keys that something here names, on the page Keyboard/Keypad. A comment
/// has the standard's name.
pub mod keys {
    use super::Usage;

    pub const A: Usage = Usage::key(0x04);
    pub const B: Usage = Usage::key(0x05);
    pub const C: Usage = Usage::key(0x06);
    pub const D: Usage = Usage::key(0x07);
    pub const E: Usage = Usage::key(0x08);
    pub const F: Usage = Usage::key(0x09);
    pub const G: Usage = Usage::key(0x0a);
    pub const H: Usage = Usage::key(0x0b);
    pub const I: Usage = Usage::key(0x0c);
    pub const J: Usage = Usage::key(0x0d);
    pub const K: Usage = Usage::key(0x0e);
    pub const L: Usage = Usage::key(0x0f);
    pub const M: Usage = Usage::key(0x10);
    pub const N: Usage = Usage::key(0x11);
    pub const O: Usage = Usage::key(0x12);
    pub const P: Usage = Usage::key(0x13);
    pub const Q: Usage = Usage::key(0x14);
    pub const R: Usage = Usage::key(0x15);
    pub const S: Usage = Usage::key(0x16);
    pub const T: Usage = Usage::key(0x17);
    pub const U: Usage = Usage::key(0x18);
    pub const V: Usage = Usage::key(0x19);
    pub const W: Usage = Usage::key(0x1a);
    pub const X: Usage = Usage::key(0x1b);
    pub const Y: Usage = Usage::key(0x1c);
    pub const Z: Usage = Usage::key(0x1d);
    pub const DIGIT_1: Usage = Usage::key(0x1e);
    pub const DIGIT_2: Usage = Usage::key(0x1f);
    pub const DIGIT_3: Usage = Usage::key(0x20);
    pub const DIGIT_4: Usage = Usage::key(0x21);
    pub const DIGIT_5: Usage = Usage::key(0x22);
    pub const DIGIT_6: Usage = Usage::key(0x23);
    pub const DIGIT_7: Usage = Usage::key(0x24);
    pub const DIGIT_8: Usage = Usage::key(0x25);
    pub const DIGIT_9: Usage = Usage::key(0x26);
    pub const DIGIT_0: Usage = Usage::key(0x27);
    /// `Return (ENTER)`
    pub const ENTER: Usage = Usage::key(0x28);
    /// `ESCAPE`
    pub const ESCAPE: Usage = Usage::key(0x29);
    /// `DELETE (Backspace)`
    pub const BACKSPACE: Usage = Usage::key(0x2a);
    /// `Tab`
    pub const TAB: Usage = Usage::key(0x2b);
    /// `Spacebar`
    pub const SPACE: Usage = Usage::key(0x2c);
    /// `- and (underscore)`
    pub const MINUS: Usage = Usage::key(0x2d);
    /// `= and +`
    pub const EQUAL: Usage = Usage::key(0x2e);
    /// `[ and {`
    pub const LEFT_BRACKET: Usage = Usage::key(0x2f);
    /// `] and }`
    pub const RIGHT_BRACKET: Usage = Usage::key(0x30);
    /// `\ and |`
    pub const BACKSLASH: Usage = Usage::key(0x31);
    /// `Non-US # and ~`
    pub const NON_US_HASH: Usage = Usage::key(0x32);
    /// `; and :`
    pub const SEMICOLON: Usage = Usage::key(0x33);
    /// `' and "`
    pub const APOSTROPHE: Usage = Usage::key(0x34);
    /// `Grave Accent and Tilde`
    pub const GRAVE: Usage = Usage::key(0x35);
    /// `, and <`
    pub const COMMA: Usage = Usage::key(0x36);
    /// `. and >`
    pub const PERIOD: Usage = Usage::key(0x37);
    /// `/ and ?`
    pub const SLASH: Usage = Usage::key(0x38);
    /// `Caps Lock`
    pub const CAPS_LOCK: Usage = Usage::key(0x39);
    pub const F1: Usage = Usage::key(0x3a);
    pub const F2: Usage = Usage::key(0x3b);
    pub const F3: Usage = Usage::key(0x3c);
    pub const F4: Usage = Usage::key(0x3d);
    pub const F5: Usage = Usage::key(0x3e);
    pub const F6: Usage = Usage::key(0x3f);
    pub const F7: Usage = Usage::key(0x40);
    pub const F8: Usage = Usage::key(0x41);
    pub const F9: Usage = Usage::key(0x42);
    pub const F10: Usage = Usage::key(0x43);
    pub const F11: Usage = Usage::key(0x44);
    pub const F12: Usage = Usage::key(0x45);
    /// `PrintScreen`
    pub const PRINT_SCREEN: Usage = Usage::key(0x46);
    /// `Scroll Lock`
    pub const SCROLL_LOCK: Usage = Usage::key(0x47);
    /// `Pause`
    pub const PAUSE: Usage = Usage::key(0x48);
    /// `Insert`
    pub const INSERT: Usage = Usage::key(0x49);
    /// `Home`
    pub const HOME: Usage = Usage::key(0x4a);
    /// `PageUp`
    pub const PAGE_UP: Usage = Usage::key(0x4b);
    /// `Delete Forward`
    pub const DELETE: Usage = Usage::key(0x4c);
    /// `End`
    pub const END: Usage = Usage::key(0x4d);
    /// `PageDown`
    pub const PAGE_DOWN: Usage = Usage::key(0x4e);
    /// `RightArrow`
    pub const RIGHT: Usage = Usage::key(0x4f);
    /// `LeftArrow`
    pub const LEFT: Usage = Usage::key(0x50);
    /// `DownArrow`
    pub const DOWN: Usage = Usage::key(0x51);
    /// `UpArrow`
    pub const UP: Usage = Usage::key(0x52);
    /// `Keypad Num Lock and Clear`
    pub const NUM_LOCK: Usage = Usage::key(0x53);
    /// `Keypad /`
    pub const KEYPAD_SLASH: Usage = Usage::key(0x54);
    /// `Keypad *`
    pub const KEYPAD_ASTERISK: Usage = Usage::key(0x55);
    /// `Keypad -`
    pub const KEYPAD_MINUS: Usage = Usage::key(0x56);
    /// `Keypad +`
    pub const KEYPAD_PLUS: Usage = Usage::key(0x57);
    /// `Keypad ENTER`
    pub const KEYPAD_ENTER: Usage = Usage::key(0x58);
    /// `Keypad 1 and End`
    pub const KEYPAD_1: Usage = Usage::key(0x59);
    /// `Keypad 2 and Down Arrow`
    pub const KEYPAD_2: Usage = Usage::key(0x5a);
    /// `Keypad 3 and PageDn`
    pub const KEYPAD_3: Usage = Usage::key(0x5b);
    /// `Keypad 4 and Left Arrow`
    pub const KEYPAD_4: Usage = Usage::key(0x5c);
    /// `Keypad 5`
    pub const KEYPAD_5: Usage = Usage::key(0x5d);
    /// `Keypad 6 and Right Arrow`
    pub const KEYPAD_6: Usage = Usage::key(0x5e);
    /// `Keypad 7 and Home`
    pub const KEYPAD_7: Usage = Usage::key(0x5f);
    /// `Keypad 8 and Up Arrow`
    pub const KEYPAD_8: Usage = Usage::key(0x60);
    /// `Keypad 9 and PageUp`
    pub const KEYPAD_9: Usage = Usage::key(0x61);
    /// `Keypad 0 and Insert`
    pub const KEYPAD_0: Usage = Usage::key(0x62);
    /// `Keypad . and Delete`
    pub const KEYPAD_PERIOD: Usage = Usage::key(0x63);
    /// `Non-US \ and |`
    pub const NON_US_BACKSLASH: Usage = Usage::key(0x64);
    /// `Application`
    pub const APPLICATION: Usage = Usage::key(0x65);
    /// `Power`
    pub const POWER: Usage = Usage::key(0x66);
    /// `Keypad =`
    pub const KEYPAD_EQUAL: Usage = Usage::key(0x67);
    pub const F13: Usage = Usage::key(0x68);
    pub const F14: Usage = Usage::key(0x69);
    pub const F15: Usage = Usage::key(0x6a);
    pub const F16: Usage = Usage::key(0x6b);
    pub const F17: Usage = Usage::key(0x6c);
    pub const F18: Usage = Usage::key(0x6d);
    pub const F19: Usage = Usage::key(0x6e);
    pub const F20: Usage = Usage::key(0x6f);
    pub const F21: Usage = Usage::key(0x70);
    pub const F22: Usage = Usage::key(0x71);
    pub const F23: Usage = Usage::key(0x72);
    pub const F24: Usage = Usage::key(0x73);
    /// `Execute`
    pub const EXECUTE: Usage = Usage::key(0x74);
    /// `Help`
    pub const HELP: Usage = Usage::key(0x75);
    /// `Menu`
    pub const MENU: Usage = Usage::key(0x76);
    /// `Select`
    pub const SELECT: Usage = Usage::key(0x77);
    /// `Stop`
    pub const STOP: Usage = Usage::key(0x78);
    /// `Again`
    pub const AGAIN: Usage = Usage::key(0x79);
    /// `Undo`
    pub const UNDO: Usage = Usage::key(0x7a);
    /// `Cut`
    pub const CUT: Usage = Usage::key(0x7b);
    /// `Copy`
    pub const COPY: Usage = Usage::key(0x7c);
    /// `Paste`
    pub const PASTE: Usage = Usage::key(0x7d);
    /// `Find`
    pub const FIND: Usage = Usage::key(0x7e);
    /// `Mute`
    pub const MUTE: Usage = Usage::key(0x7f);
    /// `Volume Up`
    pub const VOLUME_UP: Usage = Usage::key(0x80);
    /// `Volume Down`
    pub const VOLUME_DOWN: Usage = Usage::key(0x81);
    /// `Keypad Comma`
    pub const KEYPAD_COMMA: Usage = Usage::key(0x85);
    /// `Keypad Equal Sign`
    pub const KEYPAD_EQUAL_SIGN: Usage = Usage::key(0x86);
    /// `International1`
    pub const INTERNATIONAL_1: Usage = Usage::key(0x87);
    /// `International2`
    pub const INTERNATIONAL_2: Usage = Usage::key(0x88);
    /// `International3`
    pub const INTERNATIONAL_3: Usage = Usage::key(0x89);
    /// `International4`
    pub const INTERNATIONAL_4: Usage = Usage::key(0x8a);
    /// `International5`
    pub const INTERNATIONAL_5: Usage = Usage::key(0x8b);
    /// `International6`
    pub const INTERNATIONAL_6: Usage = Usage::key(0x8c);
    /// `LANG1`
    pub const LANG_1: Usage = Usage::key(0x90);
    /// `LANG2`
    pub const LANG_2: Usage = Usage::key(0x91);
    /// `LANG3`
    pub const LANG_3: Usage = Usage::key(0x92);
    /// `LANG4`
    pub const LANG_4: Usage = Usage::key(0x93);
    /// `LANG5`
    pub const LANG_5: Usage = Usage::key(0x94);
    /// `Alternate Erase`
    pub const ALTERNATE_ERASE: Usage = Usage::key(0x99);
    /// `Cancel`
    pub const CANCEL: Usage = Usage::key(0x9b);
    /// `CrSel/Props`
    pub const CRSEL_PROPS: Usage = Usage::key(0xa3);
    /// `Keypad (`
    pub const KEYPAD_LEFT_PARENTHESIS: Usage = Usage::key(0xb6);
    /// `Keypad )`
    pub const KEYPAD_RIGHT_PARENTHESIS: Usage = Usage::key(0xb7);
    /// `Keypad +/-`
    pub const KEYPAD_PLUS_MINUS: Usage = Usage::key(0xd7);
    /// `LeftControl`
    pub const LEFT_CONTROL: Usage = Usage::key(0xe0);
    /// `LeftShift`
    pub const LEFT_SHIFT: Usage = Usage::key(0xe1);
    /// `LeftAlt`
    pub const LEFT_ALT: Usage = Usage::key(0xe2);
    /// `Left GUI`
    pub const LEFT_GUI: Usage = Usage::key(0xe3);
    /// `RightControl`
    pub const RIGHT_CONTROL: Usage = Usage::key(0xe4);
    /// `RightShift`
    pub const RIGHT_SHIFT: Usage = Usage::key(0xe5);
    /// `RightAlt`
    pub const RIGHT_ALT: Usage = Usage::key(0xe6);
    /// `Right GUI`
    pub const RIGHT_GUI: Usage = Usage::key(0xe7);
}
