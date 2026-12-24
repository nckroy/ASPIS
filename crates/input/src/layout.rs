// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a key types: a [`Layout`] is a table, and [`Typing`] is the little
//! that has to be remembered between two keys.
//!
//! Text is for typing only. It never has a control character: Enter, Tab,
//! Backspace, Escape and Delete type nothing, and a client sees which key it
//! was. Nor does a key type anything while Control, Alt or GUI is held.
//!
//! A **dead key** types nothing itself, but changes the letter after it. If
//! the two don't join, both are typed. The American layout has none.
//!
//! What the format hasn't: a third sign on a key, which many layouts reach
//! with the right Alt key.

use core::fmt;

use zeroize::Zeroize;

use crate::usage::{Modifiers, Usage, keys};

/// What a key types, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sign {
    /// Nothing.
    None,
    /// This character.
    Char(char),
    /// Nothing yet: it joins with the next one, or else is this character.
    Dead(char),
}

/// Which lock changes a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    /// None.
    None,
    /// Caps Lock swaps the two signs: a letter.
    Caps,
    /// Without Num Lock it types nothing: a key of the keypad that is an
    /// arrow or another movement then.
    Num,
}

/// One key of a layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    /// Which key.
    pub usage: Usage,
    /// What it types without Shift.
    pub plain: Sign,
    /// And with it.
    pub shifted: Sign,
    /// Which lock changes it.
    pub lock: Lock,
}

/// What a dead key and the next character make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Join {
    /// The dead key's character.
    pub dead: char,
    /// The next one.
    pub with: char,
    /// Both together.
    pub gives: char,
}

/// A layout. A key that isn't in it types nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Its name, for people.
    pub name: &'static str,
    /// Its keys, each once.
    pub keys: &'static [Key],
    /// What its dead keys do.
    pub joins: &'static [Join],
}

/// The American layout, from the names that the HID Usage Tables 1.7 give the
/// keys (page 0x07).
pub const AMERICAN: Layout = Layout {
    name: "American",
    keys: &[
        letter(keys::A, 'a', 'A'),
        letter(keys::B, 'b', 'B'),
        letter(keys::C, 'c', 'C'),
        letter(keys::D, 'd', 'D'),
        letter(keys::E, 'e', 'E'),
        letter(keys::F, 'f', 'F'),
        letter(keys::G, 'g', 'G'),
        letter(keys::H, 'h', 'H'),
        letter(keys::I, 'i', 'I'),
        letter(keys::J, 'j', 'J'),
        letter(keys::K, 'k', 'K'),
        letter(keys::L, 'l', 'L'),
        letter(keys::M, 'm', 'M'),
        letter(keys::N, 'n', 'N'),
        letter(keys::O, 'o', 'O'),
        letter(keys::P, 'p', 'P'),
        letter(keys::Q, 'q', 'Q'),
        letter(keys::R, 'r', 'R'),
        letter(keys::S, 's', 'S'),
        letter(keys::T, 't', 'T'),
        letter(keys::U, 'u', 'U'),
        letter(keys::V, 'v', 'V'),
        letter(keys::W, 'w', 'W'),
        letter(keys::X, 'x', 'X'),
        letter(keys::Y, 'y', 'Y'),
        letter(keys::Z, 'z', 'Z'),
        two(keys::DIGIT_1, '1', '!'),
        two(keys::DIGIT_2, '2', '@'),
        two(keys::DIGIT_3, '3', '#'),
        two(keys::DIGIT_4, '4', '$'),
        two(keys::DIGIT_5, '5', '%'),
        two(keys::DIGIT_6, '6', '^'),
        two(keys::DIGIT_7, '7', '&'),
        two(keys::DIGIT_8, '8', '*'),
        two(keys::DIGIT_9, '9', '('),
        two(keys::DIGIT_0, '0', ')'),
        two(keys::SPACE, ' ', ' '),
        two(keys::MINUS, '-', '_'),
        two(keys::EQUAL, '=', '+'),
        two(keys::LEFT_BRACKET, '[', '{'),
        two(keys::RIGHT_BRACKET, ']', '}'),
        two(keys::BACKSLASH, '\\', '|'),
        // The key beside Enter on a European keyboard. The standard's fifth
        // footnote says what it types with the American layout.
        two(keys::NON_US_HASH, '\\', '|'),
        two(keys::SEMICOLON, ';', ':'),
        two(keys::APOSTROPHE, '\'', '"'),
        two(keys::GRAVE, '`', '~'),
        two(keys::COMMA, ',', '<'),
        two(keys::PERIOD, '.', '>'),
        two(keys::SLASH, '/', '?'),
        // The key beside the left Shift on a European keyboard, by its name.
        two(keys::NON_US_BACKSLASH, '\\', '|'),
        two(keys::KEYPAD_SLASH, '/', '/'),
        two(keys::KEYPAD_ASTERISK, '*', '*'),
        two(keys::KEYPAD_MINUS, '-', '-'),
        two(keys::KEYPAD_PLUS, '+', '+'),
        two(keys::KEYPAD_EQUAL, '=', '='),
        two(keys::KEYPAD_EQUAL_SIGN, '=', '='),
        two(keys::KEYPAD_COMMA, ',', ','),
        two(keys::KEYPAD_LEFT_PARENTHESIS, '(', '('),
        two(keys::KEYPAD_RIGHT_PARENTHESIS, ')', ')'),
        keypad(keys::KEYPAD_1, '1'),
        keypad(keys::KEYPAD_2, '2'),
        keypad(keys::KEYPAD_3, '3'),
        keypad(keys::KEYPAD_4, '4'),
        keypad(keys::KEYPAD_5, '5'),
        keypad(keys::KEYPAD_6, '6'),
        keypad(keys::KEYPAD_7, '7'),
        keypad(keys::KEYPAD_8, '8'),
        keypad(keys::KEYPAD_9, '9'),
        keypad(keys::KEYPAD_0, '0'),
        keypad(keys::KEYPAD_PERIOD, '.'),
    ],
    joins: &[],
};

const fn key(usage: Usage, plain: char, shifted: char, lock: Lock) -> Key {
    Key {
        usage,
        plain: Sign::Char(plain),
        shifted: Sign::Char(shifted),
        lock,
    }
}

const fn letter(usage: Usage, plain: char, shifted: char) -> Key {
    key(usage, plain, shifted, Lock::Caps)
}

const fn two(usage: Usage, plain: char, shifted: char) -> Key {
    key(usage, plain, shifted, Lock::None)
}

const fn keypad(usage: Usage, sign: char) -> Key {
    key(usage, sign, sign, Lock::Num)
}

impl Layout {
    /// What a key types.
    fn sign(&self, usage: Usage, shift: bool, locks: Locks) -> Sign {
        let Some(key) = self.keys.iter().find(|key| key.usage == usage) else {
            return Sign::None;
        };
        let shifted = match key.lock {
            Lock::None => shift,
            Lock::Caps => shift != locks.caps,
            Lock::Num if locks.num => shift,
            Lock::Num => return Sign::None,
        };
        if shifted { key.shifted } else { key.plain }
    }
}

/// Which locks are on, and so which lights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locks {
    /// Caps Lock.
    pub caps: bool,
    /// Num Lock.
    pub num: bool,
    /// Scroll Lock. It changes nothing here.
    pub scroll: bool,
}

impl Locks {
    /// How a node starts: with Num Lock on, so that the keypad types digits.
    pub const START: Locks = Locks {
        caps: false,
        num: true,
        scroll: false,
    };
}

/// No character. No layout has it.
const NO_CHAR: char = '\0';

/// What a key typed: nothing, one character, or two, if a dead key didn't
/// join with the next one. Its `Debug` doesn't say which.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Text([char; 2]);

impl Text {
    /// Nothing.
    pub const NONE: Text = Text([NO_CHAR; 2]);

    /// One character.
    pub const fn one(char: char) -> Text {
        Text([char, NO_CHAR])
    }

    /// The characters.
    pub fn chars(&self) -> &[char] {
        let len = self.0.iter().take_while(|char| **char != NO_CHAR).count();
        self.0.get(..len).unwrap_or(&[])
    }

    /// The last character alone: what a key types when it repeats.
    #[must_use]
    pub fn last(&self) -> Text {
        self.chars()
            .last()
            .map_or(Text::NONE, |char| Text::one(*char))
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Text(..)")
    }
}

impl Zeroize for Text {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// The locks, and a dead key that waits for the next one.
pub struct Typing {
    locks: Locks,
    dead: char,
}

impl Typing {
    /// As a node starts.
    pub const fn new() -> Typing {
        Typing {
            locks: Locks::START,
            dead: NO_CHAR,
        }
    }

    /// Which locks are on.
    pub const fn locks(&self) -> Locks {
        self.locks
    }

    /// A press of a lock turns it on or off. Another key does nothing here.
    pub fn toggle(&mut self, usage: Usage) {
        let lock = match usage {
            keys::CAPS_LOCK => &mut self.locks.caps,
            keys::NUM_LOCK => &mut self.locks.num,
            keys::SCROLL_LOCK => &mut self.locks.scroll,
            _ => return,
        };
        *lock = !*lock;
    }

    /// What this press types. A modifier or a lock lets a dead key wait on.
    /// Any other key ends that, and one that types nothing drops it.
    pub fn press(&mut self, layout: &Layout, usage: Usage, modifiers: Modifiers) -> Text {
        const NO_TEXT: Modifiers = Modifiers::CONTROL.with(Modifiers::ALT).with(Modifiers::GUI);
        if usage.is_modifier() || usage.is_lock() {
            return Text::NONE;
        }
        let sign = if modifiers.any(NO_TEXT) {
            Sign::None
        } else {
            layout.sign(usage, modifiers.any(Modifiers::SHIFT), self.locks)
        };
        let dead = self.dead;
        self.drop_dead();
        match sign {
            Sign::None => Text::NONE,
            Sign::Dead(char) if dead == NO_CHAR => {
                self.dead = char;
                Text::NONE
            }
            Sign::Char(char) if dead == NO_CHAR => Text::one(char),
            Sign::Char(char) | Sign::Dead(char) => layout
                .joins
                .iter()
                .find(|join| join.dead == dead && join.with == char)
                .map_or(Text([dead, char]), |join| Text::one(join.gives)),
        }
    }

    /// Forgets and overwrites a dead key that waits.
    pub fn drop_dead(&mut self) {
        self.dead.zeroize();
    }
}

impl Default for Typing {
    fn default() -> Typing {
        Typing::new()
    }
}

impl fmt::Debug for Typing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Typing(..)")
    }
}

impl Drop for Typing {
    fn drop(&mut self) {
        self.drop_dead();
    }
}
