// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A key as the input side gives it, and who is told of the keys that are held.

use core::fmt;

use aspis_interfaces::aspis::{
    screen::v1::types::{Chord, u1::Modifiers as Beside},
    surface::v1::{consts::MAX_KEY_TEXT, types::Modifiers},
};
use zeroize::Zeroize;

use crate::limits::{ATTENTION, HELD};

/// Most octets of what one key types.
pub const KEY_TEXT: usize = MAX_KEY_TEXT as usize;

/// What happened to a key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Down,
    Up,
    /// It is still down.
    Repeat,
}

/// A key of the keyboard, as `crates/input` works it out (step D4). It may be a
/// letter of a passphrase: its octets are wiped when it is dropped, and its
/// `Debug` shows none.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// The page of the USB HID Usage Tables in the upper 16 bits, the usage in
    /// the lower.
    pub usage: u32,
    pub action: Action,
    /// What is held beside it.
    pub modifiers: Modifiers,
    text: [u8; KEY_TEXT],
    long: u8,
}

impl Key {
    /// None if the text is longer than [`KEY_TEXT`].
    pub fn new(usage: u32, action: Action, modifiers: Modifiers, text: &str) -> Option<Key> {
        let mut key = Key {
            usage,
            action,
            modifiers,
            text: [0; KEY_TEXT],
            // It is at most 32, or the next line refuses it.
            long: text.len() as u8,
        };
        key.text
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        Some(key)
    }

    /// What it types.
    pub fn text(&self) -> &str {
        let octets = self.text.get(..self.long.into()).unwrap_or(&[]);
        core::str::from_utf8(octets).unwrap_or("")
    }

    /// Whether it is this chord's: the same key, with at least its modifiers.
    pub(crate) fn is(&self, chord: &Chord) -> bool {
        self.usage == chord.usage && self.modifiers.0 & chord.modifiers.0 == chord.modifiers.0
    }

    pub(crate) fn is_attention(&self) -> bool {
        self.is(&ATTENTION)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.usage.zeroize();
        self.modifiers.0.zeroize();
        self.text.zeroize();
        self.long.zeroize();
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key")
    }
}

/// The locks, at which no chord looks.
const LOCKS: u8 = Modifiers::CAPS_LOCK.0 | Modifiers::NUM_LOCK.0;

/// A chord without the locks.
pub(crate) fn plain(c: &Chord) -> Chord {
    Chord {
        modifiers: Beside(c.modifiers.0 & !LOCKS),
        usage: c.usage,
    }
}

/// Who was told that a key is down.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Told {
    /// Nobody: it was dropped, or the focus has gone since.
    Nobody,
    /// The window manager, of a reserved key.
    Manager,
    Surface(u64),
}

#[derive(Clone, Copy)]
struct Row {
    usage: u32,
    told: Told,
}

/// The keys that are down, the one held longest first.
pub(crate) struct Keys {
    rows: [Option<Row>; HELD],
}

impl Keys {
    pub(crate) const fn new() -> Keys {
        Keys { rows: [None; HELD] }
    }

    /// Whom the down of this key was told, or None if it isn't down.
    pub(crate) fn told(&self, usage: u32) -> Option<Told> {
        let row = self.rows.iter().flatten().find(|r| r.usage == usage);
        row.map(|r| r.told)
    }

    /// The key is down. If there are too many, the one that was held longest is
    /// let go of, and returned with whom it was told. A keyboard whose ups are
    /// lost would otherwise end up with no key that works.
    pub(crate) fn down(&mut self, usage: u32, told: Told) -> Option<(u32, Told)> {
        let oldest = match self.rows.last() {
            Some(Some(_)) => {
                let first = self.rows.first().copied().flatten();
                first.map(|r| r.usage)
            }
            _ => None,
        };
        let gone = oldest.and_then(|u| Some((u, self.up(u)?)));
        if let Some(free) = self.rows.iter_mut().find(|r| r.is_none()) {
            *free = Some(Row { usage, told });
        }
        gone
    }

    /// The key is up. Returns whom its down was told.
    pub(crate) fn up(&mut self, usage: u32) -> Option<Told> {
        let is = |r: &Option<Row>| r.is_some_and(|r| r.usage == usage);
        let at = self.rows.iter().position(is)?;
        let rest = self.rows.get_mut(at..)?;
        let told = rest.first().copied().flatten()?.told;
        if let Some(Some(gone)) = rest.first_mut() {
            gone.usage.zeroize();
        }
        rest.rotate_left(1);
        if let Some(last) = self.rows.last_mut() {
            *last = None;
        }
        Some(told)
    }

    /// A key that this one was told is down. It isn't told of that key any
    /// more.
    pub(crate) fn forget_one(&mut self, by: Told) -> Option<u32> {
        let mut all = self.rows.iter_mut().flatten();
        let row = all.find(|r| r.told == by)?;
        row.told = Told::Nobody;
        Some(row.usage)
    }

    /// The same for all of them, and how many there were.
    pub(crate) fn forget(&mut self, by: Told) -> u64 {
        let mut n = 0;
        while self.forget_one(by).is_some() {
            n += 1;
        }
        n
    }
}
