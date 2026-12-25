// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What came of a flood: the letters A to Z in their order, again and again,
//! more of them than the driver can hold while the server does nothing.
//!
//! The order shows where some are missing. A `lost` must say so, before the
//! next letter or, since the device's last buffers may still take a small
//! group after it dropped another, right after it.

use core::fmt;

use aspis_input::usage::{Usage, keys};

const LETTERS: u16 = 26;

/// What came, in numbers.
#[derive(Clone, Copy, Default)]
pub struct Sum {
    keys: u32,
    losses: u32,
    untold: u32,
    held: u32,
}

impl fmt::Display for Sum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Sum {
            keys,
            losses,
            untold,
            held,
        } = self;
        write!(
            f,
            "{keys} letters came; {losses} losses told, {untold} not told; {held} held"
        )
    }
}

#[derive(Default)]
pub struct Flood {
    sum: Sum,
    /// The last letter, from 0.
    last: Option<u16>,
    /// Whether a loss was told since.
    told: bool,
    /// Whether letters were missing before it, and nothing was told yet.
    owed: bool,
}

impl Flood {
    pub fn down(&mut self, key: Usage) {
        let Some(letter) = key
            .id()
            .checked_sub(keys::A.id())
            .filter(|n| *n < LETTERS && key.is_key())
        else {
            return;
        };
        self.sum.keys += 1;
        let next = self.last.map_or(0, |last| (last + 1) % LETTERS);
        let told = core::mem::take(&mut self.told);
        if letter != next && !told {
            // Two in a row without a word.
            self.sum.untold += u32::from(self.owed);
            self.owed = true;
        }
        self.last = Some(letter);
    }

    pub fn lost(&mut self) {
        self.sum.losses += 1;
        self.told = true;
        self.owed = false;
    }

    /// The sum at the end, with so many keys held.
    pub fn sum(&self, held: u32) -> Sum {
        Sum {
            untold: self.sum.untold + u32::from(self.owed),
            held,
            ..self.sum
        }
    }
}
