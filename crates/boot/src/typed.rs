// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The page through which a second console hands its lines to the boot
//! monitor (ADR 0073, rule 11), in test builds alone. The root server makes
//! it, and gives it to the one entry with the route `monitor_input`.
//!
//! | Octets | What |
//! |---|---|
//! | 0-7 | How many lines were ever written |
//! | 8 + 88 n, n below [`SLOTS`] | The length of a line in 8 octets, then the line in [`MAX_LINE`] |
//!
//! Line number i, from 0, is in slot i modulo [`SLOTS`]. Numbers are
//! little-endian: both ends are on one node, in one image.
//!
//! **Neither side waits for the other.** The driver writes a line, and then the
//! count, with release. The monitor looks at the count when it looks at the
//! UART. If it was away for too long, lines were overwritten, and it says that
//! some are lost.
//!
//! **The monitor doesn't trust the page:** whatever is in there, a look at it
//! ends, and gives a line of at most [`MAX_LINE`] octets, or says that one is
//! lost. The count stays from one run of the driver to the next, and a line
//! that a run didn't finish was never counted.

use crate::command::{Got, MAX_LINE};

/// How many lines the page keeps.
pub const SLOTS: u64 = 32;
const COUNT: u64 = 0;
const FIRST: u64 = 8;
const LENGTH: u64 = 8;
const SLOT: u64 = LENGTH + MAX_LINE as u64;
const _: () = assert!(SLOT.is_multiple_of(8) && FIRST + SLOTS * SLOT <= 4096);

/// Lines that are sure to stay while the next one is written.
const KEPT: u64 = SLOTS - 1;

/// The page, as each side has it mapped. Every offset is inside.
pub trait Page {
    fn read(&self, at: u64, out: &mut [u8]);
    fn write(&self, at: u64, octets: &[u8]);
    /// A word at a multiple of 8, in one access.
    fn word(&self, at: u64) -> u64;
    /// Writes such a word after all that was written before it.
    fn publish(&self, at: u64, value: u64);
    /// What was accessed before comes before what is accessed later.
    fn order(&self);
}

/// Defines a type that has the page in a window of `aspis-rt`'s, which this
/// crate doesn't know. The window is one page, so every access is inside it.
#[macro_export]
macro_rules! typed_page {
    ($(#[$doc:meta])* $vis:vis $name:ident) => {
        $(#[$doc])*
        $vis struct $name($vis aspis_rt::window::Rw);

        impl $crate::typed::Page for $name {
            fn read(&self, at: u64, out: &mut [u8]) {
                self.0.read(at, out);
            }

            fn write(&self, at: u64, octets: &[u8]) {
                self.0.write(at, octets);
            }

            fn word(&self, at: u64) -> u64 {
                self.0.read_word(at).unwrap_or(0)
            }

            fn publish(&self, at: u64, value: u64) {
                self.0.store_word_release(at, value);
            }

            fn order(&self) {
                self.0.order();
            }
        }
    };
}

fn slot(line: u64) -> u64 {
    FIRST + line % SLOTS * SLOT
}

/// Writes a line for the monitor. False if it is longer than [`MAX_LINE`]:
/// then nothing is written. One process writes at a time.
pub fn put(page: &impl Page, line: &[u8]) -> bool {
    if line.len() > MAX_LINE {
        return false;
    }
    let count = page.word(COUNT);
    let at = slot(count);
    // A reader that sees any of the line sees the count that came before it.
    page.order();
    page.write(at, &(line.len() as u64).to_le_bytes());
    page.write(at + LENGTH, line);
    page.publish(COUNT, count.wrapping_add(1));
    true
}

/// The monitor's side: how many lines it has seen.
#[derive(Debug, Default)]
pub struct Reader {
    seen: u64,
}

impl Reader {
    pub const fn new() -> Reader {
        Reader { seen: 0 }
    }

    /// The next line, in `into`, if there is one.
    pub fn next<'a>(&mut self, page: &impl Page, into: &'a mut [u8; MAX_LINE]) -> Option<Got<'a>> {
        let count = page.word(COUNT);
        page.order();
        if count == self.seen {
            return None;
        }
        if self.missed(count) {
            return Some(Got::Dropped);
        }
        let at = slot(self.seen);
        let mut len = [0; LENGTH as usize];
        page.read(at, &mut len);
        page.read(at + LENGTH, into);
        page.order();
        // The writer may have come round to this slot meanwhile.
        if self.missed(page.word(COUNT)) {
            return Some(Got::Dropped);
        }
        self.seen = self.seen.wrapping_add(1);
        let len = usize::try_from(u64::from_le_bytes(len)).ok();
        Some(match len.and_then(|n| into.get(..n)) {
            Some(line) => Got::Line(line),
            None => Got::Dropped,
        })
    }

    /// Whether the next line isn't there any more, with this count. Then the
    /// oldest that is there comes next. So it is with a count that went back,
    /// which no honest writer's does.
    fn missed(&mut self, count: u64) -> bool {
        let missed = count.wrapping_sub(self.seen) > KEPT;
        if missed {
            self.seen = count.wrapping_sub(KEPT.min(count));
        }
        missed
    }
}
