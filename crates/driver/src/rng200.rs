// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The random number generator of the Raspberry Pi 4 and 400, Broadcom's
//! RNG200 (`brcm,bcm2711-rng200` in the device tree).
//!
//! It makes a word of 32 bits every 44 microseconds, and holds 16 of them
//! until they are read. The first bits after a start are left out, as many
//! as the driver says.
//!
//! **There is no public description of it.** What is here comes from what
//! Raspberry Pi's own Linux, OpenBSD, NetBSD and the UEFI firmware do with it,
//! and from a Raspberry Pi 400, on 2026-12-28:
//!
//! - the firmware leaves it running, after 36,864 bits left out;
//! - it goes on when the bits of [`GENERATE`] are cleared, so it can't be
//!   turned off by them. A reset empties it, and has it count its first bits
//!   anew;
//! - [`LEFT_OUT`] outlasts a reset.

use zeroize::Zeroize;

use crate::Registers;

/// How it runs.
pub const CONTROL: u64 = 0x00;
/// Bit 0 holds the part in reset that tests the bits and keeps the words.
pub const RESET: u64 = 0x04;
/// Bit 0 holds the part in reset that makes the bits.
pub const RESET_BITS: u64 = 0x08;
/// How many bits are left out after a reset.
pub const LEFT_OUT: u64 = 0x10;
/// What happened. A bit is cleared by writing it.
pub const STATUS: u64 = 0x18;
/// The next word. It is there if [`COUNT`] says so.
pub const WORD: u64 = 0x20;
/// How many words are there, in bits 0 to 7.
pub const COUNT: u64 = 0x24;

/// CONTROL: it generates. Raspberry Pi's Linux sets all of these.
pub const GENERATE: u32 = 0x1fff;
/// CONTROL: about a million samples a second.
pub const RATE: u32 = 3 << 13;
/// The first bits that are left out: Raspberry Pi's number, since the first
/// ones are "less random". They take 0.37 s.
pub const FIRST_BITS: u32 = 0x4_0000;
/// STATUS: the device's own test of its bits failed.
pub const TEST_FAILED: u32 = 1 << 5;
/// STATUS: it failed, and makes no more until it is reset.
pub const LOCKED: u32 = 1 << 31;

/// How many octets [`Rng200::read`] gives.
pub const OCTETS: usize = 512;
/// How many pauses in a row the device may have no word. With pauses of 1 ms
/// that is more than twice the time of the first bits.
pub const PAUSES: u32 = 1_000;

/// Why the device gave nothing. Only a start helps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// Its own test failed: STATUS.
    Test(u32),
    /// No word came in [`PAUSES`] pauses.
    Late,
}

impl core::fmt::Display for Failed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Failed::Test(status) => write!(f, "its own test failed, with status {status:#x}"),
            Failed::Late => f.write_str("it gave no word in time"),
        }
    }
}

/// The generator.
#[derive(Debug)]
pub struct Rng200<R> {
    registers: R,
}

impl<R: Registers> Rng200<R> {
    /// Takes the generator as it is. [`Rng200::start`] makes it ready.
    pub fn new(registers: R) -> Self {
        Rng200 { registers }
    }

    /// Starts it anew, whatever it did before, and drops the words that it
    /// holds.
    pub fn start(&mut self) {
        let r = &self.registers;
        // Before the reset, from which on it counts: it doesn't wait for a
        // driver whose budget ends here.
        r.write(LEFT_OUT, FIRST_BITS);
        r.write(CONTROL, RATE);
        r.write(RESET_BITS, 1);
        r.write(RESET, 1);
        r.write(STATUS, u32::MAX);
        r.write(RESET, 0);
        r.write(RESET_BITS, 0);
        r.write(CONTROL, RATE | GENERATE);
    }

    /// Fills `out`, which is all zero if that fails. While there is no word,
    /// it calls `pause`, which takes a millisecond or longer.
    pub fn read(&mut self, out: &mut [u8; OCTETS], mut pause: impl FnMut()) -> Result<(), Failed> {
        let done = self.fill(out, &mut pause);
        if done.is_err() {
            out.zeroize();
        }
        done
    }

    fn fill(&self, out: &mut [u8; OCTETS], pause: &mut impl FnMut()) -> Result<(), Failed> {
        let (words, _) = out.as_chunks_mut::<4>();
        let mut words = words.iter_mut();
        let mut pauses = 0;
        while words.len() > 0 {
            let there = (self.registers.read(COUNT) & 0xff) as usize;
            if there == 0 {
                self.test()?;
                if pauses == PAUSES {
                    return Err(Failed::Late);
                }
                pauses += 1;
                pause();
                continue;
            }
            pauses = 0;
            for word in words.by_ref().take(there) {
                *word = self.registers.read(WORD).to_le_bytes();
            }
        }
        // It stands for all of them: a failure stays until it is cleared.
        self.test()
    }

    /// Whether the device's own test holds.
    fn test(&self) -> Result<(), Failed> {
        let status = self.registers.read(STATUS);
        if status & (TEST_FAILED | LOCKED) != 0 {
            return Err(Failed::Test(status));
        }
        Ok(())
    }
}
