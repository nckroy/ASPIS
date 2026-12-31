// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The watchdog of the Raspberry Pi 4's power-management block
//! (`brcm,bcm2835-pm-wdt` in the device tree). Its registers are as Trusted
//! Firmware-A has them (`plat/rpi/common/rpi3_pm.c`), which resets the board with
//! it.
//!
//! **It has one stage, of 16 s at the most,** and no interrupt. `aspis.watchdog`
//! promises two stages, of any length. So the driver counts them itself, and
//! feeds the hardware every [`FEEDS_S`] seconds up to the end of the second:
//!
//! - when the driver, its core or the kernel hangs, the board resets
//!   [`HARDWARE_S`] seconds after the last feed;
//! - when nobody pets, the driver goes on feeding until the second stage is over,
//!   and the last feed is only as long as what is left of it.
//!
//! **A new run finds the hardware as it is,** and can't know what the stages were.
//! It doesn't feed before somebody arms the watchdog anew or pets it, so the reset
//! comes if nobody does.
//!
//! **Another register says how the board starts after a reset** ([`RSTS`]): the
//! number of the partition that the board's bootloader is to start. A reset leaves it
//! alone. [`COMPUTER`] is no partition's. A bootloader whose settings say so
//! (`[partition=62]`, `BOOT_ORDER=0xf3`) answers it with a start from a computer at
//! the USB-C port. Another looks for that partition in vain, and starts as usual.
//!
//! The rest of the block switches power domains. The driver leaves that alone.

use crate::Registers;
use crate::gwdt::{NotArmed, OutOfRange, State};

/// Reset control: what happens when the count runs out.
pub const RSTC: u64 = 0x1c;
/// Reset status. Its bits 0, 2, 4, 6, 8 and 10 are the partition's number.
pub const RSTS: u64 = 0x20;
pub const PARTITION: u32 = 0x555;
/// The number 62, in those bits.
pub const COMPUTER: u32 = 0x554;
/// How many ticks are left, in its low 20 bits.
pub const WDOG: u64 = 0x24;
/// Every write needs this in its high octet, and is ignored otherwise.
pub const PASSWORD: u32 = 0x5a << 24;
/// RSTC: the bits that say what happens, and the reset of the whole board.
pub const WHAT: u32 = 3 << 4;
pub const FULL_RESET: u32 = 2 << 4;
/// WDOG's ticks in a second.
pub const TICKS: u64 = 1 << 16;

/// How long the hardware goes without a feed, and how often it gets one.
pub const HARDWARE_S: u64 = 15;
pub const FEEDS_S: u64 = 4;
const _: () = assert!(HARDWARE_S * TICKS < 1 << 20 && 3 * FEEDS_S < HARDWARE_S);

/// The watchdog. Times are counts of the system's counter.
#[derive(Debug)]
pub struct PmWdt<R> {
    registers: R,
    hz: u64,
    /// A stage's length, once somebody armed it in this run.
    stage: Option<u64>,
    /// When the first stage began.
    since: u64,
}

impl<R: Registers> PmWdt<R> {
    /// Takes the watchdog as it is, and changes nothing. `hz` isn't 0.
    pub fn adopt(registers: R, hz: u64) -> PmWdt<R> {
        PmWdt {
            registers,
            hz,
            stage: None,
            since: 0,
        }
    }

    fn is_armed(&self) -> bool {
        self.registers.read(RSTC) & WHAT == FULL_RESET
    }

    /// Has the board reset after `counts`, or [`HARDWARE_S`] if that is less.
    fn feed(&self, counts: u64) {
        let ticks = u128::from(counts) * u128::from(TICKS) / u128::from(self.hz);
        let most = HARDWARE_S * TICKS;
        let ticks = u64::try_from(ticks).unwrap_or(most).clamp(1, most);
        self.registers.write(WDOG, PASSWORD | ticks as u32);
        self.set(FULL_RESET);
    }

    fn set(&self, what: u32) {
        let others = self.registers.read(RSTC) & !WHAT & 0xff_ffff;
        self.registers.write(RSTC, PASSWORD | others | what);
    }

    /// Arms it with stages of `ms`, or sets an armed one's anew, and starts the
    /// first. Returns the stage in milliseconds.
    pub fn arm(&mut self, ms: u32, now: u64) -> Result<u32, OutOfRange> {
        let counts = u64::from(ms).checked_mul(self.hz).ok_or(OutOfRange)?;
        let stage = counts.div_ceil(1_000);
        if stage == 0 {
            return Err(OutOfRange);
        }
        (self.stage, self.since) = (Some(stage), now);
        self.feed(2 * stage);
        Ok(ms)
    }

    /// Starts the first stage anew.
    pub fn pet(&mut self, now: u64) -> Result<(), NotArmed> {
        if !self.is_armed() {
            return Err(NotArmed);
        }
        self.since = now;
        self.feed(self.stage.map_or(u64::MAX, |s| 2 * s));
        Ok(())
    }

    /// Stops it, whether it runs or not.
    pub fn disarm(&mut self) {
        self.stage = None;
        self.set(0);
    }

    /// Has the board's bootloader wait for a computer after the next reset, or start
    /// as usual.
    pub fn start_from_computer(&self, yes: bool) {
        let others = self.registers.read(RSTS) & !PARTITION & 0xff_ffff;
        let number = if yes { COMPUTER } else { 0 };
        self.registers.write(RSTS, PASSWORD | others | number);
    }

    pub fn state(&self, now: u64) -> State {
        let armed = self.is_armed();
        let over = |s| now.saturating_sub(self.since) >= s;
        State {
            armed,
            warned: armed && self.stage.is_some_and(over),
        }
    }

    /// Feeds the hardware, if the stages aren't over, and says when to call this
    /// again. `None` if only somebody else's call can change anything.
    pub fn look(&mut self, now: u64) -> Option<u64> {
        let stage = self.stage?;
        let left = (2 * stage).checked_sub(now.saturating_sub(self.since))?;
        // Once they are over the board resets, and nothing here holds it up.
        if left == 0 || !self.is_armed() {
            return None;
        }
        self.feed(left);
        Some(now.saturating_add(FEEDS_S * self.hz))
    }
}
