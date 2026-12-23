// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A key on a pin of Arm's PrimeCell GPIO controller (PL061; its Technical
//! Reference Manual, ARM DDI 0190).
//!
//! The controller has 8 pins and one interrupt for all. The key's driver
//! owns the whole controller, and lets the key's pin alone interrupt.
//!
//! **A press counts only once the driver has seen the key let go before it,
//! for [`LET_GO_MS`]** (ADR 0081, rule 3), since a second press during a
//! shutdown cuts the power. So a key that is held is one press, however long,
//! and one that bounces as it is let go is none. The driver has 1% of a core,
//! so it may look long after an edge came, and can't tell when that was. An
//! edge that it finds before it has seen the key up for long enough counts as
//! a bounce, and the time starts again.

use crate::Registers;

/// The registers that a key needs. Each has a bit for each pin.
pub mod reg {
    /// The level of the pins whose bits `pins` has. The controller takes the
    /// mask from the address.
    pub const fn data(pins: u32) -> u64 {
        ((pins & 0xff) << 2) as u64
    }
    /// Which pins are outputs.
    pub const DIR: u64 = 0x400;
    /// Which interrupt by level, not by edge.
    pub const IS: u64 = 0x404;
    /// Which interrupt by both edges.
    pub const IBE: u64 = 0x408;
    /// Which interrupt at all.
    pub const IE: u64 = 0x410;
    /// Which interrupt now.
    pub const MIS: u64 = 0x418;
    /// A 1 forgets a pin's edge.
    pub const IC: u64 = 0x41c;
}

/// The controller's pins.
pub const PINS: u32 = 8;

/// How long the key must be seen up before its next press counts, in
/// milliseconds.
pub const LET_GO_MS: u64 = 50;

/// What the driver knows of the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    /// It is down, or was when the driver last looked.
    Down,
    /// It was up at this time, in milliseconds, and nothing came since.
    LetGo(u64),
    /// It was up for [`LET_GO_MS`]: the next edge is a press.
    Up,
}

/// A key, on one pin. It is down while the pin is high.
#[derive(Debug)]
pub struct Key<R> {
    regs: R,
    /// The pin's bit.
    bit: u32,
    seen: Seen,
}

impl<R: Registers> Key<R> {
    /// Sets the controller up for the key on `pin`, which is less than
    /// [`PINS`]. A press that came before this is forgotten. `now_ms` is the
    /// clock.
    pub fn new(regs: R, pin: u32, now_ms: impl Fn() -> u64) -> Key<R> {
        assert!(pin < PINS, "a pin {pin}");
        let bit = 1 << pin;
        // None interrupts while the pin changes.
        regs.write(reg::IE, 0);
        for clear in [reg::DIR, reg::IS] {
            regs.write(clear, regs.read(clear) & !bit);
        }
        regs.write(reg::IBE, regs.read(reg::IBE) | bit);
        regs.write(reg::IC, u32::MAX >> (32 - PINS));
        regs.write(reg::IE, bit);
        let mut key = Key {
            regs,
            bit,
            seen: Seen::Down,
        };
        key.seen = key.level(now_ms);
        key
    }

    /// What the pin's level alone says. The time is read after it: read
    /// before, it could be long before the key was let go.
    fn level(&self, now_ms: impl Fn() -> u64) -> Seen {
        match self.regs.read(reg::data(self.bit)) & self.bit {
            0 => Seen::LetGo(now_ms()),
            _ => Seen::Down,
        }
    }

    /// Looks at the key, after an interrupt or once [`Key::look_in`] has
    /// passed. Whether it was pressed since the last look. It lets go of the
    /// controller's interrupt.
    pub fn look(&mut self, now_ms: impl Fn() -> u64) -> bool {
        // The other way around: nothing came up to here.
        let now = now_ms();
        let edge = self.regs.read(reg::MIS) & self.bit != 0;
        if edge {
            // Before the level is read, so that an edge after that stays.
            self.regs.write(reg::IC, self.bit);
        }
        let pressed = edge && self.seen == Seen::Up;
        self.seen = match self.seen {
            Seen::Up if !edge => Seen::Up,
            Seen::LetGo(at) if !edge => match now.saturating_sub(at) {
                LET_GO_MS.. => Seen::Up,
                _ => Seen::LetGo(at),
            },
            _ => self.level(now_ms),
        };
        pressed
    }

    /// In how many milliseconds the key wants to be looked at, if no
    /// interrupt comes before. None: only an interrupt brings anything new.
    pub fn look_in(&self, now_ms: u64) -> Option<u64> {
        match self.seen {
            Seen::LetGo(at) => Some((at + LET_GO_MS).saturating_sub(now_ms)),
            Seen::Down | Seen::Up => None,
        }
    }

    /// Whether the next press counts.
    pub fn is_up(&self) -> bool {
        self.seen == Seen::Up
    }
}
