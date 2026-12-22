// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A key on a pin of Arm's PrimeCell GPIO controller (PL061; its Technical
//! Reference Manual, ARM DDI 0190).
//!
//! The controller has 8 pins and one interrupt for all. The key's driver
//! owns the whole controller, and lets the key's pin alone interrupt.

use crate::Registers;

/// The registers that a key needs. Each has a bit for each pin.
pub mod reg {
    /// Which pins are outputs.
    pub const DIR: u64 = 0x400;
    /// Which interrupt by level, not by edge.
    pub const IS: u64 = 0x404;
    /// Which interrupt by both edges.
    pub const IBE: u64 = 0x408;
    /// Which interrupt by the rising edge, not the falling one.
    pub const IEV: u64 = 0x40c;
    /// Which interrupt at all.
    pub const IE: u64 = 0x410;
    /// Which interrupt now.
    pub const MIS: u64 = 0x418;
    /// A 1 forgets a pin's edge.
    pub const IC: u64 = 0x41c;
}

/// The controller's pins.
pub const PINS: u32 = 8;

/// Two edges closer than this are the same press, in milliseconds.
pub const SAME_PRESS_MS: u64 = 500;

/// A key, on one pin. It is pressed at the pin's rising edge.
#[derive(Debug)]
pub struct Key<R> {
    regs: R,
    /// The pin's bit.
    bit: u32,
    /// When the last edge came.
    last_ms: Option<u64>,
}

impl<R: Registers> Key<R> {
    /// Sets the controller up for the key on `pin`, which is less than
    /// [`PINS`]. A press that came before this is forgotten.
    pub fn new(regs: R, pin: u32) -> Key<R> {
        assert!(pin < PINS, "a pin {pin}");
        let bit = 1 << pin;
        // None interrupts while the pin changes.
        regs.write(reg::IE, 0);
        for clear in [reg::DIR, reg::IS, reg::IBE] {
            regs.write(clear, regs.read(clear) & !bit);
        }
        regs.write(reg::IEV, regs.read(reg::IEV) | bit);
        regs.write(reg::IC, u32::MAX >> (32 - PINS));
        regs.write(reg::IE, bit);
        Key {
            regs,
            bit,
            last_ms: None,
        }
    }

    /// Whether the key was pressed since the last look, at `now_ms`. It lets
    /// go of the controller's interrupt. An edge within [`SAME_PRESS_MS`] of
    /// the one before is the same press.
    pub fn pressed(&mut self, now_ms: u64) -> bool {
        if self.regs.read(reg::MIS) & self.bit == 0 {
            return false;
        }
        self.regs.write(reg::IC, self.bit);
        let same = |last: u64| now_ms.saturating_sub(last) < SAME_PRESS_MS;
        !self.last_ms.replace(now_ms).is_some_and(same)
    }
}
