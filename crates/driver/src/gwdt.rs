// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The generic watchdog of Arm's Base System Architecture (`sbsa-gwdt` in
//! QEMU, `arm,sbsa-gwdt` in the device tree).
//!
//! It has two frames of registers, control and refresh, and counts at the
//! rate of the system's counter. When its timeout has passed, it raises an
//! interrupt, WS0, and starts again. When it passes a second time, it
//! resets the machine (WS1). A write to the refresh frame, or to the control
//! frame's settings, starts the first stage anew.
//!
//! The driver uses no interrupt: whoever arms the watchdog asks whether the
//! first stage has run out ([`Gwdt::state`]).

use crate::Registers;

/// The control frame's registers.
pub mod control {
    /// Control and status.
    pub const WCS: u64 = 0x000;
    /// The timeout's low half, in counts.
    pub const WOR: u64 = 0x008;
    /// Its next 16 bits, from revision 1 on.
    pub const WOR_HIGH: u64 = 0x00c;
    /// What it is.
    pub const W_IIDR: u64 = 0xfcc;
}

/// The refresh frame's: a write of any value refreshes.
pub const WRR: u64 = 0x000;

/// WCS: it runs.
pub const EN: u32 = 1 << 0;
/// WCS: the first stage has run out.
pub const WS0: u32 = 1 << 1;

/// The timeout is 0, or longer than the hardware counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfRange;

/// The watchdog isn't armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotArmed;

/// Whether it runs, and whether its first stage has run out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub armed: bool,
    pub warned: bool,
}

/// The watchdog.
#[derive(Debug)]
pub struct Gwdt<C, R> {
    control: C,
    refresh: R,
    /// The counter's rate, in hertz.
    hz: u64,
    /// The longest timeout, in counts.
    most: u64,
}

impl<C: Registers, R: Registers> Gwdt<C, R> {
    /// Takes the watchdog as it is. **It changes nothing:** one that runs
    /// goes on, so a driver that starts again doesn't stop the watch.
    /// `hz` isn't 0.
    pub fn adopt(control: C, refresh: R, hz: u64) -> Gwdt<C, R> {
        // Revision 0 has no high half.
        let revision = control.read(control::W_IIDR) >> 16 & 0xf;
        let bits = if revision == 0 { 32 } else { 48 };
        Gwdt {
            control,
            refresh,
            hz,
            most: (1 << bits) - 1,
        }
    }

    /// Arms it with a timeout of `ms`, or sets an armed one's anew, and
    /// starts the first stage. Returns the timeout in milliseconds, which
    /// isn't shorter than what was asked for.
    pub fn arm(&mut self, ms: u32) -> Result<u32, OutOfRange> {
        let counts = (u128::from(ms) * u128::from(self.hz)).div_ceil(1_000);
        let counts = u64::try_from(counts).map_err(|_| OutOfRange)?;
        if counts == 0 || counts > self.most {
            return Err(OutOfRange);
        }
        let actual = u128::from(counts) * 1_000 / u128::from(self.hz);
        let actual = u32::try_from(actual).map_err(|_| OutOfRange)?;
        // It stands still while the two halves are written: between them,
        // the timeout could be next to nothing.
        self.control.write(control::WCS, 0);
        self.control.write(control::WOR, counts as u32);
        if self.most > u64::from(u32::MAX) {
            self.control.write(control::WOR_HIGH, (counts >> 32) as u32);
        }
        self.control.write(control::WCS, EN);
        Ok(actual)
    }

    /// Starts the first stage anew.
    pub fn pet(&mut self) -> Result<(), NotArmed> {
        if !self.state().armed {
            return Err(NotArmed);
        }
        self.refresh.write(WRR, 0);
        Ok(())
    }

    /// Stops it, whether it runs or not.
    pub fn disarm(&mut self) {
        self.control.write(control::WCS, 0);
    }

    pub fn state(&self) -> State {
        let wcs = self.control.read(control::WCS);
        let armed = wcs & EN != 0;
        State {
            armed,
            warned: armed && wcs & WS0 != 0,
        }
    }
}
