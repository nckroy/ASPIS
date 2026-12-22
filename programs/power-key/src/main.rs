// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The power key's driver (ADR 0075): it logs each press, and does nothing
//! else yet. The request to shut the node down is C72's.
//!
//! The key is on a pin of a PL061, a controller of general-purpose I/O
//! pins, which is the driver's alone: `mmio0` is its registers, and `irq0`
//! its interrupt.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_devices::tree::POWER_PIN;
use aspis_driver::irq::Irq;
use aspis_driver::pl061::Key;
use aspis_driver::{Process, now_ms, say, with};
use aspis_rt::start::Start;

/// The controller's registers take a page.
const REGISTER_BITS: u8 = 12;

fn run(p: &mut Process<'_, '_>) -> u64 {
    let registers = p.registers("mmio0", REGISTER_BITS);
    let mut irq = Irq::named(p, "irq0");
    let mut key = Key::new(registers, POWER_PIN);
    p.ready();
    say!(p, "ready: the key is on the pin {POWER_PIN}");
    loop {
        irq.wait();
        let pressed = key.pressed(now_ms());
        irq.done();
        if pressed {
            say!(p, "the power key was pressed");
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "power-key", run)
}

aspis_rt::entry!(main);
