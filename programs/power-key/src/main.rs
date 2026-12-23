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
use aspis_driver::pl061::{Key, LET_GO_MS};
use aspis_driver::{Process, now_ms, say, sleep_ms, with};
use aspis_rt::start::Start;

/// The controller's registers take a page.
const REGISTER_BITS: u8 = 12;
/// How long the driver waits at its start to see the key up, in
/// milliseconds. Somebody may be holding it.
const UP_WITHIN_MS: u64 = 1_000;

fn run(p: &mut Process<'_, '_>) -> u64 {
    let registers = p.registers("mmio0", REGISTER_BITS);
    let mut irq = Irq::named(p, "irq0");
    let mut key = Key::new(registers, POWER_PIN, now_ms);
    // From "ready" on a press counts, unless the key is held.
    let until = now_ms() + UP_WITHIN_MS;
    while !key.is_up() && now_ms() < until {
        sleep_ms(LET_GO_MS);
        key.look(now_ms);
    }
    p.ready();
    say!(p, "ready: the key is on the pin {POWER_PIN}");
    loop {
        let came = match key.look_in(now_ms()) {
            Some(ms) => irq.wait_for(ms),
            None => {
                irq.wait();
                true
            }
        };
        let pressed = key.look(now_ms);
        if came {
            irq.done();
        }
        if pressed {
            say!(p, "the power key was pressed");
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "power-key", run)
}

aspis_rt::entry!(main);
