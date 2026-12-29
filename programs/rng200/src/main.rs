// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The driver of the Raspberry Pi 4's random number generator (ADR 0021, rule
//! 12). It is a source of the entropy service, and serves nobody (ADR 0076,
//! rules 3 to 5): how it is one is [`aspis_driver::source`]'s, and how the
//! device is run [`aspis_driver::rng200`]'s.
//!
//! It starts the device anew in each run, whatever the firmware or the last
//! run did with it. A device that fails is started once more, and a second
//! failure in a row ends the driver.
//!
//! It uses no interrupt. A submission's words take the device 6 ms, and the
//! driver sleeps a millisecond whenever it has none.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_driver::rng200::{self, Rng200};
use aspis_driver::source::{Generator, OCTETS, Source};
use aspis_driver::{Log, Process, say, sleep_ms, with};
use aspis_rt::start::Start;
use aspis_rt::window::Mmio;

const _: () = assert!(rng200::OCTETS == OCTETS);

/// The registers take a page.
const REGISTER_BITS: u8 = 12;

/// The device, and where the driver says that it failed.
struct Chip {
    rng: Rng200<Mmio>,
    log: Log,
}

fn pause() {
    sleep_ms(1);
}

impl Generator for Chip {
    fn read_or_end(&mut self, out: &mut [u8; OCTETS]) -> usize {
        if let Err(why) = self.rng.read(out, pause) {
            self.log.say(format_args!("the device failed: {why}"));
            self.rng.start();
            if let Err(why) = self.rng.read(out, pause) {
                panic!("the device failed again after its reset: {why}");
            }
            self.log.say(format_args!("the device was reset"));
        }
        OCTETS
    }

    fn gave(&self, p: &Process<'_, '_>, times: u64) {
        say!(p, "gave samples {times} times");
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let mut rng = Rng200::new(p.registers("mmio0", REGISTER_BITS));
    rng.start();
    let source = Source::find(p);
    p.ready();
    say!(p, "ready: the Raspberry Pi 4's generator");
    let log = p.log();
    source.feed(p, &mut Chip { rng, log })
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "rng200", run)
}

aspis_rt::entry!(main);
