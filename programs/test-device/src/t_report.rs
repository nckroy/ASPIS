// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The device manager's client, as the PCIe driver is: it makes that driver's
//! report (`aspis_devices::report`), of functions that no machine
//! has. After the first function it goes no further until the device manager
//! has been started again. The report must then start anew, and go through
//! whole.
//!
//! It disturbs no driver: the functions match no role, and it never says that
//! its run is new.

use aspis_devices::Bus;
use aspis_devices::report::{CallError, Found, Manager, report};
use aspis_driver::reporter::Reporter;
use aspis_driver::{Process, now_ms, say, sleep_ms, stay};

/// The vendor 0xffff is nobody's.
const VENDOR: u16 = 0xffff;
const FUNCTIONS: u8 = 3;

/// How often it looks whether the device manager is gone, and how often at
/// most.
const EVERY_MS: u64 = 250;
const LOOKS: u32 = 240;

struct Devices<'c, 'p, 's> {
    p: &'c Process<'p, 's>,
    reporter: Reporter<'p>,
    /// Functions that a device manager took, of all reports.
    taken: u32,
}

impl Manager for Devices<'_, '_, '_> {
    fn bind(&mut self) -> Result<(), CallError> {
        self.reporter.bind()
    }

    fn bridge(&mut self) -> Result<Bus, CallError> {
        self.reporter.bridge()
    }

    fn function(&mut self, requester: u32, found: &Found) -> Result<Option<u32>, CallError> {
        let role = self.reporter.function(requester, found)?;
        self.taken += 1;
        if self.taken > 1 {
            return Ok(role);
        }
        say!(self.p, "stops after the first function");
        // The same one again is answered as before, so it changes nothing.
        for _ in 0..LOOKS {
            sleep_ms(EVERY_MS);
            self.reporter.function(requester, found)?;
        }
        panic!("the device manager was never started again");
    }

    fn scanned(&mut self, first: bool) -> Result<(), CallError> {
        self.reporter.scanned(first)
    }

    fn now_ms(&mut self) -> u64 {
        now_ms()
    }

    fn sleep_ms(&mut self, ms: u64) {
        sleep_ms(ms);
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let p = &*p;
    let mut manager = Devices {
        p,
        reporter: Reporter::new(p, "devices"),
        taken: 0,
    };
    let mut found = [Found::default(); FUNCTIONS as usize];
    for (n, f) in (0..).zip(&mut found) {
        *f = Found {
            // Device n, function 0.
            place: n << 3,
            vendor: VENDOR,
            device: u16::from(n),
            ..Found::default()
        };
    }
    let a = match report(&mut manager, &found, false) {
        Ok(a) => a,
        Err(e) => panic!("the report: {e:?}"),
    };
    assert!(a.tries > 1, "the report wasn't repeated");
    assert_eq!(a.roles.iter().flatten().count(), 0, "a role was given");
    // One before the device manager's end, and every one after it.
    assert_eq!(manager.taken, 1 + u32::from(FUNCTIONS), "functions taken");
    say!(p, "the repeated report went through whole");
    stay()
}
