// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The watchdog's client of the fault runs. It arms the watchdog once, and
//! pets it from then on. A new run of the driver must find it armed.

use aspis_driver::{Process, say, sleep_ms};
use aspis_session::Binder;

use crate::disk::until;
use crate::passes::Passes;
use crate::t_watchdog::Watchdog;

/// Longer than the driver can take to be started again.
const TIMEOUT_MS: u32 = 120_000;
const EVERY_MS: u64 = 20;

/// Pets it until the driver is gone.
fn pets(p: &Process<'_, '_>, w: &mut Watchdog<'_>, passes: &mut Passes) {
    loop {
        if let Err(e) = w.pet() {
            assert!(e.app().is_none(), "a pet: {e:?}");
            return;
        }
        match w.state() {
            Ok(s) => assert_eq!(s, (true, false), "armed, and warned"),
            Err(_) => return,
        }
        passes.one(p, format_args!("the watchdog is armed, and was petted"));
        sleep_ms(EVERY_MS);
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut b = Binder::new(p.caller, p.named("watchdog"));
    let mut passes = Passes::default();
    let mut armed = false;
    loop {
        let mut w = until("the driver", || Watchdog::bind(&mut b).ok());
        if !armed {
            match w.arm(TIMEOUT_MS) {
                Ok(ms) => assert_eq!(ms, TIMEOUT_MS),
                Err(e) => panic!("arm: {e:?}"),
            }
            armed = true;
        }
        pets(p, &mut w, &mut passes);
        say!(p, "lost the driver");
    }
}
