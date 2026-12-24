// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's log. Its lines are fixed words and integers
//! ([`aspis_log::fixed!`]), so none can have an octet of a connection's keys,
//! or of the random numbers that they are made of. They go into the kernel's
//! ring, as the key service's do.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_driver::Process;
use aspis_interfaces::aspis::kernel::log_ring::v1::{Calls as _, types};
use aspis_log::{Kernel, Level, Log, Setup};
use aspis_rt::{kernel::LogRing, time};
use idl_rt::kernel::Slot;

/// Its entry's name, which its lines begin with.
pub const NAME: &str = "network-server";

/// The slot of the kernel's ring, once the process knows it.
static RING: AtomicU64 = AtomicU64::new(0);

/// The kernel's ring.
pub struct Ring;

impl Kernel for Ring {
    fn now(&self) -> u64 {
        time::now().unwrap_or(0)
    }

    fn offer(&self, level: Level, line: &str) -> bool {
        let slot = RING.load(Relaxed);
        let ring = LogRing::from(Slot(slot));
        slot != 0 && ring.write(of(level), line).is_ok()
    }
}

/// The kernel's level for one of `aspis.log`'s, which has others between.
fn of(level: Level) -> types::Level {
    match level.0 {
        n if n >= Level::ERROR.0 => types::Level::ERROR,
        n if n >= Level::WARNING.0 => types::Level::WARNING,
        n if n >= Level::NOTICE.0 => types::Level::NOTICE,
        n if n >= Level::INFO.0 => types::Level::INFO,
        _ => types::Level::DEBUG,
    }
}

type Nothing = [AtomicU64; 0];

pub static LOG: Log<Nothing, Nothing, Ring> = Log::new([], [], Ring);

/// Finds the ring. What is written before goes nowhere.
pub fn start(p: &Process<'_, '_>) {
    RING.store(p.named("log").address, Relaxed);
    LOG.start(&Setup {
        name: NAME,
        run: p.run,
        serial: Level::INFO,
        frequency: p.caller.timing.hz,
    });
}
