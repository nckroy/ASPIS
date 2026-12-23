// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What an entry's end means for the boot (ADR 0082), and what the
//! supervision does when the node shuts down.
//!
//! C73 owns this file. Its supervision is built, in
//! `aspis_boot::supervise`: restarts within bounds, and a reboot when a
//! critical entry can't be kept running. This file still has the interim
//! policy, so nothing starts again by itself and nothing reboots. C73's step
//! 3 replaces the policy, and its step 5 carries a reboot out, with
//! [`crate::shutdown::request`].

use aspis_boot::shutdown::{Kind, Reason};

use crate::last_boot;

/// The policy that B gives to `Plan::new`.
#[cfg(not(aspis_test_build))]
pub type Rules = aspis_boot::plan::Interim;
#[cfg(aspis_test_build)]
pub type Rules = testing::Rules;

pub fn policy() -> Rules {
    #[cfg(aspis_test_build)]
    return testing::policy();
    #[cfg(not(aspis_test_build))]
    aspis_boot::plan::Interim
}

/// W calls this first in a shutdown, with what was asked and the longest
/// that it can take. The boot is none that failed, unless a failure is the
/// reason. C73's step 5 arms the watchdog for that long here. Whatever this
/// does, it may wait for no server, and none of it is in the time that the
/// shutdown promises.
///
/// **It isn't called when the power key is pressed once more,** which turns
/// the power off without any of this.
pub fn began(kind: Kind, reason: Reason, longest_ms: u64) {
    let _ = (kind, longest_ms);
    last_boot::ends(reason);
}

#[cfg(aspis_test_build)]
pub use testing::{ARGUMENTS, arguments};

/// What the boot test asks of the root server with kernel arguments.
#[cfg(aspis_test_build)]
mod testing {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use aspis_boot::plan::{End, Interim, Policy, Verdict};
    use aspis_boot::shutdown::{Kind, Reason};
    use aspis_rt::time;

    use crate::shutdown;

    /// Restarts every entry that ends, critical or not, this many
    /// milliseconds after its end: the policy here doesn't supervise yet,
    /// and a shutdown has to find a restart that is due.
    const RESTART: &str = "root.restart-after-ms";
    /// Asks for a shutdown before any entry has started.
    const EARLY_OFF: &str = "root.early-off";
    pub const ARGUMENTS: [&str; 2] = [RESTART, EARLY_OFF];

    /// The mark of a root server that knows [`EARLY_OFF`], which
    /// `cargo xtask check-production` refuses in a production image. The
    /// line that says so begins with it.
    #[used]
    static MARKER: [u8; 15] = *b"ASPIS-EARLY-OFF";

    /// The value of [`RESTART`], or 0.
    static RESTART_MS: AtomicU64 = AtomicU64::new(0);

    /// Reads them, before anything else is read. It doesn't return if it
    /// asks for a shutdown.
    pub fn arguments(line: &[u8]) {
        let value = kargs::lookup(line, RESTART).value.flatten();
        let ms = value.and_then(|v| v.raw().parse().ok()).unwrap_or(0);
        RESTART_MS.store(ms, Relaxed);
        if kargs::lookup(line, EARLY_OFF).value.is_some() {
            let marker = core::str::from_utf8(&MARKER).unwrap_or("?");
            log!(NOTICE, "{marker}: asking for a poweroff before any entry");
            shutdown::request(Kind::Off, Reason::OPERATOR);
            let _ = time::sleep(5_000_000_000);
            panic!("the early shutdown didn't come");
        }
    }

    pub struct Rules {
        restart_ms: u64,
    }

    pub fn policy() -> Rules {
        Rules {
            restart_ms: RESTART_MS.load(Relaxed),
        }
    }

    impl Policy for Rules {
        fn on_end(&mut self, now: u64, end: &End) -> Verdict {
            match self.restart_ms {
                0 => Interim.on_end(now, end),
                after_ms => Verdict::Restart { after_ms },
            }
        }
    }
}
