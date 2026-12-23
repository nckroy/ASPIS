// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What an entry's end means for the boot (ADR 0082), and what the
//! supervision does when the node shuts down.
//!
//! The policy is `aspis_boot::supervise::Supervisor`: an entry that ends
//! starts again, within bounds, and a critical one that can't be kept running
//! is a reason to reboot. C73's step 5 carries the reboot out, with
//! [`crate::shutdown::request`]. Until then such an end stops the boot, and
//! nothing more starts.

use aspis_boot::shutdown::{Kind, Reason};

use crate::last_boot;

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

/// S: whether a run goes on that the memory server has cut off. Only the boot
/// test ever wants that.
pub fn leaves_cut_off() -> bool {
    #[cfg(aspis_test_build)]
    return testing::leaves_cut_off();
    #[cfg(not(aspis_test_build))]
    false
}

#[cfg(aspis_test_build)]
pub use testing::{ARGUMENTS, arguments};

/// What the boot test asks of the root server with kernel arguments.
#[cfg(aspis_test_build)]
mod testing {
    use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

    use aspis_boot::shutdown::{Kind, Reason};
    use aspis_rt::time;

    use crate::shutdown;

    /// Asks for a shutdown before any entry has started.
    const EARLY_OFF: &str = "root.early-off";
    /// Leaves the runs that the memory server cuts off as they are, for the
    /// attacks that show what a job without a lender can still do.
    const LEAVE_CUT_OFF: &str = "root.leave-cut-off";
    pub const ARGUMENTS: [&str; 2] = [EARLY_OFF, LEAVE_CUT_OFF];

    /// The marks of a root server that knows [`EARLY_OFF`] and
    /// [`LEAVE_CUT_OFF`], which `cargo xtask check-production` refuses in a
    /// production image. The line that says so begins with it.
    #[used]
    static MARKER: [u8; 15] = *b"ASPIS-EARLY-OFF";
    #[used]
    static LEAVE_MARKER: [u8; 19] = *b"ASPIS-LEAVE-CUT-OFF";

    static LEAVES: AtomicBool = AtomicBool::new(false);

    pub fn leaves_cut_off() -> bool {
        LEAVES.load(Relaxed)
    }

    /// Reads them, before anything else is read. It doesn't return if it
    /// asks for a shutdown.
    pub fn arguments(line: &[u8]) {
        if kargs::lookup(line, LEAVE_CUT_OFF).value.is_some() {
            let marker = core::str::from_utf8(&LEAVE_MARKER).unwrap_or("?");
            log!(NOTICE, "{marker}: a run that is cut off goes on");
            LEAVES.store(true, Relaxed);
        }
        if kargs::lookup(line, EARLY_OFF).value.is_some() {
            let marker = core::str::from_utf8(&MARKER).unwrap_or("?");
            log!(NOTICE, "{marker}: asking for a poweroff before any entry");
            shutdown::request(Kind::Off, Reason::OPERATOR);
            let _ = time::sleep(5_000_000_000);
            panic!("the early shutdown didn't come");
        }
    }
}
