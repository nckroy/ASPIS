// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What an entry's end means for the boot (ADR 0082), and what the
//! supervision does when the node shuts down.
//!
//! The policy is `aspis_boot::supervise::Supervisor`: an entry that ends
//! starts again, within bounds, and a critical one that can't be kept running
//! is a reason to reboot. B carries that out (`crate::boot`), with
//! [`crate::shutdown::request`], unless the boot is one that may not
//! (`aspis_boot::reboots`).

use core::sync::atomic::{AtomicBool, Ordering::Acquire, Ordering::Release};

use aspis_boot::manifest::types::Manifest;
use aspis_boot::plan::Outcome;
use aspis_boot::shutdown::Reason;
use aspis_rt::handoff::Handoff;

use crate::ask::{self, Ask, Asker, Order};
use crate::boot::after_ms;
use crate::slots::Rows;
use crate::{cells, last_boot};

/// How long W may wait for one answer of the watchdog's driver, before the
/// deadline scale.
const CALL_MS: u64 = 500;
/// How often it asks at the most.
const CALLS: usize = 3;
/// How much longer than a shutdown's longest the hardware waits, before the
/// deadline scale.
const SPARE_MS: u64 = 30_000;

/// What W has to know of the watchdog.
struct Dog {
    /// Its driver's place in the manifest.
    entry: usize,
    ask: Ask,
    /// The manifest's timeout, times the deadline scale.
    timeout_ms: u64,
    scale: u64,
}

static DOG: Handoff<Dog> = Handoff::new();

/// This boot may have armed the watchdog, and hasn't disarmed it since.
static ARMED: AtomicBool = AtomicBool::new(false);

/// B: tells W of the watchdog, before the first entry starts.
pub fn know(m: &Manifest<'_>, scale: u32) {
    let Some(w) = &m.watchdog else { return };
    let mut all = m.entries.iter().enumerate();
    let Some((entry, e)) = all.find(|(_, e)| *e.name == *w.by) else {
        return;
    };
    let scale = u64::from(scale);
    let dog = Dog {
        entry,
        ask: Ask::of_watchdog(m, &e),
        timeout_ms: u64::from(w.timeout_ms).saturating_mul(scale),
        scale,
    };
    if DOG.put(dog).is_err() {
        panic!("the shutdown was told of the watchdog twice");
    }
}

/// B: says whether the watchdog may be armed from here on.
pub fn may_be_armed(is: bool) {
    ARMED.store(is, Release);
}

/// W calls this first in a shutdown, with the longest that it can take. The
/// boot is none that failed, unless a failure is the reason. And an armed
/// watchdog is armed anew, so that it lets the shutdown take its time, and
/// still resets a node whose shutdown hangs: it waits for two of its timeouts,
/// and nobody pets it any more.
///
/// **It waits for one server, the watchdog's driver,** and for 1.5 s at the
/// most, times the deadline scale. That isn't in the time that the shutdown
/// promises, but within what it may be late. It asks nobody in a boot that may
/// not restart the node, which never arms the watchdog, or if nothing is armed.
///
/// **It isn't called when the power key is pressed once more,** which turns
/// the power off without any of this.
pub fn began(by: &Asker<'_>, rows: &Rows, reason: Reason, longest_ms: u64) {
    last_boot::ends(reason);
    let armed = ARMED.load(Acquire);
    if (armed || from_computer())
        && let Some(dog) = DOG.take()
    {
        if armed {
            dog.arm(by, rows, longest_ms);
        }
        #[cfg(aspis_test_build)]
        if from_computer() {
            testing::ask_for_a_computer(&dog, by, rows);
        }
    }
}

impl Dog {
    /// Gives the driver one order. `None` if it has ended.
    fn give(&self, by: &Asker<'_>, rows: &Rows, order: Order) -> Option<Outcome> {
        let offer = self.ask.offer.filter(|&n| {
            let row = cells::TABLE.row(self.entry);
            row.and_then(|r| r.answers(n)).is_some()
        })?;
        let session = rows.offer(self.entry, offer.into());
        let until = after_ms(CALL_MS.saturating_mul(self.scale));
        Some(ask::give(by, session, self.ask.at, until, order))
    }

    fn arm(&self, by: &Asker<'_>, rows: &Rows, longest_ms: u64) {
        let spare = SPARE_MS.saturating_mul(self.scale);
        let mut ms = longest_ms.saturating_add(spare) / 2;
        for _ in 0..CALLS {
            let order = Order::Arm(u32::try_from(ms).unwrap_or(u32::MAX));
            match self.give(by, rows, order) {
                None => break,
                Some(Outcome::Done) => {
                    log!(INFO, "the watchdog is armed for {ms} ms, for the shutdown");
                    return;
                }
                // Longer than the hardware can count. This one it could.
                Some(Outcome::Refused(_)) => ms = self.timeout_ms,
                Some(_) => {}
            }
        }
        log!(
            ERROR,
            "the watchdog isn't armed for the shutdown, and may reset the node in it"
        );
    }
}

/// W: whether the boot monitor wants the machine to start from a computer next.
fn from_computer() -> bool {
    #[cfg(aspis_test_build)]
    return testing::from_computer();
    #[cfg(not(aspis_test_build))]
    false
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
pub use testing::{ARGUMENTS, arguments, start_from_computer};

/// What the boot test asks of the root server with kernel arguments.
#[cfg(aspis_test_build)]
mod testing {
    use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

    use aspis_boot::plan::Outcome;
    use aspis_boot::shutdown::{Kind, Reason};
    use aspis_rt::time;

    use super::{CALLS, Dog};
    use crate::ask::{Asker, Order};
    use crate::shutdown;
    use crate::slots::Rows;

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

    static FROM_COMPUTER: AtomicBool = AtomicBool::new(false);

    /// The boot monitor, before it asks for the shutdown: the machine is to start
    /// from a computer then.
    pub fn start_from_computer() {
        FROM_COMPUTER.store(true, Relaxed);
    }

    pub fn from_computer() -> bool {
        FROM_COMPUTER.load(Relaxed)
    }

    /// W: tells the watchdog's driver so, which has the registers for it.
    pub fn ask_for_a_computer(dog: &Dog, by: &Asker<'_>, rows: &Rows) {
        for _ in 0..CALLS {
            match dog.give(by, rows, Order::FromComputer) {
                None => break,
                Some(Outcome::Done) => {
                    log!(INFO, "the machine starts from a computer next");
                    return;
                }
                Some(Outcome::Refused(_)) => {
                    log!(ERROR, "this machine can't start from a computer");
                    return;
                }
                Some(_) => {}
            }
        }
        log!(
            ERROR,
            "nobody could say that the machine starts from a computer"
        );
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
