// SPDX-FileCopyrightText: 2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! For tests alone: the second thread waits before it ends the jobs of one login, so
//! that a boot can look at what happens meanwhile. The clearing takes some
//! milliseconds, and no person is fast enough to log in within them.
//!
//! The kernel argument `root.processes.held` has the login's number, as the log has
//! it. The wait ends when a program of the next login was started, or after
//! [`MOST_MS`].

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aspis_driver::{Process, now_ms, process::sleep_ms};
use aspis_process_manager::outside::Line;

const ARGUMENT: &str = "held";
/// Longer than any step of a boot test waits.
const MOST_MS: u64 = 300_000;
const LOOKS_MS: u64 = 10;

/// The login, or a number that none has.
static LOGIN: AtomicU64 = AtomicU64::new(u64::MAX);
static IS_HELD: AtomicBool = AtomicBool::new(false);

pub fn begin(p: &Process<'_, '_>) {
    let text = p.text(ARGUMENT);
    if let Ok(login) = text.parse() {
        LOGIN.store(login, Ordering::Relaxed);
    } else {
        assert!(text.is_empty(), "held is no login's number");
    }
}

/// The first thread has logged this, and hands the work of a logout over after it.
pub fn said(line: Line, number: u64) {
    if line == Line::LoginOver && number == LOGIN.load(Ordering::Relaxed) {
        IS_HELD.store(true, Ordering::Release);
    } else if line == Line::Started {
        IS_HELD.store(false, Ordering::Release);
    }
}

/// The second thread has work, and waits if it is this login's.
pub fn wait() {
    let until = now_ms().saturating_add(MOST_MS);
    while IS_HELD.load(Ordering::Acquire) && now_ms() < until {
        sleep_ms(LOOKS_MS);
    }
}
