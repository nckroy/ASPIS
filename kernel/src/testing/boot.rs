// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Boot mode: what a test kernel does when its command line has `test.boot`
//! (C19). It runs none of its tests, and starts the initial image's root
//! server as a production kernel does (`crate::root::resume_thread`). The
//! image is then one of the boot test's, with the real root server
//! (`xtask/src/boot_test.rs`), and what the servers log is what the test
//! reads.
//!
//! The kernel is still a test build: its assertions and its test trap are
//! there, and a panic ends QEMU with a failure.

use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

static NOTED: AtomicBool = AtomicBool::new(false);

/// Notes whether the command line `line` has `test.boot`, and returns it.
/// Read before the boot core's tests, so that none runs in either phase.
pub fn note(line: &[u8]) -> bool {
    let found = kargs::lookup(line, "test.boot").count != 0;
    NOTED.store(found, Relaxed);
    found
}

/// Whether [`note`] found `test.boot`.
pub fn noted() -> bool {
    NOTED.load(Relaxed)
}
