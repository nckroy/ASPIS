// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reader's steps, counted for `tests/bounds.rs`: an octet looked at,
//! or a character unescaped, after the I-JSON check. That check is
//! `idl-rt`'s, one pass, and `crates/idl-rt/tests/json.rs` holds it to
//! linear time.

use core::sync::atomic::{AtomicU64, Ordering};

static STEPS: AtomicU64 = AtomicU64::new(0);

/// Takes `n` steps.
pub(crate) fn step(n: usize) {
    STEPS.fetch_add(n as u64, Ordering::Relaxed);
}

/// The steps that every thread of the process has taken.
pub fn steps() -> u64 {
    STEPS.load(Ordering::Relaxed)
}
