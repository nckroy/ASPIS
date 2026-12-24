// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The library's work, counted for `tests/bounds.rs` where the feature
//! `testing` is on. Elsewhere this is nothing.

/// Looks at `n` octets.
#[cfg(feature = "testing")]
pub(crate) fn step(n: usize) {
    crate::testing::STEPS.fetch_add(n as u64, core::sync::atomic::Ordering::Relaxed);
}

/// Looks at `n` octets.
#[cfg(not(feature = "testing"))]
pub(crate) fn step(_: usize) {}
