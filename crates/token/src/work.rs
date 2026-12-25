// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The library's work, counted for `tests/bounds.rs` where the feature
//! `testing` is on. Elsewhere this is nothing. A loop counts only if it calls
//! [`step`].

/// Looks at `n` octets.
#[cfg(feature = "testing")]
pub(crate) fn step(n: usize) {
    crate::testing::STEPS.fetch_add(n as u64, core::sync::atomic::Ordering::Relaxed);
}

/// Looks at `n` octets.
#[cfg(not(feature = "testing"))]
pub(crate) fn step(_: usize) {}

/// Looks at a signature over `n` octets.
pub(crate) fn signature_check(n: usize) {
    #[cfg(feature = "testing")]
    crate::testing::SIGNATURE_CHECKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    step(n);
}
