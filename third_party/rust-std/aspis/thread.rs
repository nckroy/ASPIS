// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sleeping. The rest of a thread is `unsupported.rs`'s: `aspis-rt` makes
//! threads, and this `std` doesn't yet.

use crate::sys::pal::glue::__aspis_std_sleep;
use crate::time::Duration;

pub fn sleep(length: Duration) {
    // Past u64 nanoseconds it is 584 years, and nobody sees the end.
    __aspis_std_sleep(u64::try_from(length.as_nanos()).unwrap_or(u64::MAX))
}
