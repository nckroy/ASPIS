// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Rust's own locks over the kernel's word waits (ADR 0053, rule 6), on
//! words of 32 bits.

use crate::sync::atomic::Atomic;
use crate::sys::pal::glue::{__aspis_std_wait, __aspis_std_wake};
use crate::time::Duration;

pub type Primitive = u32;
pub type Futex = Atomic<Primitive>;
pub type SmallPrimitive = u32;
pub type SmallFutex = Atomic<SmallPrimitive>;

/// Waits while `futex` holds `expected`, until a wake or for `limit`. False
/// if the limit passed. It may return for no reason: whoever waits looks
/// again.
pub fn futex_wait(futex: &Atomic<u32>, expected: u32, limit: Option<Duration>) -> bool {
    // A limit past u64 nanoseconds, 584 years, is none.
    let limit = limit.and_then(|l| u64::try_from(l.as_nanos()).ok());
    __aspis_std_wait(futex.as_ptr(), expected, limit.unwrap_or(u64::MAX))
}

/// Wakes one thread that waits on `futex`, and says whether one did.
pub fn futex_wake(futex: &Atomic<u32>) -> bool {
    __aspis_std_wake(futex.as_ptr(), 1) > 0
}

/// Wakes every thread that waits on `futex`.
pub fn futex_wake_all(futex: &Atomic<u32>) {
    __aspis_std_wake(futex.as_ptr(), u64::MAX);
}
