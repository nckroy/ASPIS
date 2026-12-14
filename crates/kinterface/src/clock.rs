// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time conversions of `aspis.kernel.clock` (ADR 0051, rule 5; kernel
//! specification K19, "The timer and deadlines").
//!
//! Deadlines are absolute values of the node's virtual count
//! (`CNTVCT_EL0`), which every core reads with no system call; its
//! frequency is `CNTFRQ_EL0`. The library reads both at EL0 and does the
//! arithmetic here:
//!
//! - nanoseconds to counts rounds up, so a wait is never short;
//! - counts to nanoseconds rounds down;
//! - both work in 128 bits, and saturate at `u64::MAX`;
//! - a computed deadline is never 0, which means "no deadline": it is
//!   clamped to at least 1.
//!
//! A frequency of 0 never happens on a working counter. It gives 0 counts
//! for any duration, and `u64::MAX` nanoseconds for any count.

/// Nanoseconds in a second.
pub const NANOS: u128 = 1_000_000_000;

/// `nanoseconds` as counts of a counter at `frequency` counts a second,
/// rounded up.
pub fn to_counts(nanoseconds: u64, frequency: u64) -> u64 {
    // Two values below 2^64 multiply within 128 bits.
    let product = u128::from(nanoseconds).saturating_mul(u128::from(frequency));
    let whole = product.checked_div(NANOS).unwrap_or(u128::MAX);
    let rest = product.checked_rem(NANOS).unwrap_or(0);
    let up = if rest != 0 {
        whole.saturating_add(1)
    } else {
        whole
    };
    u64::try_from(up).unwrap_or(u64::MAX)
}

/// `counts` of a counter at `frequency` counts a second, as nanoseconds,
/// rounded down.
pub fn to_nanos(counts: u64, frequency: u64) -> u64 {
    let product = u128::from(counts).saturating_mul(NANOS);
    let n = product
        .checked_div(u128::from(frequency))
        .unwrap_or(u128::MAX);
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The deadline `nanoseconds` after `now`: never 0, saturating at
/// `u64::MAX`.
pub fn deadline_after(now: u64, nanoseconds: u64, frequency: u64) -> u64 {
    now.saturating_add(to_counts(nanoseconds, frequency)).max(1)
}
