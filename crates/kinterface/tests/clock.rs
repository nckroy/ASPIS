// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time conversions (K19): rounding up and down, saturation, the
//! clamp to at least 1, frequencies below 2^32, and a zero duration.

use kinterface::clock::{deadline_after, to_counts, to_nanos};

/// QEMU's virtual counter, 62.5 MHz, and a typical 24 MHz and 1 GHz.
const FREQUENCIES: [u64; 4] = [62_500_000, 24_000_000, 1_000_000_000, 19_200_000];

#[test]
fn nanoseconds_to_counts_rounds_up() {
    // 1 ns at 62.5 MHz is 0.0625 counts: one.
    assert_eq!(to_counts(1, 62_500_000), 1);
    assert_eq!(to_counts(16, 62_500_000), 1);
    assert_eq!(to_counts(17, 62_500_000), 2);
    assert_eq!(to_counts(1_000_000_000, 62_500_000), 62_500_000);
    assert_eq!(to_counts(0, 62_500_000), 0);
    for f in FREQUENCIES {
        for ns in [1, 7, 999, 1_000_000, 123_456_789_012] {
            let c = to_counts(ns, f);
            // c counts are at least ns, and c - 1 are less.
            assert!(u128::from(c) * 1_000_000_000 >= u128::from(ns) * u128::from(f));
            assert!(u128::from(c - 1) * 1_000_000_000 < u128::from(ns) * u128::from(f));
        }
    }
}

#[test]
fn counts_to_nanoseconds_rounds_down() {
    assert_eq!(to_nanos(1, 62_500_000), 16);
    assert_eq!(to_nanos(3, 24_000_000), 125);
    assert_eq!(to_nanos(0, 24_000_000), 0);
    for f in FREQUENCIES {
        for c in [1, 3, 1000, 987_654_321] {
            let ns = to_nanos(c, f);
            assert!(u128::from(ns) * u128::from(f) <= u128::from(c) * 1_000_000_000);
            assert!(u128::from(ns + 1) * u128::from(f) > u128::from(c) * 1_000_000_000);
        }
    }
}

#[test]
fn conversions_saturate() {
    assert_eq!(to_counts(u64::MAX, 1_000_000_000), u64::MAX);
    assert_eq!(to_counts(u64::MAX, u64::from(u32::MAX)), u64::MAX);
    assert_eq!(to_nanos(u64::MAX, 1), u64::MAX);
    assert_eq!(to_nanos(u64::MAX, 62_500_000), u64::MAX);
    // A frequency below 2^32 never overflows the 128-bit product.
    assert_eq!(
        to_counts(u64::MAX / 2, u64::from(u32::MAX)),
        u64::MAX,
        "saturates"
    );
    // A zero frequency: no counts, and no end.
    assert_eq!(to_counts(1_000, 0), 0);
    assert_eq!(to_nanos(1_000, 0), u64::MAX);
}

#[test]
fn deadlines_are_never_zero_and_saturate() {
    assert_eq!(deadline_after(0, 0, 62_500_000), 1);
    assert_eq!(deadline_after(100, 0, 62_500_000), 100);
    assert_eq!(deadline_after(100, 16, 62_500_000), 101);
    assert_eq!(
        deadline_after(u64::MAX - 1, 1_000_000, 62_500_000),
        u64::MAX
    );
    assert_eq!(deadline_after(5, u64::MAX, 1_000_000_000), u64::MAX);
}
