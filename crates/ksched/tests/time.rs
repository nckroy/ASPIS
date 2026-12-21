// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Conversions between microseconds and counts round in the direction that
//! keeps the guarantee, and never overflow; and the platforms' budget
//! minimums keep the rule of ADR 0051, rule 1 (K94).

use ksched::time::{
    self, BATCH_GAP_US, Clock, Invalid, MAX_PERIOD_US, MAX_SHORTEST_US, NEVER, PLATFORMS, Platform,
    Timing, Wakeups,
};

const FREQS: [u64; 5] = [1_000_000, 19_200_000, 54_000_000, 62_500_000, 1_000_000_000];

#[test]
fn no_clock_at_zero_hertz() {
    assert!(Clock::new(0).is_none());
}

#[test]
fn rounding_directions() {
    for f in FREQS {
        let c = Clock::new(f).unwrap();
        for us in [0, 1, 3, 7, 10, 333, 1_000, 999_999, MAX_PERIOD_US] {
            let lo = c.counts_floor(us);
            let hi = c.counts_ceil(us);
            assert!(lo <= hi && hi - lo <= 1);
            // Exact in u128.
            let exact = us as u128 * f as u128;
            assert!(lo as u128 * 1_000_000 <= exact);
            assert!(hi as u128 * 1_000_000 >= exact);
            assert!(c.us_ceil(lo) <= us);
        }
    }
    // QEMU's 62.5 MHz: 1 µs is 62.5 counts.
    let q = Clock::new(62_500_000).unwrap();
    assert_eq!(q.counts_floor(1), 62);
    assert_eq!(q.counts_ceil(1), 63);
    assert_eq!(q.counts_floor(2), 125);
}

#[test]
fn budgets_round_down_and_periods_up() {
    let q = Clock::new(62_500_000).unwrap();
    let b = q.budget(1);
    assert_eq!(b, 62);
    assert_eq!(q.period(1, b), 63);
    // A budget is never 0 counts, and a period never below its budget.
    let slow = Clock::new(1).unwrap();
    assert_eq!(slow.budget(10), 1);
    assert_eq!(slow.period(10, 1), 1);
}

#[test]
fn extremes_saturate() {
    let c = Clock::new(u64::MAX).unwrap();
    assert_eq!(c.counts_floor(u64::MAX), u64::MAX);
    assert_eq!(c.counts_ceil(u64::MAX), u64::MAX);
    let one = Clock::new(1).unwrap();
    assert_eq!(one.us_floor(u64::MAX), u64::MAX);
    assert_eq!(one.counts_floor(u64::MAX), u64::MAX / 1_000_000);
}

/// The unmeasured row, and measured ones as C63 will make them: none of
/// these numbers is a measurement.
fn timings() -> [Timing; 4] {
    [
        Timing::UNMEASURED,
        Timing::measured(11, 4),
        // A time to the trap longer than twice the longest path.
        Timing::measured(2, 17),
        Timing::UNMEASURED.raised(7).unwrap(),
    ]
}

#[test]
fn limits() {
    // The unmeasured row's are the kernel's fixed ones from before the
    // table, at every frequency: 10 µs is accepted and 9 refused.
    for f in FREQS {
        let c = Clock::new(f).unwrap();
        let check = |b, p| time::check_limits(Timing::UNMEASURED, c, b, p);
        assert_eq!(check(10, 10), Ok(()));
        assert_eq!(check(9, 1000), Err(Invalid::BudgetTooShort));
        assert_eq!(check(0, 1000), Err(Invalid::BudgetTooShort));
        assert_eq!(check(20, 19), Err(Invalid::BudgetPastPeriod));
        assert_eq!(check(10, MAX_PERIOD_US), Ok(()));
        assert_eq!(check(10, MAX_PERIOD_US + 1), Err(Invalid::PeriodTooLong));
        assert_eq!(Timing::UNMEASURED.shortest_us(c), 10);
        assert_eq!(Timing::UNMEASURED.left(c), c.counts_ceil(5));
    }
    // A measured row's: its own shortest budget, and nothing below it.
    let t = Timing::measured(11, 4);
    assert_eq!((t.left_us, t.to_trap_us, t.measured), (34, 6, true));
    let c = Clock::new(54_000_000).unwrap();
    assert_eq!(time::check_limits(t, c, 40, 40), Ok(()));
    assert_eq!(
        time::check_limits(t, c, 39, 1000),
        Err(Invalid::BudgetTooShort)
    );
}

#[test]
fn the_shortest_budget_covers_dispatch_to_trap() {
    // A budget that covers the minimum left alone is refused: a call on it
    // could be turned away at every dispatch.
    let t = Timing {
        left_us: 25,
        to_trap_us: 25,
        measured: true,
    };
    for f in FREQS {
        let c = Clock::new(f).unwrap();
        let check = |b| time::check_limits(t, c, b, 1000);
        assert_eq!(check(25), Err(Invalid::BudgetTooShort));
        assert_eq!(check(49), Err(Invalid::BudgetTooShort));
        assert_eq!(check(50), Ok(()));
    }
}

#[test]
fn the_shortest_budget_is_rounded_once_in_counts() {
    // At QEMU's 62.5 MHz, 5 µs is 312.5 counts: two ceilings would make
    // 626 and refuse 10 µs, which is 625.
    let q = Clock::new(62_500_000).unwrap();
    let t = Timing::UNMEASURED;
    assert_eq!((t.left(q), t.shortest(q)), (313, 625));
    assert_eq!(q.budget(10), 625);
    assert!(2 * q.counts_ceil(5) > q.budget(10));
    // One is enough at any frequency: the shortest budget accepted is the
    // shortest in counts, and holds the minimum left and every whole count
    // of the time to the trap.
    let mut s = 7u64;
    for _ in 0..20_000 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let c = Clock::new(1_000_000 + (s >> 20) % 2_000_000_000).unwrap();
        for t in timings() {
            let us = t.shortest_us(c);
            let at = |us| time::check_limits(t, c, us, MAX_PERIOD_US);
            assert_eq!(at(us), Ok(()), "{t:?} at {c:?}");
            assert_eq!(at(us - 1), Err(Invalid::BudgetTooShort), "{t:?} at {c:?}");
            assert!(c.budget(us) >= t.shortest(c));
            assert!(c.budget(us - 1) < t.shortest(c));
            assert!(t.shortest(c) - t.left(c) >= c.counts_floor(t.to_trap_us));
            assert!(t.left(c) >= c.counts_ceil(t.to_trap_us));
        }
    }
}

#[test]
fn every_row_lets_a_dispatch_reach_its_trap() {
    // ADR 0051, rule 1: the minimum left is at least the time from a
    // dispatch to the trap, on every platform.
    for p in PLATFORMS {
        let t = p.timing;
        assert!(t.to_trap_us > 0 && t.left_us >= t.to_trap_us, "{p:?}");
        assert!(t.left_us + t.to_trap_us <= MAX_SHORTEST_US, "{p:?}");
        // No platform is measured yet; an unmeasured one has the
        // unmeasured values, not some of its own.
        assert!(t.measured || t == Timing::UNMEASURED, "{p:?}");
    }
    // And whatever C63 measures: twice the path, or the time to the trap.
    for path in 0..60 {
        for to_trap in 0..60 {
            let t = Timing::measured(path, to_trap);
            assert!(t.measured && t.left_us >= t.to_trap_us);
            assert!(t.left_us >= 3 * path && 2 * t.to_trap_us >= 3 * to_trap);
        }
    }
    let t = Timing::measured(2, 17);
    assert_eq!((t.left_us, t.to_trap_us), (26, 26));
}

#[test]
fn the_table_picks_by_compatible() {
    let named = |c: &[u8]| time::pick(Some(c)).map(|p| p.compatible);
    assert_eq!(named(b"linux,dummy-virt\0"), Some("linux,dummy-virt"));
    assert_eq!(
        named(b"raspberrypi,4-model-b\0brcm,bcm2711\0"),
        Some("raspberrypi,4-model-b")
    );
    // Another board with the Pi 4's chip isn't the Pi 4.
    assert_eq!(named(b"raspberrypi,400\0brcm,bcm2711\0"), None);
    // Whole names only, and nothing from an empty property.
    assert_eq!(named(b"linux,dummy-virt-2\0"), None);
    assert_eq!(named(b"linux,dummy\0"), None);
    assert_eq!(named(b""), None);
    assert_eq!(time::pick(None), None);
    // The tree lists its names from the most specific, which wins whatever
    // the table's order is.
    let row = |compatible, left_us| Platform {
        compatible,
        timing: Timing {
            left_us,
            to_trap_us: 1,
            measured: true,
        },
    };
    let table = [row("chip", 1), row("board", 2)];
    let left = |c: &[u8]| time::pick_from(&table, Some(c)).map(|p| p.timing.left_us);
    assert_eq!(left(b"board\0chip\0"), Some(2));
    assert_eq!(left(b"other\0chip\0"), Some(1));
    // No name twice, so no row hides another.
    for (i, p) in PLATFORMS.iter().enumerate() {
        assert!(PLATFORMS[..i].iter().all(|q| q.compatible != p.compatible));
    }
}

#[test]
fn the_scale_only_raises() {
    for t in timings() {
        assert_eq!(t.raised(0), None);
        assert_eq!(t.raised(1), Some(t));
        for by in 2..2_000 {
            match t.raised(by) {
                Some(r) => {
                    assert_eq!(r.left_us, t.left_us * by);
                    assert_eq!(r.to_trap_us, t.to_trap_us * by);
                    assert_eq!(r.measured, t.measured);
                    assert!(r.left_us >= r.to_trap_us);
                    assert!(r.left_us + r.to_trap_us <= MAX_SHORTEST_US);
                }
                None => assert!((t.left_us + t.to_trap_us) * by > MAX_SHORTEST_US),
            }
        }
        assert_eq!(t.raised(u64::MAX), None);
    }
}

#[test]
fn compare_value_is_the_earliest() {
    let c = Clock::new(62_500_000).unwrap();
    assert_eq!(time::compare_value(c, 5, Wakeups::default()), NEVER);
    let w = Wakeups {
        budget_end: Some(900),
        release: Some(700),
        deadline: Some(800),
        batch_pending: false,
    };
    assert_eq!(time::compare_value(c, 5, w), 700);
    // A passed time fires at once: it is returned as is.
    let w = Wakeups {
        deadline: Some(3),
        ..w
    };
    assert_eq!(time::compare_value(c, 5, w), 3);
    // Batch work left: at most the batch gap ahead.
    let w = Wakeups {
        batch_pending: true,
        ..Wakeups::default()
    };
    assert_eq!(
        time::compare_value(c, 1000, w),
        1000 + c.counts_ceil(BATCH_GAP_US)
    );
    let w = Wakeups {
        batch_pending: true,
        ..Wakeups::default()
    };
    assert_eq!(time::compare_value(c, u64::MAX - 1, w), u64::MAX);
}
