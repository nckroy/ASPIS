// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The budget check's starvation grid (ADR 0051, rule 1), through the real
//! refills as the kernel drives them.
//!
//! First a thread splits its refills: for two periods it wakes every `gap`,
//! makes a call that costs `w`, and blocks. Then it makes one call. Each
//! dispatch reaches the call's trap after `trap` counts, plus up to
//! `jitter`. A head refill smaller than that is ended by the budget timer
//! before the trap, as the kernel's exit path ends it: charged with a late
//! interrupt's overrun, with no turn-away and no merge. A trap with less
//! than the minimum left is turned away: charged its time and the rest of
//! the entry, and its refills merge, as the kernel's turn-away does.
//!
//! The condition checked: when the budget covers the trap and the minimum,
//! and the trap's time is at most the minimum, so a dispatched head always
//! reaches the trap, every call is turned away at most once. Rows whose
//! trap takes longer than the minimum aren't asserted here: a timer cut
//! before the trap merges nothing. The rule that closes that, a minimum
//! left at least the time to the trap, goes into the measured-minimum
//! change, and holds only on a platform whose measured values meet it.

use ksched::refill::{Refill, Refills, State};

const PERIOD: u64 = 1_000_000;
/// The minimum left for a call, and the dispatch threshold.
const MIN: u64 = 5_000;
/// The rest of a turned-away entry, after its trap.
const TAIL: u64 = 300;
/// How late a budget timer's interrupt is taken.
const LATE: u64 = 500;
/// How long after its time a refill is released.
const RELEASE: u64 = 2_000;

fn rng(s: &mut u64) -> u64 {
    *s = s
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *s >> 33
}

#[derive(Clone, Copy, Debug)]
struct Row {
    budget: u64,
    max: u32,
    trap: u64,
    jitter: u64,
}

/// The turn-aways the call took before it went ahead, or None if it took
/// more than `limit`, or its dispatches were cut more than 1,000 times.
fn turn_aways(merge: bool, row: Row, w: u64, gap: u64, limit: u64) -> Option<u64> {
    let mut st = State::default();
    let mut ring = vec![Refill::default(); 64];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(row.budget, PERIOD, row.max, MIN, 0).unwrap();
    let mut now = 0;
    let mut s = 42 + row.trap + gap;
    while now < 2 * PERIOD {
        if !r.sufficient(now) {
            now = r.next_release(now).unwrap_or(now + 1) + RELEASE;
            continue;
        }
        if r.head().amount - w.min(r.head().amount) < MIN {
            break;
        }
        r.charge(now, w, now + w);
        now += gap;
        r.unblock(now);
    }
    let (mut turned, mut cuts) = (0, 0);
    loop {
        while !r.sufficient(now) {
            now = r.next_release(now).unwrap_or(now + 1) + RELEASE;
        }
        let c = row.trap
            + if row.jitter > 0 {
                rng(&mut s) % row.jitter
            } else {
                0
            };
        let head = r.head().amount;
        if head < c {
            let used = head + LATE;
            r.charge(now, used, now + used);
            now += used;
            assert!(r.check());
            cuts += 1;
            if cuts > 1_000 {
                return None;
            }
            continue;
        }
        if head - c >= MIN {
            return Some(turned);
        }
        let used = c + TAIL;
        if merge {
            r.turn_away(now, used, now + used);
        } else {
            r.charge(now, used, now + used);
        }
        now += used;
        assert!(r.check());
        turned += 1;
        if turned > limit {
            return None;
        }
    }
}

/// The grid's rows that meet the condition.
fn covered() -> Vec<Row> {
    let mut rows = vec![];
    for (budget, max) in [
        (10_000u64, 2u32),
        (10_000, 8),
        (40_000, 2),
        (40_000, 34),
        (200_000, 2),
    ] {
        for trap in [1_000u64, 2_000, 3_000, 4_000, 5_000] {
            for jitter in [0, trap / 20] {
                if trap + jitter <= MIN && budget >= trap + jitter + MIN {
                    rows.push(Row {
                        budget,
                        max,
                        trap,
                        jitter,
                    });
                }
            }
        }
    }
    rows
}

/// The workloads of a row: each wake gap and call cost.
fn workloads(row: Row) -> impl Iterator<Item = (u64, u64)> {
    (10_000..400_000u64)
        .step_by(7_000)
        .flat_map(move |gap| [row.trap, row.trap * 3 / 2 + 1, 700].map(|w| (w, gap)))
}

#[test]
fn split_refills_merge_and_the_call_goes_ahead() {
    let rows = covered();
    assert_eq!(rows.len(), 45);
    for row in rows {
        for (w, gap) in workloads(row) {
            assert!(
                turn_aways(true, row, w, gap, 1).is_some(),
                "{row:?}, calls of {w} every {gap}: turned away more than once"
            );
        }
    }
}

#[test]
fn without_the_merge_split_refills_starve() {
    let again: usize = covered()
        .into_iter()
        .map(|row| {
            workloads(row)
                .filter(|&(w, gap)| turn_aways(false, row, w, gap, 1).is_none())
                .count()
        })
        .sum();
    assert!(again > 0, "every call went ahead without the merge");
}
