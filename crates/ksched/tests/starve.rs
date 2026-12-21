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
//! reaches the trap, every call is turned away at most once. Where the trap
//! takes longer than the minimum, a timer cut before the trap merges
//! nothing, and some calls never go ahead. So on every platform the minimum
//! left is at least the time to the trap, and the shortest budget covers
//! both (`ksched::time::Timing`; K94): then a call on any budget
//! `check_limits` accepts goes ahead, where the platform's dispatches do
//! keep to its time, unless something charges its thread before the trap.
//! Whether they keep to it is measured on the platform (C63), not here.
//!
//! Two things charge a thread before its trap. A preemption isn't modeled:
//! each can cost another turn-away. A batch of interrupt work is, by `Row`'s
//! `commit`: the kernel charges the running thread first, and a head that
//! leaves below the minimum joins the next refill, which ends the slice with
//! no turn-away. Where that happens at every dispatch, a split budget can
//! starve; a call turned away once still goes ahead at its next dispatch.

use ksched::refill::{Charged, Refill, Refills, State};
use ksched::time::{Clock, Timing, check_limits};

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
    /// The minimum left.
    min: u64,
    max: u32,
    trap: u64,
    jitter: u64,
    /// How far into each dispatch a batch of interrupt work charges the
    /// thread, or 0 for none.
    commit: u64,
}

/// What became of the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// It went ahead, after this many turn-aways.
    Ahead(u64),
    /// It was turned away more than the limit.
    TurnedAway,
    /// Its dispatches were cut before the trap more than 1,000 times, after
    /// this many turn-aways.
    Cut(u64),
}

/// The turn-aways the call took before it went ahead, or None if it took
/// more than `limit`, or its dispatches were cut more than 1,000 times.
fn turn_aways(merge: bool, row: Row, w: u64, gap: u64, limit: u64) -> Option<u64> {
    match run(merge, row, w, gap, limit) {
        End::Ahead(turned) => Some(turned),
        End::TurnedAway | End::Cut(_) => None,
    }
}

fn run(merge: bool, row: Row, w: u64, gap: u64, limit: u64) -> End {
    let mut st = State::default();
    let mut ring = vec![Refill::default(); 64];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(row.budget, PERIOD, row.max, row.min, 0)
        .unwrap();
    let mut now = 0;
    let mut s = 42 + row.trap + gap;
    while now < 2 * PERIOD {
        if !r.sufficient(now) {
            now = r.next_release(now).unwrap_or(now + 1) + RELEASE;
            continue;
        }
        if r.head().amount - w.min(r.head().amount) < row.min {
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
        let mut c = row.trap
            + if row.jitter > 0 {
                rng(&mut s) % row.jitter
            } else {
                0
            };
        if row.commit > 0 && row.commit < c.min(r.head().amount) {
            let charged = r.charge(now, row.commit, now + row.commit);
            now += row.commit;
            c -= row.commit;
            assert!(r.check());
            if charged == Charged::Exhausted {
                cuts += 1;
                if cuts > 1_000 {
                    return End::Cut(turned);
                }
                continue;
            }
        }
        let head = r.head().amount;
        if head < c {
            let used = head + LATE;
            r.charge(now, used, now + used);
            now += used;
            assert!(r.check());
            cuts += 1;
            if cuts > 1_000 {
                return End::Cut(turned);
            }
            continue;
        }
        if head - c >= row.min {
            return End::Ahead(turned);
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
            return End::TurnedAway;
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
                        min: MIN,
                        max,
                        trap,
                        jitter,
                        commit: 0,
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

/// Rows at a clock of 1 GHz, whose counts are nanoseconds, for `t`'s
/// minimum left and dispatches that take up to its time to the trap, for
/// the budgets `accept` takes, in microseconds, around the shortest one and
/// past it.
fn rows_of(t: Timing, accept: impl Fn(u64) -> bool) -> Vec<Row> {
    let to_trap = t.to_trap_us * 1_000;
    let mut rows = vec![];
    for budget_us in (1..=t.left_us + t.to_trap_us + 3).chain([90, 200]) {
        if !accept(budget_us) {
            continue;
        }
        for max in [2, 8, 34] {
            for (trap, jitter) in [(to_trap, 0), (to_trap - to_trap / 10, to_trap / 10)] {
                rows.push(Row {
                    budget: budget_us * 1_000,
                    min: (t.left_us * 1_000).min(budget_us * 1_000),
                    max,
                    trap,
                    jitter,
                    commit: 0,
                });
            }
        }
    }
    rows
}

/// How many of the rows' workloads have a call that was turned away more
/// than once, or that the timer cut at every dispatch.
fn starved(rows: &[Row]) -> usize {
    rows.iter()
        .map(|&row| {
            workloads(row)
                .filter(|&(w, gap)| turn_aways(true, row, w, gap, 1).is_none())
                .count()
        })
        .sum()
}

#[test]
fn every_accepted_budget_makes_its_call() {
    let clock = Clock::new(1_000_000_000).unwrap();
    let mut accepted = 0;
    // The unmeasured values, and two rows as C63 will make them, one whose
    // minimum left is its time to the trap; none is a measurement.
    for t in [
        Timing::UNMEASURED,
        Timing::measured(4, 3),
        Timing::measured(2, 13),
    ] {
        let rows = rows_of(t, |b| check_limits(t, clock, b, PERIOD / 1_000).is_ok());
        assert_eq!(starved(&rows), 0, "{t:?}");
        accepted += rows.len();
        // Every budget it refuses starves some call whose dispatch takes
        // the whole of the time to the trap: it refuses none it needn't.
        let refused = rows_of(t, |b| check_limits(t, clock, b, PERIOD / 1_000).is_err());
        assert!(!refused.is_empty());
        for row in refused.iter().filter(|r| r.jitter == 0) {
            assert!(starved(&[*row]) > 0, "{t:?} needn't refuse {row:?}");
        }
    }
    assert!(accepted > 100, "{accepted} rows");
    // Without a minimum left of at least the time to the trap, budgets of
    // at least both still don't: the timer cuts split refills.
    let t = Timing {
        left_us: 5,
        to_trap_us: 25,
        measured: true,
    };
    let rows = rows_of(t, |b| check_limits(t, clock, b, PERIOD / 1_000).is_ok());
    assert!(starved(&rows) > 0, "no cut starved a call");
}

#[test]
fn a_commit_before_the_trap_can_cut_only_split_refills() {
    // An interrupt with batch work before the trap of every dispatch, on
    // budgets the check accepts: the limit ADR 0051, rule 1 and K94 state.
    let clock = Clock::new(1_000_000_000).unwrap();
    let (mut cut, mut turned) = (0, 0);
    for t in [Timing::UNMEASURED, Timing::measured(4, 3)] {
        for row in rows_of(t, |b| check_limits(t, clock, b, PERIOD / 1_000).is_ok()) {
            for part in [1, 2, 3] {
                let row = Row {
                    commit: row.trap * part / 4,
                    ..row
                };
                for (w, gap) in workloads(row) {
                    match run(true, row, w, gap, 1) {
                        End::Ahead(n) => turned += n,
                        // Never turned away: its heads are each cut.
                        End::Cut(0) => cut += 1,
                        // The merged refill holds the minimum left on top of
                        // the whole time to the trap, so no commit on the
                        // way leaves it too small.
                        end => panic!("{row:?}, calls of {w} every {gap}: {end:?}"),
                    }
                }
            }
        }
    }
    assert!(turned > 0, "no call was turned away and went ahead");
    assert!(cut > 0, "no commit starved a call: correct the records");
}
