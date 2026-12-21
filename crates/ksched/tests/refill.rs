// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sporadic server, against a simulated thread that runs, blocks and
//! wakes at random: the refills always sum to the budget, stay in order
//! without overlap and within the maximum, and in every window of one
//! period the thread uses at most its budget, turn-aways and their merges
//! included. A call turned away by the budget check goes ahead at its next
//! dispatch, once the budget covers its trap and the minimum (ADR 0051,
//! rule 1).

mod common;

use common::Lcg;
use ksched::refill::{Charged, Invalid, MIN_REFILLS, Refill, Refills, State};

/// Runs a simulated thread for `steps` dispatches and returns the intervals
/// it ran in. Each run uses at most the head refill's amount, as the
/// kernel's timer stops it at the budget's end.
fn simulate(rng: &mut Lcg, budget: u64, period: u64, max: u32, steps: usize) -> Vec<(u64, u64)> {
    let mut st = State::default();
    let mut ring = vec![Refill::default(); 16];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(budget, period, max, 2, 0).unwrap();
    let mut now = rng.below(period);
    let mut used = vec![];
    for _ in 0..steps {
        if !r.sufficient(now) {
            now = r.next_release(now).unwrap_or(now + 1).max(now + 1);
            continue;
        }
        let avail = r.head().amount;
        let run = (rng.below(avail) + 1).min(avail);
        let charged = r.charge(now, run, now + run);
        used.push((now, now + run));
        now += run;
        assert!(r.check(), "refills broken: {:?}", r.st);
        assert_eq!(r.sum(), budget);
        assert!(r.count() <= max.max(MIN_REFILLS));
        if charged == Charged::Ready && rng.chance(50) {
            continue;
        }
        // Block for a while, then wake.
        now += rng.below(period * 2);
        r.unblock(now);
        assert!(r.check());
    }
    used
}

/// The most time used in any window of length `period`.
fn worst_window(used: &[(u64, u64)], period: u64) -> u64 {
    let mut worst = 0;
    for &(start, _) in used {
        let (a, b) = (start, start + period);
        let sum: u64 = used
            .iter()
            .map(|&(s, e)| e.min(b).saturating_sub(s.max(a)))
            .sum();
        worst = worst.max(sum);
    }
    worst
}

#[test]
fn sliding_window_holds() {
    let mut rng = Lcg(3);
    for run in 0..common::runs(300) {
        let period = 50 + rng.below(500);
        let budget = 2 + rng.below(period - 2);
        let max = 2 + rng.below(6) as u32;
        let used = simulate(&mut rng, budget, period, max, 300);
        let w = worst_window(&used, period);
        assert!(
            w <= budget,
            "run {run}: {w} used in one period, budget {budget} of {period}, {max} refills"
        );
    }
}

#[test]
fn round_robin_refills_whole() {
    let mut st = State::default();
    let mut ring = [Refill::default(); 2];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(100, 100, 5, 2, 0).unwrap();
    assert!(r.is_round_robin());
    assert_eq!(r.count(), 1);
    assert_eq!(r.charge(0, 60, 60), Charged::Ready);
    assert_eq!(r.head().amount, 40);
    assert_eq!(r.charge(60, 39, 99), Charged::Exhausted);
    assert_eq!(
        r.head(),
        Refill {
            time: 99,
            amount: 100
        }
    );
    assert!(r.ready(99));
}

#[test]
fn configuration_limits() {
    let mut st = State::default();
    let mut ring = [Refill::default(); 4];
    let mut r = Refills::new(&mut st, &mut ring);
    assert_eq!(r.configure(0, 10, 2, 1, 0), Err(Invalid::Budget));
    assert_eq!(r.configure(11, 10, 2, 1, 0), Err(Invalid::Budget));
    assert_eq!(r.configure(5, 10, 5, 1, 0), Err(Invalid::TooManyRefills));
    assert_eq!(r.configure(5, 10, 4, 1, 0), Ok(()));
    // Fewer than two are raised to seL4's minimum.
    assert_eq!(r.configure(5, 10, 0, 1, 0), Ok(()));
    assert_eq!(r.st.max, MIN_REFILLS);
}

#[test]
fn overruns_keep_the_sum() {
    let mut rng = Lcg(9);
    for _ in 0..common::runs(200) {
        let mut st = State::default();
        let mut ring = vec![Refill::default(); 8];
        let mut r = Refills::new(&mut st, &mut ring);
        let period = 100 + rng.below(1000);
        let budget = 10 + rng.below(period - 10);
        r.configure(budget, period, 2 + rng.below(6) as u32, 2, 0)
            .unwrap();
        let mut now = 0;
        for _ in 0..200 {
            if !r.ready(now) {
                now = r.next_release(now).unwrap();
            }
            let over = rng.below(budget * 2);
            let usage = r.head().amount + over;
            r.charge(now, usage, now + usage);
            now += usage;
            assert!(r.check(), "{:?}", r.st);
            assert_eq!(r.sum(), budget);
        }
    }
}

#[test]
fn reconfigure_keeps_the_head() {
    let mut st = State::default();
    let mut ring = [Refill::default(); 8];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(50, 100, 4, 2, 0).unwrap();
    r.charge(0, 30, 30);
    // 20 left in the head; a new budget of 80 adds 60 a period later.
    r.reconfigure(80, 200, 4, 2, 30).unwrap();
    assert!(r.check());
    assert_eq!(r.sum(), 80);
    assert_eq!(
        r.head(),
        Refill {
            time: 30,
            amount: 20
        }
    );
    assert_eq!(
        r.get(1),
        Refill {
            time: 230,
            amount: 60
        }
    );
    // A smaller budget cuts the head.
    r.reconfigure(10, 200, 4, 2, 40).unwrap();
    assert_eq!(r.count(), 1);
    assert_eq!(
        r.head(),
        Refill {
            time: 40,
            amount: 10
        }
    );
}

#[test]
fn a_full_ring_merges_later() {
    let mut st = State::default();
    let mut ring = [Refill::default(); 2];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(40, 100, 2, 1, 0).unwrap();
    // Three separate uses: the third can't get a slot of its own.
    r.charge(0, 10, 10);
    r.charge(20, 10, 30);
    assert!(r.check());
    r.charge(40, 10, 50);
    assert!(r.check());
    assert_eq!(r.count(), 2);
    assert_eq!(r.sum(), 40);
    // Nothing is usable earlier than one period after its use.
    for i in 1..r.count() {
        assert!(r.get(i).time >= 100);
    }
}

/// The time used in each run of a simulated thread that runs, makes calls
/// and blocks at random; a call is turned away when less than `min` would
/// be left at its trap, and then its refills merge, as the kernel's
/// turn-away does, or are only charged when `merge` is false.
fn simulate_calls(
    rng: &mut Lcg,
    budget: u64,
    period: u64,
    max: u32,
    min: u64,
    merge: bool,
    steps: usize,
) -> Vec<(u64, u64)> {
    let mut st = State::default();
    let mut ring = vec![Refill::default(); 16];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(budget, period, max, min, 0).unwrap();
    let mut now = rng.below(period);
    let mut used = vec![];
    for _ in 0..steps {
        if !r.sufficient(now) {
            now = r.next_release(now).unwrap_or(now + 1).max(now + 1);
            continue;
        }
        let avail = r.head().amount;
        let run = (rng.below(avail) + 1).min(avail);
        if avail - run < min && rng.chance(70) && merge {
            r.turn_away(now, run, now + run);
        } else {
            r.charge(now, run, now + run);
        }
        used.push((now, now + run));
        now += run;
        assert!(r.check(), "refills broken: {:?}", r.st);
        assert_eq!(r.sum(), budget);
        assert!(r.count() <= max.max(MIN_REFILLS));
        if rng.chance(40) {
            now += rng.below(period * 2);
            r.unblock(now);
            assert!(r.check());
        }
    }
    used
}

#[test]
fn the_window_holds_with_turn_aways() {
    let mut rng = Lcg(5);
    for run in 0..common::runs(1_000) {
        let period = 50 + rng.below(500);
        let budget = 4 + rng.below(period - 4);
        let max = 2 + rng.below(8) as u32;
        let min = 1 + rng.below(budget / 2);
        let used = simulate_calls(&mut rng, budget, period, max, min, true, 300);
        let w = worst_window(&used, period);
        assert!(
            w <= budget,
            "run {run}: {w} used in one period, budget {budget} of {period}, {max} refills"
        );
    }
}

#[test]
fn a_turn_away_merges_split_refills() {
    let mut st = State::default();
    let mut ring = [Refill::default(); 4];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(100, 1_000, 4, 10, 0).unwrap();
    // Split by two runs and a block: three refills.
    r.charge(0, 20, 20);
    r.unblock(100);
    r.charge(100, 30, 130);
    assert_eq!(r.count(), 3);
    // A call traps at 215 with 35 of its head left, less than its trap's
    // 15 plus the minimum would need, and is turned away.
    r.unblock(200);
    assert!(r.turn_away(200, 15, 215));
    assert!(r.check());
    assert_eq!(r.count(), 1);
    // One refill of the whole budget, at the last refill's time: the
    // turned-away entry's own use, one period after it began.
    assert_eq!(
        r.head(),
        Refill {
            time: 1_200,
            amount: 100
        }
    );
    assert!(!r.ready(1_199));
    assert!(r.sufficient(1_200));
    // A second turn-away of a single refill changes nothing but the
    // charge.
    assert!(!r.turn_away(1_200, 0, 1_200));
    assert_eq!(r.count(), 1);
}

#[test]
fn a_turn_away_leaves_round_robin_alone() {
    let mut st = State::default();
    let mut ring = [Refill::default(); 2];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(100, 100, 5, 10, 0).unwrap();
    // A turn-away with 40 left: charged as any use, not refilled whole.
    assert!(!r.turn_away(0, 60, 60));
    assert_eq!(
        r.head(),
        Refill {
            time: 0,
            amount: 40
        }
    );
    // Below the minimum, the charge refills it whole, as before.
    assert!(!r.turn_away(60, 35, 95));
    assert_eq!(
        r.head(),
        Refill {
            time: 95,
            amount: 100
        }
    );
}

/// How a call failed to go ahead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Starved {
    /// Its dispatches were cut by the budget timer before the trap more
    /// than 1,000 times, with no turn-away to merge them.
    Cut,
    /// It was turned away more than the limit.
    TurnedAway,
}

/// What one call's dispatches did: the most turn-aways a call took before
/// it went ahead, or how a call failed to.
///
/// Before each call the refills are split by short runs and blocks. A
/// dispatch reaches its trap after nearly `d` counts. A head smaller than
/// that is ended by the budget timer before the trap, as the kernel's exit
/// path ends it (`Stop::BudgetEnd`): charged with a little overrun, with
/// no turn-away and no merge. A trap with less than `min` left is turned
/// away: charged the trap's time and one more count, then merged, as the
/// kernel's turn-away does, or only charged when `merge` is false.
#[allow(clippy::too_many_arguments)]
fn calls(
    rng: &mut Lcg,
    merge: bool,
    budget: u64,
    period: u64,
    max: u32,
    min: u64,
    d: u64,
    limit: u64,
) -> Result<u64, Starved> {
    let mut st = State::default();
    let mut ring = vec![Refill::default(); 64];
    let mut r = Refills::new(&mut st, &mut ring);
    r.configure(budget, period, max, min, 0).unwrap();
    let mut now = 0;
    let mut worst = 0;
    for _ in 0..50 {
        for _ in 0..rng.below(8) {
            while !r.sufficient(now) {
                now = r.next_release(now).unwrap();
            }
            let run = (rng.below(r.head().amount) + 1).min(r.head().amount);
            r.charge(now, run, now + run);
            now += run + rng.below(period);
            r.unblock(now);
        }
        let (mut turned, mut cuts) = (0, 0);
        loop {
            while !r.sufficient(now) {
                now = r.next_release(now).unwrap();
            }
            let c = d - rng.below(d / 20 + 1);
            let head = r.head().amount;
            if head < c {
                let used = head + rng.below(3);
                r.charge(now, used, now + used);
                now += used;
                cuts += 1;
                if cuts > 1_000 {
                    return Err(Starved::Cut);
                }
                continue;
            }
            if head - c >= min {
                break;
            }
            let used = c + 1;
            if merge {
                r.turn_away(now, used, now + used);
            } else {
                r.charge(now, used, now + used);
            }
            now += used;
            assert!(r.check(), "refills broken: {:?}", r.st);
            turned += 1;
            if turned > limit {
                return Err(Starved::TurnedAway);
            }
        }
        worst = worst.max(turned);
        let call = (1 + rng.below(min)).min(r.head().amount);
        r.charge(now, call, now + call);
        now += call + rng.below(period);
        r.unblock(now);
    }
    Ok(worst)
}

/// A seeded configuration that meets the condition: a budget of at least
/// the trap's time plus the minimum, and the trap's time at most the
/// minimum, so a dispatched head always reaches its trap.
fn covered(rng: &mut Lcg) -> (u64, u64, u32, u64, u64) {
    let period = 1_000 + rng.below(10_000);
    let min = 5 + rng.below(200);
    let d = 1 + rng.below(min);
    let budget = (d + min + rng.below(period / 4)).min(period - 1);
    let max = 2 + rng.below(32) as u32;
    (budget, period, max, min, d)
}

#[test]
fn no_call_starves_once_its_budget_covers_the_trap() {
    let mut rng = Lcg(11);
    for run in 0..common::runs(1_000) {
        let (budget, period, max, min, d) = covered(&mut rng);
        let w = calls(&mut rng, true, budget, period, max, min, d, 1);
        assert!(
            w.is_ok(),
            "run {run}: a call was turned away twice: budget {budget}, period {period}, {max} refills, min {min}, trap {d}"
        );
    }
}

#[test]
fn without_the_merge_some_call_is_turned_away_again() {
    let mut rng = Lcg(11);
    let mut again = 0;
    for _ in 0..common::runs(1_000) {
        let (budget, period, max, min, d) = covered(&mut rng);
        if calls(&mut rng, false, budget, period, max, min, d, 1).is_err() {
            again += 1;
        }
    }
    assert!(again > 0, "every call went ahead without the merge");
}

/// A seeded configuration whose trap takes longer than the minimum, with a
/// budget of at least the trap's time plus the minimum. A head refill can
/// then be shorter than the trap's time and be cut by the timer, which
/// merges nothing; but once a call is turned away, the merged refill holds
/// the whole budget, which covers the trap and the minimum.
fn past_the_minimum(rng: &mut Lcg) -> (u64, u64, u32, u64, u64) {
    let period = 2_000 + rng.below(10_000);
    let min = 5 + rng.below(200);
    let d = min + 1 + rng.below(3 * min);
    let budget = (d + min + rng.below(period / 4)).min(period - 1);
    let max = 2 + rng.below(32) as u32;
    (budget, period, max, min, d)
}

#[test]
fn a_turned_away_call_goes_ahead_next_whatever_its_trap_takes() {
    // ADR 0051, rule 1: a call turned away once goes ahead at its next
    // dispatch when the budget covers the trap and the minimum, even where
    // the trap takes longer than the minimum. Runs whose heads are cut
    // before any turn-away (`Starved::Cut`) are the case the merge doesn't
    // close, not this rule's.
    let mut rng = Lcg(13);
    for run in 0..common::runs(1_000) {
        let (budget, period, max, min, d) = past_the_minimum(&mut rng);
        let w = calls(&mut rng, true, budget, period, max, min, d, 1);
        assert_ne!(
            w,
            Err(Starved::TurnedAway),
            "run {run}: a call was turned away twice: budget {budget}, period {period}, {max} refills, min {min}, trap {d}"
        );
    }
}

#[test]
fn without_the_merge_a_long_trap_is_turned_away_again() {
    let mut rng = Lcg(13);
    let mut again = 0;
    for _ in 0..common::runs(1_000) {
        let (budget, period, max, min, d) = past_the_minimum(&mut rng);
        if calls(&mut rng, false, budget, period, max, min, d, 1) == Err(Starved::TurnedAway) {
            again += 1;
        }
    }
    assert!(again > 0, "every call went ahead without the merge");
}
