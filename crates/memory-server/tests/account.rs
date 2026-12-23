// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a job's calls may take, and when it is cut off.

use std::cell::Cell;

use aspis_memory::account::{Calls, Meter, Ms, Verdict};
use aspis_memory::rows::Number;
use aspis_memory::settings::*;

const JOB: Number = Number(3 | 7 << 8);

/// A job that waits as it is told is never cut off, whatever its calls cost,
/// and is never told to wait twice in a row, whatever that costs.
#[test]
fn a_patient_job_is_never_cut_off() {
    for (cost, refusal) in [(1, 20), (50, 20), (50, 400), (900, 5_000), (40_000, 20)] {
        let (mut calls, mut now, mut served) = (Calls::new(), 5, 0u64);
        let (mut waited, mut refused) = (false, 0);
        let began = now;
        for _ in 0..20_000 {
            match calls.arrives(JOB, now) {
                Verdict::Serve => {
                    calls.took(JOB, cost, now);
                    served += 1;
                    waited = false;
                }
                Verdict::Exhausted { retry_after_ms } => {
                    // The refusal costs something too.
                    calls.took(JOB, refusal, now);
                    assert!(retry_after_ms > 0);
                    assert!(!waited, "told to wait twice");
                    waited = true;
                    refused += refusal;
                    now += Ms::from(retry_after_ms);
                }
                other => panic!("{other:?} after {served}"),
            }
        }
        // It got no more than the rate allows, but for the last call.
        let most = u64::from(CALLS_BURST_US) + (now - began) + cost + refusal;
        let took = served * cost + refused;
        assert!(took <= most, "{served} calls of {cost}");
        assert!(took >= most - 2 * (cost + refusal), "{took} of {most}");
    }
}

#[test]
fn a_job_that_comes_too_early_is_cut_off_after_64() {
    let mut calls = Calls::new();
    assert_eq!(calls.arrives(JOB, 0), Verdict::Serve);
    calls.took(JOB, 11_000, 0);
    let first = calls.arrives(JOB, 0);
    let told = Verdict::Exhausted {
        retry_after_ms: 1_000,
    };
    assert_eq!(first, told);
    for early in 1..EARLY_CALLS {
        let v = calls.arrives(JOB, 1);
        let told = Verdict::Exhausted {
            retry_after_ms: 999,
        };
        assert_eq!(v, told, "{early}");
    }
    assert_eq!(calls.arrives(JOB, 1), Verdict::CutOff);
    // What waits in the queue still, and what comes much later.
    assert_eq!(calls.arrives(JOB, 1), Verdict::Gone);
    assert_eq!(calls.arrives(JOB, 1 << 40), Verdict::Gone);
    // The row's next job has nothing to do with it, nor has any other row.
    let next = Number(3 | 8 << 8);
    assert_eq!(calls.arrives(next, 2), Verdict::Serve);
    assert_eq!(calls.arrives(Number(4 | 1 << 8), 2), Verdict::Serve);
}

#[test]
fn early_calls_count_only_in_a_row() {
    let (mut calls, mut now) = (Calls::new(), 0);
    calls.arrives(JOB, now);
    calls.took(JOB, 12_000, now);
    for _ in 0..10 {
        let Verdict::Exhausted { retry_after_ms } = calls.arrives(JOB, now) else {
            panic!("served");
        };
        for _ in 1..EARLY_CALLS {
            assert!(matches!(
                calls.arrives(JOB, now + 1),
                Verdict::Exhausted { .. }
            ));
        }
        now += Ms::from(retry_after_ms);
        assert_eq!(calls.arrives(JOB, now), Verdict::Serve);
        calls.took(JOB, 2_000, now);
    }
}

#[test]
fn a_quiet_job_saves_up_no_more_than_the_burst() {
    let mut calls = Calls::new();
    calls.arrives(JOB, 0);
    assert_eq!(calls.arrives(JOB, 1 << 50), Verdict::Serve);
    calls.took(JOB, u64::from(CALLS_BURST_US), 1 << 50);
    assert_eq!(calls.arrives(JOB, 1 << 50), Verdict::Serve);
    calls.took(JOB, 1, 1 << 50);
    let v = calls.arrives(JOB, 1 << 50);
    assert_eq!(v, Verdict::Exhausted { retry_after_ms: 1 });
    // A clock that goes back gives nothing, and a cost that no job can have
    // breaks nothing.
    calls.took(JOB, u64::MAX, 0);
    let v = calls.arrives(JOB, 0);
    let Verdict::Exhausted { retry_after_ms } = v else {
        panic!("{v:?}");
    };
    assert!(retry_after_ms > 0);
    // A row that there isn't.
    assert_eq!(calls.arrives(Number(200), 0), Verdict::Gone);
}

/// The time is the job's. Processes that weren't told it count as early, so
/// a job of very many can be cut off (module docs of `account`). This is the
/// limit that C49 must lift, and not a wish.
#[test]
fn a_job_of_many_processes_is_early_as_one() {
    let mut calls = Calls::new();
    calls.arrives(JOB, 0);
    calls.took(JOB, u64::from(CALLS_BURST_US) + 100_000, 0);
    assert!(matches!(calls.arrives(JOB, 1), Verdict::Exhausted { .. }));
    // Each of these is a process's first call.
    for _ in 1..EARLY_CALLS {
        assert!(matches!(calls.arrives(JOB, 2), Verdict::Exhausted { .. }));
    }
    assert_eq!(calls.arrives(JOB, 2), Verdict::CutOff);
}

/// What C does for rows whose jobs have ended is charged to no job: not to
/// the next that calls, however long it took.
#[test]
fn work_for_an_ended_row_is_charged_to_nobody() {
    let used = Cell::new(0);
    let work = |us| used.set(used.get() + us);
    let mut meter = Meter::new(|| used.replace(0));
    let mut calls = Calls::new();
    // The start, which made every row's sessions.
    let made = meter.for_nobody(|| {
        work(500_000);
        64
    });
    assert_eq!(made, 64);
    for now in 0..200 {
        assert_eq!(calls.arrives(JOB, now), Verdict::Serve, "{now}");
        // As much as comes back each millisecond.
        work(1_000 * u64::from(now == 0) + 1);
        let took = meter.message();
        assert_eq!(took, 1_000 * u64::from(now == 0) + 1);
        calls.took(JOB, took, now);
        meter.for_nobody(|| work(700_000));
    }
}
