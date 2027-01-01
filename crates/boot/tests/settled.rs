// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When a boot has settled: the rule alone, and beside a plan that runs.

mod common;

use aspis_boot::badge::Run;
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::settled::*;
use aspis_interfaces::aspis::manager::v1::types::Status;
use common::boot::*;
use common::*;

const RUN: Run = Run { entry: 0, run: 1 };
const STARTED: Line = Line::Started { run: RUN, spawn: 1 };
const READY: Line = Line::Ready { run: RUN };
const ENDED: Line = Line::Ended {
    run: RUN,
    how: How::Stopped,
};
const COMPLETE: Line = Line::Complete { entries: 1 };

fn rule(entries: Vec<Entry<'static>>, scale: u32) -> Settling {
    Settling::new(&manifest_of(entries), scale, 1_000)
}

#[test]
fn a_complete_boot_settles_after_five_minutes() {
    let mut s = rule(vec![after("a", &[])], 1);
    for (at, line) in [(2_000, STARTED), (3_000, READY), (3_000, COMPLETE)] {
        s.line(at, &line);
    }
    // What ends and starts from here on is a node that runs.
    s.line(100_000, &ENDED);
    s.line(100_100, &STARTED);
    assert_eq!(s.at(), Some(3_000 + SETTLES_MS));
    assert!(!s.settles(3_000 + SETTLES_MS - 1));
    assert!(s.settles(3_000 + SETTLES_MS));
    // Once.
    assert_eq!(s.at(), None);
    assert!(!s.settles(u64::MAX));
    s.line(4_000_000, &ENDED);
    assert_eq!(s.at(), None);
}

#[test]
fn a_boot_that_is_held_settles_too() {
    let mut s = rule(vec![after("a", &[])], 1);
    assert_eq!(s.at(), Some(1_000 + SETTLES_MS), "nothing ever starts");
    for line in [STARTED, READY, ENDED] {
        let now = s.at().unwrap() - 1;
        s.line(now, &line);
        assert_eq!(s.at(), Some(now + SETTLES_MS), "{line:?}");
    }
    // The lines of a wait say that nothing happens.
    let at = s.at();
    s.line(
        at.unwrap() - 5,
        &Line::Holding {
            run: RUN,
            for_ms: 9,
        },
    );
    assert_eq!(s.at(), at);
}

#[test]
fn a_boot_that_halted_never_settles() {
    for complete in [false, true] {
        let mut s = rule(vec![after("a", &[])], 1);
        if complete {
            s.line(2_000, &COMPLETE);
        }
        s.line(3_000, &Line::Halted { entry: 0 });
        s.line(4_000, &ENDED);
        s.line(4_000, &COMPLETE);
        assert_eq!(s.at(), None);
        assert!(!s.settles(u64::MAX));
    }
}

#[test]
fn slow_entries_and_long_waits_take_their_time() {
    let bound = |window_ms, backoff_ms| {
        Some(RestartBound {
            restarts: 3,
            window_ms,
            backoff_ms,
        })
    };
    let quiet = |change: &dyn Fn(&mut Entry<'static>), scale| {
        let mut e = after("a", &[]);
        change(&mut e);
        rule(vec![after("b", &[]), e], scale).at().unwrap() - 1_000
    };
    assert_eq!(quiet(&|_| {}, 1), SETTLES_MS);
    assert_eq!(quiet(&|_| {}, 3), 3 * SETTLES_MS);
    assert_eq!(quiet(&|e| e.ready_within_ms = 90_000, 1), 450_000);
    assert_eq!(quiet(&|e| e.ready_within_ms = 90_000, 2), 900_000);
    // One that hangs once it is ready is ended only after this long.
    assert_eq!(quiet(&|e| e.liveness_ms = Some(100_000), 1), 500_000);
    // 200, 400 and 800 s: nothing happens before the last restart for longer
    // than five minutes.
    let slow = |e: &mut Entry<'static>| e.restart_bound = bound(6_000_000, 200_000);
    assert_eq!(quiet(&slow, 1), 4_000_000);
    // The process manager is started again after a minute at most, for ever. Its waits aren't
    // those of a bound, which it hasn't.
    let manager = |e: &mut Entry<'static>| {
        slow(e);
        e.never_given_up = true;
    };
    assert_eq!(quiet(&manager, 1), SETTLES_MS);
    // The waits of one that is never started again are none.
    let once = |e: &mut Entry<'static>| {
        slow(e);
        e.class = Class::Once;
    };
    assert_eq!(quiet(&once, 1), SETTLES_MS);
}

/// Runs the plan for `ms` with the rule beside it, as the root server does.
/// Returns when the boot settled.
fn beside(b: &mut Boot, scale: u32, ms: u64) -> Option<u64> {
    let mut s = Settling::new(&b.m, scale, b.now);
    beside_with(b, &mut s, ms)
}

/// The same, with a rule that has run for a while.
fn beside_with(b: &mut Boot, s: &mut Settling, ms: u64) -> Option<u64> {
    let end = b.now + ms;
    for _ in 0..MOST {
        b.plan.read(b.now, &b.table);
        match b.plan.next(b.now) {
            Action::Step(step) => {
                if let Step::Issue(run) = step {
                    b.table.row(run.entry).unwrap().open(run.run);
                }
                let outcome = (b.answer)(&step);
                b.plan.done(b.now, outcome);
            }
            Action::Log(line) => {
                s.line(b.now, &line);
                b.log.push(line.text(&b.m).to_string());
            }
            Action::Wait { until } => {
                s.tries(b.plan.tries_since());
                if s.settles(b.now) {
                    return Some(b.now);
                }
                let at = until.into_iter().chain(s.at()).min();
                b.now = at.filter(|&at| at <= end)?;
            }
        }
    }
    panic!("it never comes to rest");
}

/// A boot without the device that its first entry waits for.
#[test]
fn a_boot_that_waits_for_a_driver_settles() {
    let mut b = Boot::new(vec![
        on_request(after("driver", &[])),
        after("disk", &["driver"]),
    ]);
    assert_eq!(beside(&mut b, 1, 10_000_000), Some(SETTLES_MS));
    assert!(b.log.iter().any(|l| l.contains("never requested")));
}

/// A critical entry that hangs in each start fails after a long time, and the
/// boot never looks settled before.
#[test]
fn a_boot_that_fails_slowly_never_settles() {
    for scale in [1, 4] {
        let mut slow = critical(after("a", &[]));
        slow.ready_within_ms = 100_000;
        slow.restart_bound = Some(RestartBound {
            restarts: 3,
            window_ms: 1_000_000,
            backoff_ms: 70_000,
        });
        let mut b = Boot::scaled(manifest_of(vec![slow]), scale);
        assert_eq!(beside(&mut b, scale, 1_000_000_000), None);
        assert!(b.log.iter().any(|l| l.starts_with("boot stopped")));
        // Four starts, each ended at four times its deadline.
        assert!(b.now >= 4 * 400_000 * u64::from(scale));
        assert_eq!(b.run_of("a"), 4);
    }
}

/// A critical entry that reports `waiting` for a while in each run, and hangs
/// after that. Its time to be ready begins anew then, and no line says so.
#[test]
fn a_boot_whose_entry_waits_first_and_then_hangs_never_settles() {
    for (go_on, scale) in [(false, 1), (true, 1), (false, 3)] {
        let mut slow = critical(after("slow", &[]));
        slow.ready_within_ms = 60_000;
        if go_on {
            // The boot is complete without it.
            slow.on_late = OnLate::GoOn;
        }
        let mut b = Boot::scaled(manifest_of(vec![slow]), scale);
        let ms = |ms: u64| ms * u64::from(scale);
        let mut s = Settling::new(&b.m, scale, 0);
        let mut settles = |b: &mut Boot, ms: u64| {
            let end = b.now + ms;
            let settled = beside_with(b, &mut s, ms);
            b.now = end;
            assert_eq!(settled, None, "{:?}", b.log);
        };
        for run in 1..5 {
            settles(&mut b, 1_000);
            assert_eq!(b.run_of("slow"), run, "{:?}", b.log);
            b.report("slow", Status::WAITING, 7);
            settles(&mut b, ms(100_000));
            b.report("slow", Status::RUNNING, 7);
            // Four times its deadline from there.
            settles(&mut b, ms(240_000) - 1);
            assert!(b.state("slow") == State::Running);
            settles(&mut b, 5_000);
        }
        assert!(b.log.iter().any(|l| l.starts_with("boot stopped")));
        settles(&mut b, ms(10_000_000));
        let complete = b.log.iter().any(|l| l.starts_with("boot complete"));
        assert_eq!(complete, go_on);
    }
}

/// Each run of a critical entry that is asked whether it still answers puts it
/// off, also in a complete boot: it may be one of a row that hang.
#[test]
fn a_critical_entry_that_is_asked_settles_from_its_last_run() {
    for (is_critical, at) in [(true, 200_000), (false, 0)] {
        let mut e = after("a", &[]);
        e.critical = is_critical;
        e.serves = seq(vec![served("life", 100)]);
        e.lifecycle = true;
        e.stop_within_ms = 200;
        e.liveness_ms = Some(4_000);
        let mut b = Boot::new(vec![e]);
        let mut s = Settling::new(&b.m, 1, 0);
        b.go();
        b.ready("a");
        s.line(0, &COMPLETE);
        b.pass(200_000 - 100);
        b.fault("a");
        b.pass(100);
        b.ready("a");
        assert_eq!(b.run_of("a"), 2);
        assert_eq!(
            beside_with(&mut b, &mut s, 1_000_000),
            Some(at + SETTLES_MS)
        );
    }
}

/// One that goes on waiting is as settled as it will get. One that isn't
/// critical fails without a reboot.
#[test]
fn who_waits_or_isnt_critical_puts_nothing_off() {
    let mut waits = critical(after("waits", &[]));
    waits.ready_within_ms = 60_000;
    let mut b = Boot::new(vec![waits]);
    b.go();
    b.report("waits", Status::WAITING, 7);
    assert_eq!(beside(&mut b, 1, 1_000_000), Some(SETTLES_MS));

    let mut b = Boot::new(vec![go_on(after("a", &[]))]);
    b.go();
    assert_eq!(b.plan.tries_since(), None);
}
