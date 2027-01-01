// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy of restarts (ADR 0082, rules 1 and 2): each row of its table,
//! and its bound at the edges. `recovery.rs` has it in a plan, and
//! `simulation.rs` in random ones.

mod common;

use aspis_boot::badge::Run;
use aspis_boot::check::{Cores, Flavor, Inputs, MIN_BACKOFF_MS, MIN_WINDOW_MS, Reason, check};
use aspis_boot::env::MAX_RUN;
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::supervise::{DEFAULT_BOUND, MAX_RESTARTS, RESTORED, Supervisor};
use common::boot::Boot;
use common::*;

/// A time long after the start, for what isn't about the clock.
const NOW: u64 = 1_000_000;
const FAULT: How = How::Fault(aspis_boot::cells::Fault {
    kind: 2,
    pc: 0x1000,
    esr: 0x92,
});
const MINT: Step = Step::Mint {
    client: 0,
    grant: 0,
    manager: 1,
    at: 100,
    within_ms: 5_000,
};
const NO_ANSWER: How = How::NotStarted(Why::NoAnswer(MINT));

/// The policy for one entry with this bound.
fn policy(bound: Option<RestartBound>, scale: u32) -> Supervisor {
    let mut e = entry("a");
    e.restart_bound = bound;
    Supervisor::new(&manifest_of(vec![e]), scale)
}

fn bound(restarts: u32, window_ms: u32, backoff_ms: u32) -> Option<RestartBound> {
    Some(RestartBound {
        restarts,
        window_ms,
        backoff_ms,
    })
}

/// An entry of class restart that was up and faulted.
fn crash() -> End {
    End {
        run: Run { entry: 0, run: 1 },
        class: Class::Restart,
        critical: false,
        how: FAULT,
        was_up: true,
        worked_ms: None,
        asked: AskedFor::Nothing,
        with_manager: false,
        unanswered: false,
        spared: false,
        restored: false,
    }
}

/// An entry that ends since its machine was restored, as the root server saw.
fn restored() -> End {
    End {
        how: How::Exit(RESTORED),
        restored: true,
        ..crash()
    }
}

fn unanswered() -> End {
    End {
        how: NO_ANSWER,
        was_up: false,
        unanswered: true,
        ..crash()
    }
}

fn after(ms: u64) -> Verdict {
    Verdict::Restart { after_ms: ms }
}

const AT_ONCE: Verdict = Verdict::Restart { after_ms: 0 };

/// What the policy says of the first end of an entry, uncritical and
/// critical.
fn first(end: End) -> [Verdict; 2] {
    [false, true].map(|critical| {
        let mut p = policy(None, 1);
        let verdict = p.on_end(NOW, &End { critical, ..end });
        assert_eq!(p.past(), None);
        verdict
    })
}

/// Whether the end counts: with a bound of one restart, the crash after it is
/// past it.
fn counts(end: End) -> bool {
    let mut p = policy(bound(1, 60_000, 100), 1);
    p.on_end(NOW, &end);
    match p.on_end(NOW + 1, &crash()) {
        Verdict::GoOn => true,
        Verdict::Restart { after_ms } => {
            assert_eq!(after_ms, 100, "the first that counts");
            false
        }
        Verdict::Reboot => panic!("it isn't critical"),
    }
}

#[test]
fn what_somebody_asked_for_is_done_and_doesnt_count() {
    use Verdict::GoOn;
    for class in [Class::Once, Class::Restart, Class::Reboot] {
        for with_manager in [false, true] {
            let asked = |asked| End {
                how: How::Stopped,
                class,
                asked,
                with_manager,
                ..crash()
            };
            assert_eq!(first(asked(AskedFor::Stop)), [GoOn; 2]);
            assert_eq!(first(asked(AskedFor::Restart)), [AT_ONCE; 2]);
            assert!(!counts(asked(AskedFor::Stop)));
            assert!(!counts(asked(AskedFor::Restart)));
        }
    }
}

#[test]
fn one_that_starts_again_with_its_manager_does_so_at_once_and_uncounted() {
    // Whatever it ended of: that came of the manager's end.
    for how in [How::Stopped, FAULT, How::Exit(1), How::Failed(3)] {
        for was_up in [false, true] {
            let end = End {
                how,
                was_up,
                with_manager: true,
                ..crash()
            };
            assert_eq!(first(end), [AT_ONCE; 2]);
            assert!(!counts(end));
            // Nor does it make a failed start.
            let mut p = policy(bound(1, 60_000, 100), 1);
            for n in 0..100 {
                assert_eq!(p.on_end(NOW + n, &end), AT_ONCE);
            }
        }
    }
}

#[test]
fn one_that_wasnt_started_for_want_of_something_waits_and_doesnt_count() {
    for class in [Class::Once, Class::Restart, Class::Reboot] {
        for why in [Why::Manager(1), Why::Condition(0)] {
            let end = End {
                how: How::NotStarted(why),
                was_up: false,
                class,
                ..crash()
            };
            assert_eq!(first(end), [Verdict::GoOn; 2]);
            assert!(!counts(end));
            let mut p = policy(bound(1, 60_000, 100), 1);
            for n in 0..100 {
                assert_eq!(p.on_end(NOW + n, &end), Verdict::GoOn);
                assert_eq!(p.past(), None);
            }
        }
    }
}

/// A start may take longer than the window, so unanswered ones never fill it.
/// The row of failed starts has no time.
#[test]
fn unanswered_starts_fill_the_row_and_not_the_window() {
    for class in [Class::Once, Class::Restart, Class::Reboot] {
        let end = End {
            class,
            ..unanswered()
        };
        assert_eq!(first(end), [Verdict::GoOn; 2]);
        assert!(!counts(end));
    }
    for restarts in [1, 3, 8] {
        for critical in [false, true] {
            // An hour apart.
            let hour = 3_600_000;
            let mut p = policy(bound(restarts, 60_000, 100), 1);
            let end = End {
                critical,
                ..unanswered()
            };
            for n in 0..u64::from(restarts) {
                assert_eq!(p.on_end(n * hour, &end), Verdict::GoOn);
                assert_eq!(p.past(), None, "it waits for its manager");
            }
            let lost = [Verdict::GoOn, Verdict::Reboot][usize::from(critical)];
            assert_eq!(p.on_end(100 * hour, &end), lost);
            let times = restarts + 1;
            assert_eq!(p.past(), Some(Past::NotStarted { times }));
            // Its window is as empty as it was.
            let crash = p.on_end(100 * hour + 1, &crash());
            assert_eq!(crash, after(100));
            assert_eq!(p.past(), None, "of the last end only");
        }
    }
}

#[test]
fn a_run_that_was_up_ends_the_row_of_failed_starts() {
    let mut p = policy(bound(2, 1_000, 100), 1);
    let fails = End {
        was_up: false,
        ..crash()
    };
    // Far enough apart for the window.
    let mut now = 0;
    let mut end = |p: &mut Supervisor, end: &End| {
        now += 5_000;
        p.on_end(now, end)
    };
    for _ in 0..3 {
        assert_eq!(end(&mut p, &fails), after(100));
        assert_eq!(end(&mut p, &unanswered()), Verdict::GoOn);
        assert_eq!(end(&mut p, &crash()), after(100));
    }
    // The two kinds make one row.
    assert_eq!(end(&mut p, &unanswered()), Verdict::GoOn);
    assert_eq!(end(&mut p, &fails), after(100));
    assert_eq!(p.past(), None);
    assert_eq!(end(&mut p, &fails), Verdict::GoOn);
    assert_eq!(p.past(), Some(Past::NotStarted { times: 3 }));
    // Who starts it by hand lets it try anew.
    assert_eq!(end(&mut p, &fails), after(100));
}

/// The grants of a client that runs: a row of their own, with no time, that an
/// answer ends.
#[test]
fn grants_that_are_never_given_again_end_the_client() {
    for restarts in [1, 3, 8] {
        for (class, critical) in [
            (Class::Once, false),
            (Class::Once, true),
            (Class::Restart, false),
            (Class::Restart, true),
            (Class::Reboot, true),
        ] {
            let mut p = policy(bound(restarts, 60_000, 100), 1);
            for _ in 0..3 {
                for _ in 0..restarts {
                    assert!(!p.on_grants(0, false));
                }
                assert!(!p.on_grants(0, true), "the row is over");
            }
            for _ in 0..restarts {
                assert!(!p.on_grants(0, false));
            }
            assert!(p.on_grants(0, false));
            let end = End {
                class,
                critical,
                how: How::Ungranted(1),
                ..crash()
            };
            let lost = [Verdict::GoOn, Verdict::Reboot][usize::from(critical)];
            assert_eq!(p.on_end(NOW, &end), lost);
            let times = restarts + 1;
            assert_eq!(p.past(), Some(Past::NotGranted { times }));
            // Who starts it by hand lets it try anew, and its window is as
            // empty as it was.
            assert!(!p.on_grants(0, false));
            assert_eq!(p.on_end(NOW, &crash()), after(100));
        }
    }
    // It neither makes a failed start nor hides one.
    let mut p = policy(bound(1, 60_000, 100), 1);
    assert_eq!(p.on_end(NOW, &unanswered()), Verdict::GoOn);
    assert!(!p.on_grants(0, false));
    assert_eq!(p.on_end(NOW, &unanswered()), Verdict::GoOn);
    assert_eq!(p.past(), Some(Past::NotStarted { times: 2 }));
}

/// Runs that were up and then left the root server's questions unanswered: a
/// row with no time, that only a run ends which worked for as long as the
/// window, and as its own `liveness_ms`.
#[test]
fn runs_that_hang_one_after_the_other_are_past_the_bound() {
    const LIVENESS: u32 = 90_000;
    let hour = 3_600_000;
    let hangs = |worked_ms| End {
        how: How::Unanswering,
        worked_ms,
        ..crash()
    };
    for (restarts, window, scale) in [(1, 60_000, 1), (3, 60_000, 2), (8, 200_000, 1)] {
        for critical in [false, true] {
            let mut e = entry("a");
            e.restart_bound = bound(restarts, window, 100);
            e.liveness_ms = Some(LIVENESS);
            let mut p = Supervisor::new(&manifest_of(vec![e]), scale);
            let works = u64::from(window.max(LIVENESS)) * u64::from(scale);
            let mut now = 0;
            let mut end = |p: &mut Supervisor, end: End| {
                now += hour;
                let verdict = p.on_end(now, &End { critical, ..end });
                (verdict, p.past())
            };
            let again = (after(100), None);
            for n in 0..u64::from(restarts) {
                // None of these ends the row, nor does a crash in between.
                assert_eq!(end(&mut p, hangs(Some(works - 1 - n))), again);
                let crash = End {
                    worked_ms: Some(works - 1),
                    ..crash()
                };
                assert_eq!(end(&mut p, crash), again);
            }
            let lost = [Verdict::GoOn, Verdict::Reboot][usize::from(critical)];
            let times = restarts + 1;
            let past = Some(Past::NotAnswering { times });
            assert_eq!(end(&mut p, hangs(Some(0))), (lost, past));
            // Who starts it by hand lets it try anew.
            for _ in 0..restarts {
                assert_eq!(end(&mut p, hangs(Some(0))), again);
            }
            // One that worked begins another row, however it ends.
            for _ in 0..20 {
                assert_eq!(end(&mut p, hangs(Some(works))), again);
            }
            let crash = End {
                worked_ms: Some(works),
                ..crash()
            };
            assert_eq!(end(&mut p, crash), again);
            for _ in 0..restarts {
                assert_eq!(end(&mut p, hangs(Some(0))), again);
            }
            assert_eq!(end(&mut p, hangs(Some(0))), (lost, past));
        }
    }
    // Nobody asks it anything again and again, so nobody knows how long it
    // worked: the window alone counts it.
    let mut p = policy(None, 1);
    for n in 0..100 {
        assert_eq!(p.on_end(n * hour, &hangs(None)), after(100));
    }
}

/// Whether the manifest's check takes this bound.
fn accepted(b: &RestartBound) -> bool {
    let mut e = entry("a");
    e.restart_bound = Some(b.clone());
    let inputs = Inputs {
        executable: &|_| true,
        data: &|_| false,
        cores: Cores::Any,
        flavor: Flavor::Test,
        spawn: None,
    };
    match check(&manifest_of(vec![e]), &inputs) {
        Ok(_) => true,
        Err(r) => {
            assert_eq!(r.reason, Reason::LongRestartWaits, "{b:?}");
            false
        }
    }
}

/// A server that ends as soon as it is up gets past every bound that the
/// check takes: at one end more than its restarts, and well before the window
/// is over. Else it would be started again until its run numbers are used up,
/// and a critical one would never reboot the node.
#[test]
fn a_bound_that_is_accepted_is_one_that_a_crash_loop_gets_past() {
    let windows = [
        MIN_WINDOW_MS,
        1_999,
        2_551,
        5_100,
        60_000,
        3_600_000,
        u32::MAX,
    ];
    let (mut taken, mut refused) = (0, 0);
    for restarts in 1..=MAX_RESTARTS {
        for window_ms in windows {
            // Around the longest first wait that fits.
            let fits = window_ms / 2 / ((1 << restarts) - 1);
            let near = fits.saturating_sub(2)..fits.saturating_add(3);
            let far = [MIN_BACKOFF_MS, 100, 1_000, window_ms / 2, window_ms];
            for backoff_ms in near.chain(far) {
                if !(MIN_BACKOFF_MS..=window_ms).contains(&backoff_ms) {
                    continue;
                }
                let b = RestartBound {
                    restarts,
                    window_ms,
                    backoff_ms,
                };
                if !accepted(&b) {
                    assert!(backoff_ms > fits, "{b:?}");
                    refused += 1;
                    continue;
                }
                assert!(backoff_ms <= fits, "{b:?}");
                taken += 1;
                for scale in [1, 10] {
                    let mut p = policy(Some(b.clone()), scale);
                    let mut now = NOW;
                    for _ in 0..restarts {
                        let verdict = p.on_end(now, &crash());
                        let Verdict::Restart { after_ms } = verdict else {
                            panic!("{verdict:?} within {b:?}");
                        };
                        now += after_ms;
                    }
                    assert_eq!(p.on_end(now, &crash()), Verdict::GoOn, "{b:?}");
                    assert!(p.past().is_some() && now - NOW <= u64::from(window_ms) / 2);
                }
            }
        }
    }
    assert!(taken > 100 && refused > 100, "{taken} {refused}");
}

#[test]
fn a_task_ends_once() {
    let once = |how| End {
        class: Class::Once,
        how,
        ..crash()
    };
    assert_eq!(first(once(How::Exit(0))), [Verdict::GoOn; 2]);
    let bad = [
        How::Exit(1),
        FAULT,
        How::Failed(1),
        How::CutOff,
        How::Unanswering,
        How::NotStarted(Why::Step(MINT, 4)),
    ];
    for how in bad {
        let lost = [Verdict::GoOn, Verdict::Reboot];
        assert_eq!(first(once(how)), lost, "{how:?}");
    }
}

#[test]
fn class_reboot_reboots() {
    for how in [
        FAULT,
        How::Exit(0),
        How::Failed(1),
        How::CutOff,
        How::Unanswering,
        How::Stopped,
    ] {
        let end = End {
            class: Class::Reboot,
            how,
            ..crash()
        };
        assert_eq!(first(end), [Verdict::Reboot; 2], "{how:?}");
    }
}

#[test]
fn class_restart_starts_again_whatever_it_ended_of() {
    for how in [
        FAULT,
        // A server doesn't finish.
        How::Exit(0),
        How::Exit(1),
        How::Failed(1),
        How::CutOff,
        How::Unanswering,
        How::NotStarted(Why::Step(MINT, 4)),
    ] {
        let end = End { how, ..crash() };
        assert_eq!(first(end), [after(100); 2], "{how:?}");
        assert!(counts(end), "{how:?}");
    }
    // It has no run left to start.
    let last = End {
        run: Run {
            entry: 0,
            run: MAX_RUN,
        },
        ..crash()
    };
    assert_eq!(first(last), [Verdict::GoOn, Verdict::Reboot]);
}

/// ADR 0082, rule 1: an end after a restore is free, however often it comes.
#[test]
fn an_end_after_a_restore_doesnt_count() {
    for critical in [false, true] {
        for was_up in [true, false] {
            let end = End {
                critical,
                was_up,
                ..restored()
            };
            assert_eq!(first(end), [AT_ONCE; 2]);
            assert!(!counts(end));
            let mut p = policy(bound(1, 60_000, 100), 1);
            for n in 0..100 {
                assert_eq!(p.on_end(NOW + n, &end), AT_ONCE);
                assert_eq!(p.past(), None);
            }
        }
    }
    // It ends no row of failed starts, and adds nothing to one.
    let mut p = policy(bound(2, 1_000, 100), 1);
    let fails = End {
        was_up: false,
        ..crash()
    };
    let free = End {
        was_up: false,
        ..restored()
    };
    for (n, end) in [fails, free, fails, free, fails].iter().enumerate() {
        let verdict = p.on_end(n as u64 * 5_000, end);
        assert_eq!(verdict == Verdict::GoOn, n == 4, "{n}: {verdict:?}");
    }
    assert_eq!(p.past(), Some(Past::NotStarted { times: 3 }));
}

/// Neither the status alone makes an end free, nor a restore alone.
#[test]
fn nothing_hides_behind_a_restore() {
    let alone = End {
        restored: false,
        ..restored()
    };
    let others = [
        FAULT,
        How::Exit(0),
        How::Exit(1),
        How::Exit(4),
        How::Exit(6),
        // `aspis_rt::exit::PANIC`, and a start that failed.
        How::Exit(101),
        How::Exit(102),
        How::Failed(5),
        How::CutOff,
        How::Unanswering,
        How::NotStarted(Why::Step(MINT, 5)),
    ];
    let others = others.map(|how| End { how, ..restored() });
    for end in others.into_iter().chain([alone]) {
        assert_eq!(first(end), [after(100); 2], "{end:?}");
        assert!(counts(end), "{end:?}");
        let mut p = policy(None, 1);
        for wait in [100, 200, 400] {
            assert_eq!(p.on_end(NOW, &end), after(wait));
        }
        assert_eq!(p.on_end(NOW, &end), Verdict::GoOn);
        assert!(p.past().is_some(), "it is given up");
    }
    // Free ends between them take none of the others away.
    let mut p = policy(None, 1);
    for wait in [100, 200, 400] {
        assert_eq!(p.on_end(NOW, &restored()), AT_ONCE);
        assert_eq!(p.on_end(NOW, &alone), after(wait));
    }
    assert_eq!(p.on_end(NOW, &restored()), AT_ONCE);
    assert_eq!(p.on_end(NOW, &alone), Verdict::GoOn);
}

/// The rows of the table above it still come first.
#[test]
fn a_restore_changes_nothing_for_the_other_classes_or_the_last_run() {
    let of = |class| End {
        class,
        ..restored()
    };
    let lost = [Verdict::GoOn, Verdict::Reboot];
    assert_eq!(first(of(Class::Once)), lost);
    assert_eq!(first(of(Class::Reboot)), [Verdict::Reboot; 2]);
    let last = End {
        run: Run {
            entry: 0,
            run: MAX_RUN,
        },
        ..restored()
    };
    assert_eq!(first(last), lost);
    let asked = End {
        asked: AskedFor::Stop,
        ..restored()
    };
    assert_eq!(first(asked), [Verdict::GoOn; 2]);
}

// What the plan makes of the root server's count.

/// `a` runs, and is ready, with this count of restores.
fn up(count: u64) -> Boot {
    let mut b = Boot::new(vec![after_none("a"), after_none("b")]);
    b.restores = count;
    b.go();
    b.ready("a");
    b.ready("b");
    b
}

fn after_none(name: &str) -> Entry<'static> {
    common::boot::after(name, &[])
}

/// It ends with the status, and is up again if it started again at once.
fn ends_restored(b: &mut Boot, name: &str) -> bool {
    let run = b.run_of(name);
    b.exit(name, RESTORED);
    let at_once = b.run_of(name) == run + 1;
    if at_once {
        b.ready(name);
    }
    at_once
}

#[test]
fn each_restore_frees_one_end_of_each_entry() {
    let mut b = up(7);
    // Many more than the bound, and all at one time.
    for n in 1..=50 {
        b.restores += 1;
        assert!(ends_restored(&mut b, "a"), "restore {n}");
        assert!(ends_restored(&mut b, "b"), "restore {n}, the other entry");
    }
    assert_eq!((b.run_of("a"), b.run_of("b")), (51, 51));
    // The next without one counts, and so on until it is given up.
    let mut waits = Vec::new();
    while !matches!(b.state("a"), State::Stopped(_)) || b.run_of("a") < 55 {
        assert!(waits.len() < 10, "it is never given up: {:?}", b.log);
        assert!(!ends_restored(&mut b, "a"));
        let from = b.now;
        let run = b.run_of("a");
        b.pass(1_000);
        if b.run_of("a") == run {
            break;
        }
        waits.push(b.now - from);
        b.ready("a");
    }
    assert_eq!((waits.len(), b.run_of("a")), (3, 54));
    let last = b.lines().pop().unwrap();
    assert!(last.contains("stays stopped"), "{last}");
    // The other is as it was.
    b.restores += 1;
    assert!(ends_restored(&mut b, "b"));
}

#[test]
fn a_restore_from_before_the_run_frees_nothing() {
    let mut b = up(0);
    b.restores = 1;
    assert!(ends_restored(&mut b, "a"));
    // Its new run began with the count of 1. That of the other didn't.
    assert!(!ends_restored(&mut b, "a"));
    assert!(ends_restored(&mut b, "b"));
    // Two restores in one run free one end.
    let mut b = up(0);
    b.restores = 2;
    assert!(ends_restored(&mut b, "a"));
    assert!(!ends_restored(&mut b, "a"));
    // One that comes while the entry is down frees nothing later.
    let mut b = up(0);
    b.exit("a", 1);
    assert_eq!(b.run_of("a"), 1, "it waits for its backoff");
    b.restores = 1;
    b.pass(1_000);
    b.ready("a");
    assert_eq!(b.run_of("a"), 2);
    assert!(!ends_restored(&mut b, "a"));
}

/// The restore may come in the same moment as the end that it causes, before
/// the root server looks.
#[test]
fn a_restore_and_the_end_that_comes_of_it_are_one_piece_of_news() {
    let mut b = up(3);
    let before = b.run_of("a");
    // Nothing calls `go` in between.
    b.restores = 4;
    b.exit("a", RESTORED);
    assert_eq!(b.run_of("a"), before + 1);
    // A panic after a restore counts.
    b.ready("a");
    b.restores = 5;
    b.exit("a", 101);
    assert_eq!(b.run_of("a"), before + 1);
    b.pass(1_000);
    assert_eq!(b.run_of("a"), before + 2);
}

/// The bound at its edges, wherever the clock is.
#[test]
fn an_entry_starts_again_as_often_as_its_bound_says() {
    let window = 10_000;
    for start in [0, 1, NOW, u64::MAX - 100 * window, u64::MAX - window] {
        for restarts in [1, 3, 8] {
            for critical in [false, true] {
                let crash = End {
                    critical,
                    ..crash()
                };
                let mut p = policy(bound(restarts, window as u32, 10), 1);
                let mut wait = 10;
                for n in 0..u64::from(restarts) {
                    assert_eq!(p.on_end(start + n, &crash), after(wait));
                    assert_eq!(p.past(), None);
                    wait *= 2;
                }
                // The first is still within the window, by a hair.
                let lost = [Verdict::GoOn, Verdict::Reboot][usize::from(critical)];
                assert_eq!(p.on_end(start + window, &crash), lost);
                let past = Past::Ended {
                    times: restarts + 1,
                    within_ms: window,
                };
                assert_eq!(p.past(), Some(past));
            }
        }
    }
}

#[test]
fn an_end_that_the_window_has_left_doesnt_count() {
    let window = 10_000;
    for start in [0, NOW, u64::MAX - 1_000 * window] {
        for restarts in [1u32, 3, 8] {
            let mut p = policy(bound(restarts, window as u32, 10), 1);
            // Evenly spaced, so that the first of each row has just left.
            let apart = window / u64::from(restarts) + 1;
            let most = 10 << (restarts - 1);
            for n in 0..100 {
                let verdict = p.on_end(start + n * apart, &crash());
                let Verdict::Restart { after_ms } = verdict else {
                    panic!("{verdict:?} at the end {n} of {restarts} a window");
                };
                assert!((10..=most).contains(&after_ms), "{after_ms}");
            }
            // One more, and the next that comes too soon is too many.
            let at = start + 100 * apart;
            let verdicts = [0, 1].map(|ms| p.on_end(at + ms, &crash()));
            assert_eq!(verdicts[1], Verdict::GoOn);
            // All of them leave.
            let later = at + 2 + window;
            assert_eq!(p.on_end(later, &crash()), after(10));
        }
    }
}

#[test]
fn the_backoff_doubles_up_to_the_window() {
    let mut p = policy(bound(MAX_RESTARTS, 1_000, 100), 1);
    let waits: Vec<Verdict> = (0..8).map(|n| p.on_end(n, &crash())).collect();
    let want = [100, 200, 400, 800, 1_000, 1_000, 1_000, 1_000];
    assert_eq!(waits, want.map(after));
    // A clock that goes back, which none does, isn't a panic.
    assert_eq!(p.on_end(0, &crash()), Verdict::GoOn);

    let mut p = policy(bound(8, u32::MAX, u32::MAX), 1);
    for n in 0..8 {
        let window = u32::MAX.into();
        assert_eq!(p.on_end(u64::MAX - 8 + n, &crash()), after(window));
    }
}

/// `root.deadline-scale` stretches the window, and not the backoff.
#[test]
fn the_scale_stretches_the_window() {
    let scaled = |scale, ms| {
        let mut p = policy(bound(1, 1_000, 100), scale);
        assert_eq!(p.on_end(NOW, &crash()), after(100));
        p.on_end(NOW + ms, &crash())
    };
    assert_eq!(scaled(1, 1_000), Verdict::GoOn);
    assert_eq!(scaled(1, 1_001), after(100));
    assert_eq!(scaled(10, 10_000), Verdict::GoOn);
    assert_eq!(scaled(10, 10_001), after(100));
    let mut p = policy(bound(1, 1_000, 100), 10);
    p.on_end(NOW, &crash());
    p.on_end(NOW, &crash());
    let within_ms = 10_000;
    assert_eq!(
        p.past(),
        Some(Past::Ended {
            times: 2,
            within_ms
        })
    );
}

#[test]
fn an_entry_without_a_bound_has_the_default() {
    let mut p = policy(None, 1);
    let mut q = policy(Some(DEFAULT_BOUND), 1);
    let ends = [0, 1, 2, 3, 60_000, 60_001, 60_002].map(|ms| {
        let of = [&mut p, &mut q].map(|p| p.on_end(NOW + ms, &crash()));
        assert_eq!(of[0], of[1]);
        of[0]
    });
    let (stays, all) = (Verdict::GoOn, [100, 200, 400].map(after));
    assert_eq!(ends[..3], all);
    // The first two leave the window one by one, and the third by then is one
    // of the last three.
    assert_eq!(ends[3..5], [stays, stays]);
}

#[test]
fn each_entry_has_its_own_count() {
    let entries = (0..aspis_boot::ENTRIES).map(|i| entry(&format!("e{i}")));
    let mut p = Supervisor::new(&manifest_of(entries.collect()), 1);
    for round in 0..3 {
        for entry in 0..aspis_boot::ENTRIES {
            let run = Run { entry, run: 1 };
            let verdict = p.on_end(NOW, &End { run, ..crash() });
            assert_eq!(verdict, after(100 << round));
        }
    }
}
