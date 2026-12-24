// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The watchdog's driver, as the plan drives it (ADR 0082, rule 7): a node
//! that is well is never reset, one that is stuck gets no more pets, and a
//! boot that may not restart the node has the watchdog disarmed.
//! `tests/simulation.rs` has random boots.

mod common;

use aspis_boot::cells::{Mark, Want};
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use common::boot::*;
use common::*;

/// Production's timeout. The hardware resets the node after two of them.
const TIMEOUT: u64 = 60_000;
const DOG: usize = 0;

/// The watchdog's driver, with production's times.
fn driver() -> Entry<'static> {
    let mut e = critical(after("dog", &[]));
    e.serves = seq(vec![served("main", 100)]);
    e.ready_within_ms = 20_000;
    e.on_late = OnLate::GoOn;
    e
}

fn boot(others: Vec<Entry<'static>>) -> Boot {
    scaled(others, 1)
}

fn scaled(others: Vec<Entry<'static>>, scale: u32) -> Boot {
    let entries = [driver()].into_iter().chain(others);
    let mut m = manifest_of(entries.collect());
    m.watchdog = Some(Watchdog {
        by: s("dog"),
        timeout_ms: TIMEOUT as u32,
    });
    Boot::scaled(m, scale)
}

fn asks_dog(s: &Step) -> bool {
    matches!(s, Step::Arm { .. } | Step::Pet { .. } | Step::Disarm { .. })
}

/// The watchdog's steps since the last call: `a`, `p` and `d`.
fn dog_took(b: &mut Boot) -> String {
    let name = |s: Step| match s {
        Step::Arm { .. } => Some('a'),
        Step::Pet { .. } => Some('p'),
        Step::Disarm { .. } => Some('d'),
        _ => None,
    };
    b.took().into_iter().filter_map(name).collect()
}

fn said(b: &mut Boot, what: &str) -> usize {
    b.lines().iter().filter(|l| l.contains(what)).count()
}

/// How each run of the driver is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ill {
    Well,
    /// It answers for so long, and then never.
    HangsAfter(u64),
    /// It answers for so long, and then faults.
    EndsAfter(u64),
    /// Each of its answers takes so long.
    Slow(u64),
}

/// Runs the boot for `ms`, with every process ready `ready_ms` after it began,
/// steps that take `step_ms`, and the driver's runs as `ills` says, the rest
/// well. Returns the longest time between two calls that fed the watchdog.
fn live(b: &mut Boot, ms: u64, ready_ms: u64, step_ms: u64, ills: &[Ill]) -> u64 {
    live_as(b, true, ms, ready_ms, step_ms, ills)
}

/// The same for a boot that may restart the node, or may not.
fn live_as(b: &mut Boot, may: bool, ms: u64, ready_ms: u64, step_ms: u64, ills: &[Ill]) -> u64 {
    b.plan.may_arm(may, b.now);
    let end = b.now + ms;
    let (mut fed, mut longest) = (None::<u64>, 0);
    let mut began = [None::<(u16, u64)>; 4];
    let mut up_at = 0;
    while b.now < end {
        for (i, began) in began.iter_mut().enumerate().take(b.m.entries.len()) {
            let v = b.plan.view(i).unwrap();
            if v.state != State::Running {
                continue;
            }
            let row = b.table.row(i).unwrap();
            let (_, at) = *began
                .take_if(|(run, _)| *run == v.run)
                .get_or_insert((v.run, b.now));
            *began = Some((v.run, at));
            if !v.up && b.now >= at + ready_ms {
                row.latch(v.run, Mark::Announced);
                row.latch(v.run, Mark::Offer(0));
                row.latch(v.run, Mark::Ready);
                up_at = if i == DOG { b.now } else { up_at };
            }
            let ill = ills.get(usize::from(v.run) - 1);
            if let Some(Ill::EndsAfter(after)) = ill
                && i == DOG
                && v.up
                && b.now >= up_at + after
            {
                row.end(v.run, FAULT);
            }
        }
        b.plan.read(b.now, &b.table);
        match b.plan.next(b.now) {
            Action::Step(step) => {
                if let Step::Issue(run) = step {
                    b.table.row(run.entry).unwrap().open(run.run);
                }
                b.steps.push(step);
                let mut outcome = well(&step);
                if asks_dog(&step) {
                    let run = usize::from(b.run_of("dog"));
                    let took = match ills.get(run - 1).copied().unwrap_or(Ill::Well) {
                        Ill::HangsAfter(after) if b.now >= up_at + after => 1_000,
                        Ill::Slow(ms) => ms,
                        _ => 0,
                    };
                    b.now += took;
                    if took >= 1_000 {
                        outcome = Outcome::NoAnswer;
                    } else {
                        longest = longest.max(fed.map_or(0, |at| b.now - at));
                        fed = Some(b.now);
                    }
                } else {
                    b.now += step_ms;
                }
                b.plan.done(b.now, outcome);
            }
            Action::Log(line) => b.log.push(line.text(&b.m).to_string()),
            Action::Wait { until } => {
                b.now = until.unwrap_or(end).clamp(b.now + 1, b.now + 250);
            }
        }
    }
    longest.max(fed.map_or(ms, |at| end - at))
}

/// Pets come every quarter of the timeout. Whatever happens to the driver, as
/// long as the node gets over it, no more than 75 s go by without one, and the
/// hardware takes 120 s.
#[test]
fn a_healthy_node_is_never_reset() {
    use Ill::*;
    let server = || go_on(after("server", &[]));
    let cases: &[(&[Ill], u64)] = &[
        (&[Well], 16_000),
        (&[Slow(900)], 17_000),
        (&[EndsAfter(40_000)], 40_000),
        // Its next pet comes 15 s after the last, and it is ended 15 s later.
        (&[HangsAfter(40_000)], 75_000),
        (&[HangsAfter(1), EndsAfter(1_000)], 75_000),
        (&[HangsAfter(0)], 75_000),
    ];
    for &(ills, most) in cases {
        for (ready_ms, step_ms) in [(0, 0), (5_000, 100), (19_000, 250)] {
            let mut b = boot(vec![server()]);
            let longest = live(&mut b, 600_000, ready_ms, step_ms, ills);
            println!("{ills:?}, ready after {ready_ms}, steps of {step_ms}: {longest}");
            assert!(
                longest <= most,
                "{ills:?} ready {ready_ms} step {step_ms}: {longest}"
            );
            assert_eq!(said(&mut b, "nothing more starts"), 0);
            assert!(b.state("server") == State::Running);
        }
    }
}

/// A driver that answers nobody in any run is past its bound some time, however
/// long it takes to get ready, and the node is to reboot. There are no pets
/// then: the hardware resets the node if nothing else does.
#[test]
fn a_driver_that_always_hangs_has_the_node_reboot() {
    for ready_ms in [0, 2_000, 5_000, 19_000, 60_000] {
        let mut b = boot(vec![]);
        live(&mut b, 900_000, ready_ms, 0, &[Ill::HangsAfter(0); 40]);
        let lines = b.lines();
        let halted = lines.iter().position(|l| l.contains("nothing more starts"));
        let halted = halted.unwrap_or_else(|| panic!("ready after {ready_ms}: {lines:?}"));
        assert!(lines[halted + 1..].iter().all(|l| !l.contains("armed")));
        assert_eq!(b.run_of("dog"), 4);
        let cause = b.plan.cause(&b.m).unwrap().to_string();
        let within = cause.starts_with("dog ended ") && cause.contains(" times in ");
        let row = cause == "dog stopped answering 4 times in a row";
        assert!(within || row, "{cause}");
        b.took();
        b.pass(300_000);
        assert_eq!(dog_took(&mut b), "");
    }
}

/// A boot that may not restart the node wants no more of the driver than to
/// have the watchdog off. So the node goes on without a driver that can't be
/// kept running, whatever is wrong with it.
#[test]
fn a_limited_boot_goes_on_without_a_driver_that_always_fails() {
    use Ill::*;
    const MAY: &str =
        "no run of dog said that the watchdog is off, so it may still reset this node";
    for (ill, says_so) in [
        (EndsAfter(0), true),
        (HangsAfter(0), true),
        (EndsAfter(9), false),
    ] {
        for ready_ms in [0, 5_000] {
            // `late` starts once the driver has had its last run.
            let mut b = boot(vec![
                go_on(after("server", &[])),
                on_request(after("late", &[])),
            ]);
            live_as(&mut b, false, 400_000, ready_ms, 0, &[ill; 40]);
            let lines = b.lines();
            let what = format!("{ill:?}, ready after {ready_ms}: {lines:?}");
            assert_eq!(b.run_of("dog"), 4, "{what}");
            let count = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
            assert_eq!(count(", and stays stopped"), 1, "{what}");
            assert_eq!(count("nothing more starts"), 0, "{what}");
            assert_eq!(count(MAY), usize::from(says_so), "{what}");
            assert!(b.plan.cause(&b.m).is_none());
            // What ends is started again, and what is asked for starts.
            b.fault("server");
            b.ask("late", Want::Start);
            b.pass(1_000);
            assert_eq!((b.run_of("server"), b.run_of("late")), (2, 1));
        }
    }
}

/// The same driver stops a node that may restart itself.
#[test]
fn a_boot_that_may_restart_the_node_needs_its_driver() {
    let mut b = boot(vec![go_on(after("server", &[]))]);
    live(&mut b, 400_000, 0, 0, &[Ill::EndsAfter(0); 40]);
    assert_eq!(said(&mut b, "dog is critical, and nothing more starts"), 1);
}

#[test]
fn a_run_is_armed_and_petted_and_the_next_one_armed_anew() {
    let mut b = boot(vec![]);
    b.plan.may_arm(true, 0);
    b.go();
    assert_eq!(dog_took(&mut b), "");
    b.ready("dog");
    let lines = b.lines();
    assert_eq!(
        lines[lines.len() - 3..],
        [
            "ready dog run 1",
            "the watchdog is armed for 60000 ms, by dog run 1",
            "boot complete: 1 entries",
        ]
    );
    b.pass(TIMEOUT / 4 - 1);
    assert_eq!(dog_took(&mut b), "a");
    b.pass(1);
    assert_eq!(dog_took(&mut b), "p");
    b.pass(TIMEOUT);
    assert_eq!(dog_took(&mut b), "pppp");
    b.fault("dog");
    b.pass(5_000);
    b.ready("dog");
    assert_eq!(dog_took(&mut b), "a");
    assert_eq!(said(&mut b, "armed for 60000 ms, by dog run 2"), 1);
}

#[test]
fn the_timeout_is_scaled_and_the_answers_time_too() {
    let mut b = scaled(vec![], 5);
    b.plan.may_arm(true, 0);
    b.go();
    b.ready("dog");
    let step = b.took().into_iter().find(asks_dog).unwrap();
    let expected = Step::Arm {
        run: r(DOG, 1),
        timeout_ms: 300_000,
        within_ms: 5_000,
    };
    assert_eq!(step, expected);
}

/// The boot before may have left it armed.
#[test]
fn a_boot_that_may_not_restart_the_node_disarms_it() {
    let mut b = boot(vec![]);
    b.go();
    b.ready("dog");
    b.pass(10 * TIMEOUT);
    assert_eq!(dog_took(&mut b), "d");
    assert_eq!(said(&mut b, "the watchdog is off, by dog run 1"), 1);
    // Each run of the driver does it.
    b.fault("dog");
    b.pass(5_000);
    b.ready("dog");
    assert_eq!(dog_took(&mut b), "d");
    // Once it may restart it, it is armed, and disarmed when it may not.
    b.plan.may_arm(true, b.now);
    b.go();
    b.plan.may_arm(true, b.now);
    b.go();
    assert_eq!(dog_took(&mut b), "a");
    b.plan.may_arm(false, b.now);
    b.go();
    assert_eq!(dog_took(&mut b), "d");
}

#[test]
fn a_driver_that_refuses_is_believed() {
    // To arm it: the node goes on without, and it is off.
    let mut b = boot(vec![]);
    b.answer = Box::new(|s| match s {
        Step::Arm { .. } => Outcome::Refused(3),
        _ => well(s),
    });
    b.plan.may_arm(true, 0);
    b.go();
    b.ready("dog");
    b.pass(5 * TIMEOUT);
    assert_eq!(dog_took(&mut b), "ad");
    assert_eq!(
        said(&mut b, "refuses 60000 ms with error 3, so the node goes on"),
        1
    );
    // To pet it, since it isn't armed: it is armed again.
    let mut b = boot(vec![]);
    let mut pets = 0;
    b.answer = Box::new(move |s| {
        pets += u32::from(matches!(s, Step::Pet { .. }));
        match s {
            Step::Pet { .. } if pets == 2 => Outcome::Refused(1),
            _ => well(s),
        }
    });
    b.plan.may_arm(true, 0);
    b.go();
    b.ready("dog");
    b.pass(TIMEOUT);
    assert_eq!(dog_took(&mut b), "appapp");
    assert_eq!(said(&mut b, "wasn't armed any more, says dog run 1"), 1);
}

/// A critical entry whose end takes a minute gets the node none.
#[test]
fn a_stuck_node_gets_no_more_pets() {
    let mut b = boot(vec![critical(go_on(after("server", &[])))]);
    b.plan.may_arm(true, 0);
    b.go();
    b.ready("dog");
    b.ready("server");
    b.took();
    b.pass(1_000);
    b.took();
    // Each step of its end takes 20 s: the process, its job, and so on.
    let row = b.table.row(1).unwrap();
    row.end(1, FAULT);
    let began = b.now;
    let (mut pets, mut done) = (0, 0);
    loop {
        b.plan.read(b.now, &b.table);
        let stuck = b.plan.stuck(b.now);
        match b.plan.next(b.now) {
            Action::Step(step) if asks_dog(&step) => {
                assert_eq!(stuck, None);
                pets += 1;
                b.plan.done(b.now, Outcome::Done);
            }
            Action::Step(step) => {
                let late = b.now - began >= STUCK_END_MS;
                assert_eq!(stuck, late.then_some((1, Stuck::Ending)), "{step:?}");
                b.now += 20_000;
                b.plan.done(b.now, well(&step));
                done += 1;
                if matches!(step, Step::EndJob(_)) {
                    break;
                }
            }
            Action::Log(line) => b.log.push(line.text(&b.m).to_string()),
            Action::Wait { .. } => panic!("it waits while an end goes on"),
        }
    }
    assert!(done > 3 && pets == 2, "{pets} pets in {done} steps");
    let line = "the end of server takes too long, so the watchdog gets no more pets";
    assert_eq!(said(&mut b, line), 1);
    // It is over it in the end.
    b.pass(TIMEOUT);
    assert!(dog_took(&mut b).starts_with("ppp"));
}

/// The boot thread has so much to do that it never comes to ask a critical
/// server whether it still answers.
#[test]
fn a_boot_thread_that_never_asks_is_stuck() {
    let mut e = critical(go_on(after("server", &[])));
    e.serves = seq(vec![served("life", 100)]);
    e.lifecycle = true;
    e.liveness_ms = Some(4_000);
    e.stop_within_ms = 200;
    let mut b = boot(vec![e]);
    b.plan.may_arm(true, 0);
    b.go();
    b.ready("dog");
    b.ready("server");
    // Its asks are due from a second after that.
    b.now += 1_000 + STUCK_ASK_MS;
    b.plan.read(b.now, &b.table);
    assert_eq!(b.plan.stuck(b.now), None);
    b.now += 1;
    assert_eq!(b.plan.stuck(b.now), Some((1, Stuck::Unasked)));
    b.took();
    b.lines();
    b.go();
    let line = "the question whether server still answers waits too long";
    assert_eq!(said(&mut b, line), 1);
    // Then it asks, and all is well.
    let steps = b.took();
    assert!(matches!(steps[0], Step::Alive { .. }), "{steps:?}");
    assert!(matches!(steps[1], Step::Pet { .. }), "{steps:?}");
}

/// An entry that isn't critical is no reason, whatever its end takes.
#[test]
fn the_end_of_another_entry_may_take_its_time() {
    let mut b = boot(vec![go_on(after("server", &[]))]);
    b.plan.may_arm(true, 0);
    b.go();
    b.ready("dog");
    b.ready("server");
    b.table.row(1).unwrap().end(1, FAULT);
    b.plan.read(b.now, &b.table);
    b.now += 10 * STUCK_END_MS;
    assert_eq!(b.plan.stuck(b.now), None);
    b.took();
    b.go();
    assert_eq!(dog_took(&mut b), "p");
}

#[test]
fn a_machine_without_a_watchdog_is_told_once() {
    let boot = |armed: bool| {
        let mut b = boot(vec![go_on(after("server", &[]))]);
        let mut entries: Vec<_> = b.m.entries.iter().collect();
        entries[DOG].start = Start::OnRequest;
        b.m.entries = seq(entries);
        let mut b = Boot {
            answer: Box::new(well),
            ..Boot::scaled(b.m, 1)
        };
        b.plan.may_arm(armed, 0);
        b.go();
        b.ready("server");
        b
    };
    for may in [false, true] {
        let mut b = boot(may);
        b.pass(NO_WATCHDOG_MS - 1);
        assert_eq!(said(&mut b, "no watchdog"), 0);
        b.pass(10 * TIMEOUT);
        assert_eq!(said(&mut b, "this machine has no watchdog"), 1);
        assert_eq!(dog_took(&mut b), "");
    }
    // The device manager asks for its driver after the boot is complete.
    let mut b = boot(true);
    b.pass(NO_WATCHDOG_MS - 1);
    b.ask("dog", Want::Start);
    b.pass(TIMEOUT);
    assert_eq!(said(&mut b, "no watchdog"), 0);
}
