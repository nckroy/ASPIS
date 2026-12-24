// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether a server still answers: whom the plan asks, when, and whom it
//! ends for it (ADR 0082, rule 7). A model of a server takes its turns, and
//! the clock goes on while the boot thread asks.

mod common;

use aspis_boot::badge::Run;
use aspis_boot::cells::Mark;
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::settled::{SETTLES_MS, Settling};
use common::boot::*;
use common::*;

/// The `liveness_ms` of these tests' servers, the least there is.
const LIVENESS: u64 = 4_000;

/// An entry that is asked whether it still answers.
fn asked(mut e: Entry<'static>) -> Entry<'static> {
    e.serves = seq(vec![served("life", 100)]);
    e.lifecycle = true;
    e.liveness_ms = Some(LIVENESS as u32);
    e.stop_within_ms = 200;
    e
}

/// SplitMix64, which takes any seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Below `n`.
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// How an ask at a time goes: its outcome, and how long it takes.
type Answers<'a> = &'a mut dyn FnMut(u64, Run, u64) -> (Outcome, u64);

/// It takes no time to answer.
fn at_once(_: u64, _: Run, _: u64) -> (Outcome, u64) {
    (Outcome::Done, 0)
}

/// Runs the boot until `end`, or until it settles, as the root server does.
/// Each process that starts is ready at once, but for the entry `hangs`.
/// `held` says how long the boot thread is held up after each step.
/// Returns when it settled.
fn drive(
    b: &mut Boot,
    end: u64,
    hangs: Option<usize>,
    answers: Answers<'_>,
    held: &mut dyn FnMut(&Step) -> u64,
) -> Option<u64> {
    let mut settling = Settling::new(&b.m, 1, b.now);
    for _ in 0..100_000 {
        if b.now >= end {
            return None;
        }
        for i in 0..b.m.entries.len() {
            let view = b.plan.view(i).unwrap();
            if view.state == State::Running && !view.up && hangs != Some(i) {
                let row = b.table.row(i).unwrap();
                row.latch(view.run, Mark::Announced);
                row.latch(view.run, Mark::Offer(0));
                row.latch(view.run, Mark::Ready);
            }
        }
        b.plan.read(b.now, &b.table);
        match b.plan.next(b.now) {
            Action::Step(step) => {
                let outcome = if let Step::Alive { run, within_ms } = step {
                    let (outcome, took) = answers(b.now, run, within_ms);
                    assert!(took <= within_ms, "it outlasts its deadline");
                    b.now += took;
                    outcome
                } else {
                    (b.answer)(&step)
                };
                if let Step::Issue(run) = step {
                    b.table.row(run.entry).unwrap().open(run.run);
                }
                b.steps.push(step);
                b.plan.done(b.now, outcome);
                b.now += held(&step);
            }
            Action::Log(line) => {
                settling.line(b.now, &line);
                b.log.push(format!("{} {}", b.now, line.text(&b.m)));
            }
            Action::Wait { until } => {
                settling.tries(b.plan.tries_since());
                if settling.settles(b.now) {
                    return Some(b.now);
                }
                let at = until.into_iter().chain(settling.at()).min();
                let Some(at) = at else {
                    b.now = end;
                    return None;
                };
                assert!(at > b.now, "a wait that is over already: {:?}", b.log);
                b.now = at;
            }
        }
    }
    panic!("it never comes to rest: {:?}", b.log);
}

fn never_held(_: &Step) -> u64 {
    0
}

/// When the log first says so, after the time `from`.
fn said(b: &Boot, what: &str, from: u64) -> Option<u64> {
    b.log.iter().find_map(|l| {
        let (at, text) = l.split_once(' ')?;
        let at = at.parse().ok()?;
        (at >= from && text.contains(what)).then_some(at)
    })
}

const NO_ANSWER: &str = "no answer from a run 1 in time, ending it";

/// It answers until the time `until`, and not from then on.
fn stops_at(until: u64) -> impl FnMut(u64, Run, u64) -> (Outcome, u64) {
    move |now, run, within| {
        if now < until || run.run > 1 {
            (Outcome::Done, 0)
        } else {
            (Outcome::NoAnswer, within)
        }
    }
}

#[test]
fn a_server_is_asked_four_times_in_its_time() {
    let mut b = Boot::new(vec![asked(after("a", &[])), after("b", &["a"])]);
    let mut at = Vec::new();
    drive(
        &mut b,
        10_500,
        None,
        &mut |now, run, within| {
            assert_eq!((run, within), (r(0, 1), ASK_MS));
            at.push(now);
            (Outcome::Done, 7)
        },
        &mut never_held,
    );
    // The first ask is a quarter of its time after it is ready.
    let want: Vec<u64> = (1..=10).map(|n| n * LIVENESS / 4).collect();
    assert_eq!(at, want);
    // One line about it: no later answer took longer.
    let lines = b.log.iter().filter(|l| l.contains("answered after"));
    assert_eq!(
        lines.collect::<Vec<_>>(),
        ["1007 a run 1 answered after 7 ms, its longest yet"]
    );
}

#[test]
fn one_that_stops_is_ended_and_runs_again() {
    for stops in (1_000..3_000).step_by(37) {
        let mut b = Boot::new(vec![asked(after("a", &[]))]);
        let mut answers = stops_at(stops);
        drive(&mut b, 60_000, None, &mut answers, &mut never_held);
        let at = said(&b, NO_ANSWER, stops).expect("it is ended");
        assert!(
            at >= stops + LIVENESS - ASK_MS,
            "{at}: too soon after {stops}"
        );
        assert!(
            at <= stops + LIVENESS + 6_000,
            "{at}: too late after {stops}"
        );
        assert!(said(&b, "ended a run 1: it didn't answer in time", at).is_some());
        assert_eq!(b.run_of("a"), 2);
        assert!(b.plan.view(0).unwrap().up);
    }
}

/// Its end counts, as that of any run that was up.
#[test]
fn one_that_stops_in_each_run_stays_stopped() {
    let mut b = Boot::new(vec![asked(after("a", &[]))]);
    let mut never = |_, _, within| (Outcome::NoAnswer, within);
    drive(&mut b, 200_000, None, &mut never, &mut never_held);
    assert!(said(&b, "a ended 4 times in 60 s, and stays stopped", 0).is_some());
    assert_eq!(b.run_of("a"), 4);
}

/// A critical server that hangs in each of its runs has the node reboot, with
/// production's limits too, whose ends lie too far apart for the window. The
/// boot doesn't settle before that.
#[test]
fn one_that_always_hangs_has_the_node_reboot_whatever_its_limit() {
    for liveness in [LIVENESS, 10_000, 20_000, 40_000, 100_000, 600_000] {
        for (h, most) in [(None, 1), (Some(HOLDS[0]), SILENT_TIMES)] {
            let mut e = critical(asked(after("a", &[])));
            e.liveness_ms = Some(liveness as u32);
            let mut b = Boot::new(vec![e]);
            let mut never = |_, _, within| (Outcome::NoAnswer, within);
            let mut held = again_and_again(h.unwrap_or(Holds { long: 0, after: 1 }));
            let end = 100 * liveness;
            let settled = drive(&mut b, end, None, &mut never, &mut held);
            let what = format!("{liveness}, {h:?}: {:?}", b.log);
            let at = said(&b, "boot stopped: a is critical", 0).expect(&what);
            assert!(at <= 4 * (most + 2) * liveness, "{what}");
            assert_eq!((settled, b.run_of("a")), (None, 4), "{what}");
        }
    }
}

/// It answers for a while in each run, and then hangs.
#[test]
fn a_run_that_worked_for_a_while_ends_the_row_of_those_that_hang() {
    const LIMIT: u64 = 20_000;
    // As long as the default bound's window, or not quite.
    for (works, halts) in [(10_000, true), (50_000, true), (66_000, false)] {
        let mut e = critical(asked(after("a", &[])));
        e.liveness_ms = Some(LIMIT as u32);
        let mut b = Boot::new(vec![e]);
        let (mut run_of, mut since) = (0, 0);
        let mut answers = |now, run: Run, within| {
            if run.run != run_of {
                (run_of, since) = (run.run, now);
            }
            match now < since + works {
                true => (Outcome::Done, 0),
                false => (Outcome::NoAnswer, within),
            }
        };
        drive(&mut b, 3_600_000, None, &mut answers, &mut never_held);
        let halted = said(
            &b,
            "a stopped answering 4 times in a row, and is critical",
            0,
        );
        assert_eq!(halted.is_some(), halts, "works for {works}: {:?}", b.log);
        assert_eq!(b.run_of("a") == 4, halts);
    }
}

/// An ask that fails at once is one that went unanswered, and the next one
/// doesn't follow at once.
#[test]
fn a_session_that_is_closed_is_no_answer() {
    let mut b = Boot::new(vec![asked(after("a", &[]))]);
    let mut asks = 0;
    let mut closed = |_, run: Run, _| {
        asks += u64::from(run.run == 1);
        match run.run {
            1 => (Outcome::Failed(5), 0),
            _ => (Outcome::Done, 0),
        }
    };
    drive(&mut b, 20_000, None, &mut closed, &mut never_held);
    assert_eq!(asks, 1 + LIVENESS / ASK_MS);
    assert_eq!(said(&b, NO_ANSWER, 0), Some(LIVENESS / 4 + LIVENESS));
}

/// A server whose turns are under half of its time answers in it, whenever it
/// is asked and however long the boot thread is held up in between.
#[test]
fn turns_under_half_of_the_limit_are_never_ended() {
    let mut missed = 0;
    for seed in 0..2_000 {
        let mut rng = Rng(seed);
        let mut b = Boot::new(vec![asked(after("a", &[])), asked(after("b", &["a"]))]);
        // When the turn under way of each ends.
        let mut turns = [0_u64; 2];
        let longest = 1 + rng.below(LIVENESS / 2 - 1);
        let mut servers = Rng(rng.next());
        let mut answers = |now: u64, run: Run, within: u64| {
            let turn = &mut turns[run.entry];
            while *turn <= now {
                *turn += 1 + servers.below(longest);
            }
            if *turn - now <= within {
                // It looks for calls between two turns.
                let took = *turn - now;
                *turn += 1 + servers.below(longest);
                return (Outcome::Done, took);
            }
            missed += 1;
            (Outcome::NoAnswer, within)
        };
        let mut held = |_: &Step| match rng.below(3) {
            0 => rng.below(20_000),
            1 => rng.below(20),
            _ => 0,
        };
        drive(&mut b, 300_000, None, &mut answers, &mut held);
        assert_eq!(said(&b, "ending it", 0), None, "seed {seed}: {:?}", b.log);
        assert_eq!((b.run_of("a"), b.run_of("b")), (1, 1));
    }
    // Else the test shows nothing.
    assert!(missed > 1_000, "only {missed} asks went unanswered");
}

/// What holds the boot thread up again and again: for how long, and how long
/// after it the next time.
#[derive(Clone, Copy, Debug)]
struct Holds {
    long: u64,
    after: u64,
}

/// A service that gives no random bits holds it for 2 s, and is asked again
/// 5 s later, for good. A server that crashes within its bound takes a few
/// hundred ms at each start.
const HOLDS: [Holds; 4] = [
    Holds {
        long: 2_000,
        after: 5_000,
    },
    Holds {
        long: 300,
        after: 20_700,
    },
    Holds {
        long: 300,
        after: 2_000,
    },
    // One ask between two of them.
    Holds {
        long: 4_000,
        after: 1,
    },
];

/// After each step, the hold that is due by then. The asks are the only steps.
fn again_and_again(h: Holds) -> impl FnMut(&Step) -> u64 {
    let mut clock = 0;
    move |step| match step {
        Step::Alive { .. } => {
            clock += ASK_MS;
            if clock < h.after {
                return 0;
            }
            clock = 0;
            h.long
        }
        _ => 0,
    }
}

/// How long a server that hangs is there at the most: it is asked for so many
/// times its limit, and the holds come on top.
fn longest(liveness: u64, h: Holds) -> u64 {
    let asked = liveness * SILENT_TIMES + ASK_MS;
    let holds = asked.div_ceil(h.after.max(ASK_MS)) + 1;
    // An ask after the last answer, and the last one.
    asked + holds * h.long + liveness / 4 + 2 * ASK_MS
}

/// A server that hangs is ended, however often the boot thread is held up.
#[test]
fn one_that_hangs_is_ended_between_the_holds() {
    for h in HOLDS {
        for liveness in [4_000, 6_000, 20_000, 40_000, 100_000] {
            let mut e = critical(asked(after("a", &[])));
            e.liveness_ms = Some(liveness);
            let liveness = u64::from(liveness);
            let mut b = Boot::new(vec![e]);
            let stops = liveness;
            let mut answers = stops_at(stops);
            let end = stops + longest(liveness, h) + 1;
            drive(&mut b, end, None, &mut answers, &mut again_and_again(h));
            let at = said(&b, NO_ANSWER, stops);
            let at = at.unwrap_or_else(|| panic!("{h:?}, {liveness}: never ended"));
            assert!(at >= stops + liveness - ASK_MS, "{h:?}, {liveness}: {at}");
        }
    }
}

/// The same with a real one: another server crashes every 25 s or more, never
/// too often, and each of its starts takes 300 ms.
#[test]
fn one_that_hangs_is_ended_beside_a_slow_crash_loop() {
    for every in [25_000, 90_000, 110_000] {
        let mut a = critical(asked(after("a", &[])));
        a.liveness_ms = Some(100_000);
        let mut b = Boot::new(vec![a, after("b", &[])]);
        let mut answers = stops_at(10_000);
        let mut held = |step: &Step| match step {
            Step::Spawn { .. } => 300,
            _ => 0,
        };
        while b.now < 10_000 + 450_000 && said(&b, NO_ANSWER, 0).is_none() {
            let end = b.now + every;
            drive(&mut b, end, None, &mut answers, &mut held);
            let row = b.table.row(1).unwrap();
            row.end(b.run_of("b"), FAULT);
        }
        let at = said(&b, NO_ANSWER, 0);
        assert!(at.is_some(), "every {every}: {:?}", b.log);
        assert!(b.run_of("b") > 1 && !b.log.iter().any(|l| l.contains("b ended")));
    }
}

/// And one that works isn't, with turns under half of its limit, in ten
/// minutes in which something holds the boot thread up all the time.
#[test]
fn turns_under_half_of_the_limit_outlast_the_holds() {
    let mut missed = 0;
    for seed in 0..400 {
        let mut rng = Rng(seed);
        let liveness = [4_000, 20_000, 100_000][rng.below(3) as usize];
        // The last one leaves an ask alone between two holds. Then chance
        // decides, and no rule could tell the two apart for sure.
        let h = HOLDS[rng.below(3) as usize];
        let mut e = asked(after("a", &[]));
        e.liveness_ms = Some(liveness);
        let mut b = Boot::new(vec![e]);
        let mut turn = 0;
        let longest = u64::from(liveness) / 2 - 1;
        let mut answers = |now: u64, _: Run, within: u64| {
            while turn <= now {
                // Long ones, for the most part.
                turn += 1 + longest / 2 + rng.below(longest / 2);
            }
            if turn - now <= within {
                return (Outcome::Done, turn - now);
            }
            missed += 1;
            (Outcome::NoAnswer, within)
        };
        drive(&mut b, 600_000, None, &mut answers, &mut again_and_again(h));
        assert_eq!(said(&b, "ending it", 0), None, "seed {seed}: {:?}", b.log);
        assert_eq!(b.run_of("a"), 1);
    }
    assert!(missed > 1_000, "only {missed} asks went unanswered");
}

/// The boot thread was held up after an ask that failed. That time counts for
/// nobody.
#[test]
fn a_boot_thread_that_was_held_up_blames_nobody() {
    let mut b = Boot::new(vec![asked(after("a", &[]))]);
    let mut asks = 0;
    // Its turn of 1.9 s begins just before each ask but the last.
    let mut answers = |_, _, within| {
        asks += 1;
        if asks < 9 {
            (Outcome::NoAnswer, within)
        } else {
            (Outcome::Done, 900)
        }
    };
    let mut steps = 0;
    let mut held = |_: &Step| {
        steps += 1;
        if steps > 8 { 5_000 } else { 0 }
    };
    drive(&mut b, 100_000, None, &mut answers, &mut held);
    assert_eq!(said(&b, "ending it", 0), None, "{:?}", b.log);
}

/// Several that hang are each ended, one after the other.
#[test]
fn servers_that_hang_together_are_all_ended() {
    let names = ["a", "b", "c", "d", "e"];
    let mut b = Boot::new(names.iter().map(|n| asked(after(n, &[]))).collect());
    let mut answers = stops_at(3_000);
    drive(&mut b, 40_000, None, &mut answers, &mut never_held);
    for n in names {
        let at = said(&b, &format!("no answer from {n} run 1"), 0).expect("it is ended");
        assert!(at <= 4_000 + 5 * LIVENESS, "{n} at {at}");
        assert_eq!(b.run_of(n), 2);
    }
}

/// A slow machine has as many times as long.
#[test]
fn the_deadline_scale_counts() {
    let mut b = Boot::scaled(manifest_of(vec![asked(after("a", &[]))]), 3);
    let mut asks = 0;
    let mut answers = |_, run: Run, within| {
        assert_eq!(within, 3 * ASK_MS);
        asks += u64::from(run.run == 1);
        match run.run {
            1 => (Outcome::NoAnswer, within),
            _ => (Outcome::Done, 0),
        }
    };
    drive(&mut b, 60_000, None, &mut answers, &mut never_held);
    assert_eq!(said(&b, NO_ANSWER, 0), Some(3 * (LIVENESS / 4 + LIVENESS)));
}

/// The two kinds of a boot that is held for good.
fn held_boots() -> [(&'static str, Vec<Entry<'static>>); 2] {
    [
        // Nobody asks for the driver.
        (
            "never requested",
            vec![
                asked(critical(after("a", &[]))),
                on_request(after("driver", &[])),
                after("disk", &["driver"]),
            ],
        ),
        // Its maker is there, and never meets the condition.
        ("the condition open: not met", {
            let mut waits = after("client", &[]);
            waits.waits = seq(vec![Wait::Condition(s("open"))]);
            vec![asked(critical(after("a", &[]))), after("gate", &[]), waits]
        }),
    ]
}

/// The manifest of a held boot: the condition is the second entry's.
fn held_boot(entries: Vec<Entry<'static>>) -> Boot {
    let mut m = manifest_of(entries);
    if m.entries.iter().any(|e| &*e.name == "gate") {
        m.conditions = seq(vec![Condition {
            name: s("open"),
            entry: s("gate"),
            detail: 1,
            within_ms: 10_000,
        }]);
    }
    Boot::scaled(m, 1)
}

#[test]
fn a_held_boot_asks_all_the_same() {
    for (why, entries) in held_boots() {
        let mut b = held_boot(entries);
        let stops = 100_000;
        let mut answers = stops_at(stops);
        drive(&mut b, 200_000, None, &mut answers, &mut never_held);
        assert!(said(&b, why, 0).is_some_and(|at| at < stops), "{:?}", b.log);
        assert_eq!(said(&b, "boot complete", 0), None);
        let at = said(&b, NO_ANSWER, stops).expect("it is ended");
        assert!(at <= stops + LIVENESS + 6_000, "{at}");
        // It is critical, and the first end of it: it runs again.
        assert_eq!(b.run_of("a"), 2, "{:?}", b.log);
        assert_eq!(said(&b, "boot stopped", 0), None);
    }
}

/// The asks don't keep it from settling, and no answer is news.
#[test]
fn a_held_boot_settles_while_its_servers_answer() {
    for (why, entries) in held_boots() {
        let mut b = held_boot(entries);
        let mut asks = 0;
        let mut answers = |_, _, _| {
            asks += 1;
            // Longer and longer.
            (Outcome::Done, asks)
        };
        let at = drive(&mut b, 1_000_000, None, &mut answers, &mut never_held);
        let at = at.expect("it settles");
        assert!(
            (SETTLES_MS..SETTLES_MS + 2_000).contains(&at),
            "{why}: {at}"
        );
        assert!(asks >= SETTLES_MS / (LIVENESS / 4) - 1, "{asks}");
    }
}

/// A critical entry that hangs in each of its starts holds the boot too. That
/// one doesn't settle: it ends in a reboot.
#[test]
fn a_held_boot_whose_starts_hang_never_settles() {
    let mut b = Boot::new(vec![
        asked(after("a", &[])),
        critical(after("slow", &["a"])),
    ]);
    let settled = drive(&mut b, 2_000_000, Some(1), &mut at_once, &mut never_held);
    assert_eq!(settled, None);
    assert!(said(&b, "boot stopped: slow is critical", 0).is_some());
    // Its servers are asked for as long as they run.
    let halted = said(&b, "boot stopped", 0).unwrap();
    let asks = b.steps.iter().filter(|s| matches!(s, Step::Alive { .. }));
    assert!(asks.count() as u64 > 2 * halted / LIVENESS);
}

/// Once a reboot has halted the boot, one that stops is ended, and isn't
/// started again.
#[test]
fn after_a_halt_a_server_is_still_watched() {
    let mut b = Boot::new(vec![asked(after("a", &[])), reboots(after("b", &["a"]))]);
    drive(&mut b, 10_000, None, &mut at_once, &mut never_held);
    b.fault("b");
    let mut answers = stops_at(20_000);
    drive(&mut b, 60_000, None, &mut answers, &mut never_held);
    assert!(said(&b, NO_ANSWER, 20_000).is_some());
    assert_eq!(b.run_of("a"), 1);
    assert_eq!(b.state("a"), State::Stopped(How::Unanswering));
}

/// It has 1 s to answer, and more than half of its `liveness_ms` in all is
/// worth a warning.
#[test]
fn a_slow_answer_is_a_warning() {
    let run = r(0, 1);
    let line = |slow| Line::Answered {
        run,
        after_ms: 2_100,
        slow,
    };
    assert_eq!(
        (line(true).level(), line(false).level()),
        (Level::Warning, Level::Info)
    );
    let mut b = Boot::new(vec![asked(after("a", &[]))]);
    let mut asks = 0;
    let mut answers = |_, _, within| {
        asks += 1;
        match asks {
            1 | 2 => (Outcome::NoAnswer, within),
            3 => (Outcome::Done, 100),
            _ => (Outcome::Done, 1),
        }
    };
    drive(&mut b, 30_000, None, &mut answers, &mut never_held);
    let what = "a run 1 answered after 2100 ms, more than half of what it has";
    assert!(said(&b, what, 0).is_some(), "{:?}", b.log);
    assert_eq!(said(&b, "ending it", 0), None);
}
