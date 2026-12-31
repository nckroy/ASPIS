// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! When a node works (ADR 0111, rule 7), beside a plan that runs.

mod common;

use aspis_boot::badge::Run;
use aspis_boot::cells::Mark;
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::works::*;
use common::boot::*;
use common::*;

/// A question comes every 25 s, as storage's does.
const LIVENESS: u32 = 100_000;

fn asked(mut e: Entry<'static>) -> Entry<'static> {
    e.serves = seq(vec![served("life", 100)]);
    e.lifecycle = true;
    e.liveness_ms = Some(LIVENESS);
    e.stop_within_ms = 200;
    e
}

/// An entry that hears of it.
fn hears(mut e: Entry<'static>) -> Entry<'static> {
    e.routes = seq(vec![route("works", Resource::NodeWorks)]);
    e
}

fn usual() -> Vec<Entry<'static>> {
    vec![
        critical(asked(after("a", &[]))),
        after("b", &["a"]),
        hears(after("update", &["b"])),
    ]
}

/// When something happens, and what it does.
type Event<'a> = (u64, &'a dyn Fn(&mut Boot));

/// Runs the boot as the root server does, until the node works or `end`. Every
/// process that starts is ready at once, but for the entry `silent`, which never is.
/// `event` may do something to the plan at a time, once.
/// Returns when it was complete, and when the node worked.
fn drive(
    b: &mut Boot,
    end: u64,
    silent: Option<usize>,
    answers: &mut dyn FnMut(u64) -> Outcome,
    event: Option<Event<'_>>,
) -> (Option<u64>, Option<u64>) {
    let mut works = Works::new(&b.m, 1).expect("somebody hears of it");
    let (mut complete, mut event) = (None, event);
    for _ in 0..100_000 {
        if b.now >= end {
            break;
        }
        if let Some((at, what)) = event
            && b.now >= at
        {
            what(b);
            event = None;
        }
        for i in 0..b.m.entries.len() {
            let view = b.plan.view(i).unwrap();
            if view.state == State::Running && !view.up && silent != Some(i) {
                let row = b.table.row(i).unwrap();
                for mark in [Mark::Announced, Mark::Offer(0), Mark::Ready] {
                    row.latch(view.run, mark);
                }
            }
        }
        b.plan.read(b.now, &b.table);
        match b.plan.next(b.now) {
            Action::Step(step) => {
                let outcome = match step {
                    Step::Alive { within_ms, .. } => {
                        let outcome = answers(b.now);
                        if outcome != Outcome::Done {
                            b.now += within_ms;
                        }
                        outcome
                    }
                    _ => (b.answer)(&step),
                };
                if let Step::Issue(run) = step {
                    b.table.row(run.entry).unwrap().open(run.run);
                }
                b.plan.done(b.now, outcome);
            }
            Action::Log(line) => {
                works.line(b.now, &b.m, &line);
                if let Line::Complete { .. } = line {
                    complete = Some(b.now);
                }
                b.log.push(format!("{} {}", b.now, line.text(&b.m)));
            }
            Action::Wait { until } => {
                if works.works(b.now, &b.plan) {
                    return (complete, Some(b.now));
                }
                let next = [until, works.at(b.now), event.map(|(at, _)| at), Some(end)];
                b.now = next.into_iter().flatten().min().unwrap().max(b.now + 1);
            }
        }
    }
    (complete, None)
}

fn at_once(_: u64) -> Outcome {
    Outcome::Done
}

#[test]
fn a_node_works_after_half_a_minute() {
    let mut b = Boot::new(usual());
    let (complete, at) = drive(&mut b, 600_000, None, &mut at_once, None);
    let complete = complete.expect("it is complete");
    assert_eq!(at, Some(complete + WORKS_MS), "{:?}", b.log);
}

/// One that is asked more seldom than that is waited for: an answer from before the
/// start was complete says nothing.
#[test]
fn an_answer_has_to_come_after_it() {
    let mut e = usual();
    e[0].liveness_ms = Some(2 * LIVENESS);
    let mut b = Boot::new(e);
    let (complete, at) = drive(&mut b, 600_000, None, &mut at_once, None);
    assert!(complete.is_some_and(|at| at < 1_000));
    let at = at.expect("it works") / 1_000;
    assert_eq!(at, u64::from(2 * LIVENESS) / 4_000);
}

/// Nobody hears of it in a table that doesn't give it out.
#[test]
fn a_table_without_it_has_no_rule() {
    let rule = |e| Works::new(&manifest_of(e), 1).is_some();
    assert!(rule(usual()));
    assert!(!rule(vec![
        critical(asked(after("a", &[]))),
        after("b", &["a"])
    ]));
}

/// Until each critical server has answered after the start was complete, and it may
/// answer late.
#[test]
fn a_node_that_does_not_answer_does_not_work() {
    let until = 60_000;
    let mut late = |now| match now < until {
        true => Outcome::NoAnswer,
        false => Outcome::Done,
    };
    let mut b = Boot::new(usual());
    let (complete, at) = drive(&mut b, 600_000, None, &mut late, None);
    let at = at.expect("it works in the end");
    assert!(complete.unwrap() + WORKS_MS < until && at >= until, "{at}");
    assert!(at < until + 2_000, "{at}");
}

/// The start may be complete without an entry that is late. The node doesn't work
/// before that is ready, if it is critical.
#[test]
fn a_late_entry_that_matters() {
    for matters in [false, true] {
        let mut e = usual();
        e[1] = go_on(e[1].clone());
        (e[1].critical, e[1].ready_within_ms) = (matters, 20_000);
        let mut b = Boot::new(e);
        let (complete, at) = drive(&mut b, 75_000, Some(1), &mut at_once, None);
        assert_eq!(complete, Some(20_000), "{:?}", b.log);
        assert_eq!(at, (!matters).then_some(20_000 + WORKS_MS));
    }
}

/// An end, whoever's it is and even if somebody asked for it, settles it for good.
/// That of a task that is done, or one before the start was complete, doesn't.
#[test]
fn an_end_settles_it() {
    let stop = |name: &'static str| {
        move |b: &mut Boot| {
            b.answer = Box::new(|s| match s {
                Step::ReadExit(_) => Outcome::Exit(Some(0)),
                _ => Outcome::Done,
            });
            let run = b.run_of(name);
            b.table.row(b.at(name)).unwrap().end(run, FAULT);
        }
    };
    for name in ["a", "b"] {
        let mut b = Boot::new(usual());
        let end = stop(name);
        let (complete, at) = drive(&mut b, 900_000, None, &mut at_once, Some((20_000, &end)));
        assert!(complete.is_some_and(|at| at < 20_000));
        assert_eq!(b.run_of(name), 2, "it runs again: {:?}", b.log);
        assert_eq!(at, None, "{name}: {:?}", b.log);
    }
    let mut e = usual();
    e[1].class = Class::Once;
    let mut b = Boot::new(e);
    let end = stop("b");
    let (complete, at) = drive(&mut b, 900_000, None, &mut at_once, Some((20_000, &end)));
    assert_eq!(at, Some(complete.unwrap() + WORKS_MS), "{:?}", b.log);
}

/// A start that isn't complete doesn't work, however long it stays so.
#[test]
fn a_start_that_is_held_does_not_work() {
    let mut b = Boot::new(usual());
    let (complete, at) = drive(&mut b, 75_000, Some(1), &mut at_once, None);
    assert_eq!((complete, at), (None, None), "{:?}", b.log);
}

/// The rule alone: the scale, that it is said once, and which lines count.
#[test]
fn the_lines_that_count() {
    let m = manifest_of(usual());
    let run = Run { entry: 1, run: 1 };
    let ended = Line::Ended {
        run,
        how: How::Stopped,
    };
    let complete = Line::Complete { entries: 3 };
    let mut w = Works::new(&m, 3).unwrap();
    assert_eq!(w.at(0), None);
    // Before it is complete an end is a start's.
    assert!(!w.line(1_000, &m, &ended) && !w.line(1_000, &m, &Line::Lost { lines: 1 }));
    assert!(!w.line(2_000, &m, &complete));
    assert_eq!(w.at(2_000), Some(2_000 + 3 * WORKS_MS));
    assert_eq!(w.at(2_000 + 3 * WORKS_MS), None, "nothing to wait for");
    for fails in [ended, Line::Lost { lines: 1 }, Line::Halted { entry: 0 }] {
        let mut w = w;
        assert!(!w.line(3_000, &m, &Line::Started { run, spawn: 1 }));
        assert!(w.line(3_000, &m, &fails), "{fails:?}");
        assert!(!w.line(3_000, &m, &fails), "it is said once");
        assert_eq!(w.at(3_000), None);
    }
}
