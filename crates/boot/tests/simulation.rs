// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot's state machine on random manifests with random events, in
//! seeded runs: 2,000 per change, times `KSCHED_RUNS_SCALE` nightly, as
//! for the other seeded tests. A failure prints its seed, and
//! `BOOT_SEED=<seed>` runs that one alone, with everything it did.
//!
//! The manifests pass the crate's own checks. The world around the plan is
//! modeled here: the entries' processes, the managers' tables, and what S
//! and K write to the crate's own cells while B is busy with a step.
//! Entries are ready in time, late or never; they end by a fault or an
//! exit, some before their start returns; the driver entries are asked for
//! or not; conditions are met, and the next report no longer meets them;
//! someone stops and restarts entries; steps fail; managers stop
//! answering, and the answer to a `mint` is lost.
//!
//! After every step of the plan the model checks what `Model` says at each
//! check. It keeps its own account of what happened, and shares no code
//! with the plan.

mod common;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::rc::Rc;

use aspis_boot::badge::{Message, Run};
use aspis_boot::cells::*;
use aspis_boot::check::{Cores, Flavor, Inputs, check};
use aspis_boot::env::MAX_RUN;
use aspis_boot::manifest::types::*;
use aspis_boot::plan::{self, *};
use aspis_interfaces::aspis::manager::v1::types::Status;
use common::*;

/// Runs per change.
const RUNS: u64 = 2_000;
/// The manifests that the runs share: each is kept for the test's life.
const MANIFESTS: u64 = 4_000;
/// The steps a run takes before everything is stopped, and the most it may
/// take in all: a plan that never waits fails there.
const STEPS: usize = 400;
const MOST_STEPS: usize = 20_000;

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        // Neighbors must not begin alike.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }

    /// Whether something that happens `n` times in 100 happens.
    fn percent(&mut self, n: u64) -> bool {
        self.below(100) < n
    }
}

// The manifests.

/// A random manifest that passes the checks.
fn random_manifest(rng: &mut Rng) -> Manifest<'static> {
    let count = rng.below(9) as usize;
    let name = |i: usize| format!("e{i}");
    // What an entry needs comes earlier, but for what is added below.
    let mut entries: Vec<Entry<'static>> = Vec::new();
    let mut conditions = Vec::new();
    for i in 0..count {
        if i > 0 && rng.percent(25) {
            // A task that ends makes none.
            let by = rng.below(i as u64) as usize;
            if entries[by].class != Class::Once {
                conditions.push(Condition {
                    detail: 1 + rng.below(3) as u32,
                    within_ms: 100 + rng.below(3_000) as u32,
                    ..condition(&format!("c{i}"), &name(by))
                });
            }
        }
        let mut e = entry(&name(i));
        // Two in a hundred of core 1 each.
        e.jobs.shares = seq(vec![share(1, 1_000, 50_000)]);
        e.thread.period_us = 50_000;
        e.serves = seq(vec![served("main", 100)]);
        e.ready_within_ms = 100 + rng.below(2_000) as u32;
        if rng.percent(20) {
            e.start = Start::OnRequest;
        }
        if rng.percent(40) {
            e.on_late = OnLate::GoOn;
        }
        e.class = match rng.below(4) {
            0 => Class::Once,
            1 => Class::Reboot,
            _ => Class::Restart,
        };
        e.critical = e.class == Class::Reboot || rng.percent(5);
        // Reboot entries are critical, and too many end a run early.
        if e.class == Class::Reboot && rng.percent(70) {
            e.class = Class::Restart;
            e.critical = false;
        }
        let mut waits = Vec::new();
        if i > 0 && rng.percent(70) {
            waits.push(Wait::Ready(s(&name(i - 1))));
        }
        if i > 0 && rng.percent(20) {
            waits.push(Wait::Ready(s(&name(rng.below(i as u64) as usize))));
        }
        for c in &conditions {
            if rng.percent(25) && waits.len() < 8 {
                waits.push(Wait::Condition(c.name.clone()));
            }
        }
        e.waits = seq(waits);
        let mut routes = Vec::new();
        let mut grants = Vec::new();
        for by in 0..i {
            if rng.percent(20) {
                let mut g = grant(&format!("g{by}"), &name(by), "main");
                if rng.percent(50) {
                    g.allows = seq(vec![allowed(1, 1, None), allowed(2, 1, None)]);
                }
                grants.push(g);
            }
            if rng.percent(15) {
                let number = rng.below(3) as u16;
                routes.push(offered(&format!("o{by}"), &name(by), number, number as u8));
            }
        }
        if i == 0 && rng.percent(50) {
            routes.push(route("seed", Resource::Seed));
        }
        e.grants = seq(grants);
        e.routes = seq(routes);
        entries.push(e);
    }
    conditions.truncate(8);
    // A wait for a condition past the last one can't be.
    for e in &mut entries {
        let there = |w: &Wait<'_>| match w {
            Wait::Condition(n) => conditions.iter().any(|c: &Condition<'_>| c.name == *n),
            Wait::Ready(_) => true,
        };
        e.waits = seq(e.waits.iter().filter(there).collect());
    }
    // An entry may also wait for a later one that starts on request, where
    // no cycle comes of it.
    for i in 0..count {
        let later = i + rng.below((count - i) as u64) as usize;
        let on_request = entries[later].start == Start::OnRequest;
        if later == i || !on_request || !rng.percent(50) || entries[i].waits.len() >= 8 {
            continue;
        }
        let before = entries[i].waits.clone();
        let wait = Wait::Ready(entries[later].name.clone());
        entries[i].waits = seq(before.iter().chain([wait]).collect());
        if !passes(&with_conditions(&entries, &conditions)) {
            entries[i].waits = before;
        }
    }
    with_conditions(&entries, &conditions)
}

fn with_conditions(e: &[Entry<'static>], c: &[Condition<'static>]) -> Manifest<'static> {
    let mut m = manifest_of(e.to_vec());
    m.conditions = seq(c.to_vec());
    m
}

/// Whether the crate's own checks take the manifest.
fn passes(m: &Manifest<'_>) -> bool {
    let inputs = Inputs {
        executable: &|_| true,
        cores: Cores::Any,
        flavor: Flavor::Test,
        spawn: None,
    };
    check(m, &inputs).is_ok()
}

// The world.

/// What a process will do, and when it does it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Deed {
    HandOver,
    Ready,
    /// Report `running` with this detail, and then something else.
    Report(u32),
    /// End: with an exit status, or by a fault.
    End(Option<u64>),
}

/// One run of an entry, as it really is.
#[derive(Clone, Debug, Default)]
struct Instance {
    /// What is still to come, with its time.
    deeds: Vec<(u64, Deed)>,
    /// When the process began to run.
    since: Option<u64>,
    handed_over: bool,
    ready: bool,
    /// The conditions it has met.
    met: u8,
    /// How it ended, if it did, for K.
    ended: Option<Option<u64>>,
    /// Its managers' tables: the grant's number and its allowed
    /// interfaces, and the duplicates of its sessions.
    table: HashMap<u32, HashSet<usize>>,
    /// It answers nothing any more after this many calls.
    calls_left: u32,
    /// It didn't answer a call that can't be asked again.
    failed: bool,
    /// The grants it refused, for this run.
    refused: HashSet<u32>,
    // The parts of the run that B makes and undoes.
    adopted: bool,
    issued: bool,
    spawned: bool,
    stopped: bool,
    /// How far its end has gone, as the last step's place in the order.
    undone: u8,
    /// What B saw of it at its last look.
    seen: Seen,
}

#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    up: bool,
    met: u8,
    ended: bool,
}

/// An entry, as the model sees it.
#[derive(Clone, Debug, Default)]
struct Record {
    /// The run that has a job, if any, and the number of the last.
    now: Option<Instance>,
    run: u16,
    /// When B learned that it is this entry's turn, or that somebody asked
    /// for it. None if it isn't waiting to start.
    waits_since: Option<u64>,
    had_turn: bool,
    /// Whether its last run is over and it stays stopped, and whether it
    /// ended as it should.
    over: bool,
    succeeded: bool,
    /// When a line last said that the boot waits for it, or that it waits.
    said: u64,
    /// The duplicates it holds: the route, and the server's run.
    duplicates: HashMap<usize, u16>,
    checked: bool,
    /// What its last end still owes: the route or the grant (true), the
    /// server, the server's run, and since when.
    owes: Vec<(bool, usize, usize, u16, u64)>,
    /// How long its calls for a grant or a duplicate took at each server,
    /// since its start began, and the run of the server.
    asked: HashMap<usize, (u16, u64)>,
}

/// When the policy starts each entry again.
type Restarts = Rc<RefCell<HashMap<usize, u64>>>;

/// The interim policy, but now and then an entry that isn't critical
/// starts again.
struct Sometimes {
    rng: Rng,
    restarts: Restarts,
}

impl Policy for Sometimes {
    fn on_end(&mut self, now: u64, end: &End) -> Verdict {
        assert!(!end.was_up || !matches!(end.how, How::NotStarted(_)));
        // A restart that was to come has come.
        self.restarts.borrow_mut().remove(&end.run.entry);
        let verdict = Interim.on_end(now, end);
        if verdict != Verdict::GoOn || end.is_success() || !self.rng.percent(20) {
            return verdict;
        }
        let after_ms = self.rng.below(3_000);
        let mut restarts = self.restarts.borrow_mut();
        restarts.insert(end.run.entry, now + after_ms);
        Verdict::Restart { after_ms }
    }
}

type Boot = Plan<Sometimes>;

struct World {
    restarts: Restarts,
    m: Manifest<'static>,
    conditions: Conditions,
    expected: Vec<Expected>,
    table: Table,
    keeper: Keeper,
    rng: Rng,
    now: u64,
    e: Vec<Record>,
    /// The entry whose start is under way.
    starting: Option<usize>,
    /// The entry whose end is under way.
    ending: Option<usize>,
    /// The step is one of a start, as the plan has it.
    starts: bool,
    /// B has seen a critical end, or a critical entry not started.
    halted: bool,
    /// Nothing happens any more but what B does.
    quiet: bool,
    spawns: HashSet<u64>,
    runs: HashSet<(usize, u16)>,
    started: HashMap<(usize, u16), u32>,
    torn_down: HashMap<(usize, u16), u32>,
    jobs_ended: HashMap<(usize, u16), u32>,
    complete: bool,
    /// How often each kind of line came, and each reason for a start that
    /// failed.
    kinds: HashMap<&'static str, u64>,
    trace: String,
}

const DEADLINE_LOG: u64 = REPEAT_MS;

impl World {
    fn new(m: Manifest<'static>, rng: Rng) -> World {
        World {
            restarts: Restarts::default(),
            conditions: Conditions::of(&m),
            expected: m
                .entries
                .iter()
                .map(|e| Expected::of(&m, &e.name))
                .collect(),
            table: Table::new(),
            keeper: Keeper::default(),
            rng,
            now: 0,
            e: vec![Record::default(); m.entries.len()],
            m,
            starting: None,
            ending: None,
            starts: false,
            halted: false,
            quiet: false,
            spawns: HashSet::new(),
            runs: HashSet::new(),
            started: HashMap::new(),
            torn_down: HashMap::new(),
            jobs_ended: HashMap::new(),
            complete: false,
            kinds: HashMap::new(),
            trace: String::new(),
        }
    }

    fn entry(&self, i: usize) -> Entry<'static> {
        self.m.entries.iter().nth(i).unwrap()
    }

    fn place(&self, name: &str) -> usize {
        self.m
            .entries
            .iter()
            .position(|e| *e.name == *name)
            .unwrap()
    }

    fn row(&self, i: usize) -> &Row {
        self.table.row(i).unwrap()
    }

    fn note(&mut self, what: std::fmt::Arguments<'_>) {
        let now = self.now;
        writeln!(self.trace, "{now:>8} {what}").unwrap();
    }

    /// Lets time pass, and everything that happens in it happen.
    fn pass(&mut self, until: u64) {
        while let Some((at, i)) = self.next_deed().filter(|(at, _)| *at <= until) {
            self.now = self.now.max(at);
            self.act(i);
        }
        self.now = self.now.max(until);
    }

    /// When the next deed is, and whose.
    fn next_deed(&self) -> Option<(u64, usize)> {
        let of = |(i, r): (usize, &Record)| {
            let now = r.now.as_ref().filter(|n| !n.stopped && n.since.is_some())?;
            Some((now.deeds.first()?.0, i))
        };
        self.e.iter().enumerate().filter_map(of).min()
    }

    /// The process of the entry `i` does its next deed, and S or K takes
    /// it.
    fn act(&mut self, i: usize) {
        let run = self.e[i].run;
        let expected = self.expected[i];
        let row = self.table.row(i).unwrap();
        let p = self.e[i].now.as_mut().unwrap();
        let (_, deed) = p.deeds.remove(0);
        match deed {
            Deed::HandOver => {
                let marks = [
                    Mark::Announced,
                    Mark::Offer(0),
                    Mark::Offer(1),
                    Mark::Offer(2),
                ];
                for mark in marks {
                    row.may(run, mark, expected).expect("the first of this run");
                    row.latch(run, mark);
                }
                p.handed_over = true;
            }
            Deed::Ready => {
                let may = row.may(run, Mark::Ready, expected);
                let needs = expected != Expected::default();
                assert_eq!(may.is_ok(), p.handed_over || !needs);
                if may.is_ok() {
                    row.latch(run, Mark::Ready);
                    p.ready = true;
                }
            }
            Deed::Report(detail) => {
                for (status, detail) in [(Status::RUNNING, detail), (Status::DEGRADED, 9)] {
                    row.report(run, Report::new(status, detail));
                    let met = self.conditions.met(i, status, detail);
                    row.meet(run, met);
                    p.met |= met;
                }
            }
            Deed::End(status) => {
                let badge = Message::Fault(Run { entry: i, run }).badge().unwrap();
                match self.keeper.message(badge) {
                    Handling::End(job) => {
                        assert_eq!(job.run(), Run { entry: i, run });
                        p.stopped = true;
                        p.ended = Some(status);
                        let fault = Fault {
                            kind: 6,
                            pc: u64::from(run),
                            esr: 1,
                        };
                        row.end(run, fault);
                    }
                    // B stopped it first.
                    other => assert_eq!(other, Handling::Reply),
                }
            }
        }
        self.note(format_args!("e{i} run {run} does {deed:?}"));
    }

    /// The deeds of a run that starts now.
    fn deeds(&mut self, i: usize) -> Vec<(u64, Deed)> {
        let within = u64::from(self.entry(i).ready_within_ms);
        let rng = &mut self.rng;
        let mut deeds = Vec::new();
        let hands_over = rng.below(within);
        if rng.percent(95) {
            deeds.push((hands_over, Deed::HandOver));
        }
        let ready = match rng.below(10) {
            0 => None,
            1 => Some(within + rng.below(40_000)),
            // On the deadline itself, too.
            2 => Some(within),
            _ => Some(rng.below(within)),
        };
        deeds.extend(ready.map(|at| (at.max(hands_over), Deed::Ready)));
        for detail in 1..4 {
            if rng.percent(50) {
                deeds.push((rng.below(5_000), Deed::Report(detail)));
            }
        }
        if rng.percent(35) {
            let status = [Some(0), Some(0), Some(1), None][rng.below(4) as usize];
            // At once, soon, or in a while.
            let at = [0, rng.below(within), rng.below(60_000)][rng.below(3) as usize];
            deeds.push((at, Deed::End(status)));
        }
        deeds.sort_by_key(|(at, _)| *at);
        deeds
            .into_iter()
            .map(|(at, d)| (at + self.now, d))
            .collect()
    }

    /// Somebody asks for something.
    fn meddle(&mut self) {
        if self.e.is_empty() || self.quiet {
            return;
        }
        let i = self.rng.below(self.e.len() as u64) as usize;
        let want = match self.rng.below(11) {
            0 | 1 => Want::Stop,
            2..=4 => Want::Restart,
            10 => Want::Fault,
            _ => Want::Start,
        };
        let asker = ASKERS[self.rng.below(2) as usize];
        self.row(i).ask(asker, want);
        if want == Want::Stop && self.restarts.borrow_mut().remove(&i).is_some() {
            // It calls off a restart that was to come.
            self.e[i].over = true;
        }
        self.note(format_args!("somebody asks to {want:?} e{i}"));
    }

    // What the model takes from what B has seen.

    /// B looks at the cells.
    fn look(&mut self) {
        for i in 0..self.e.len() {
            let class = self.entry(i).class;
            let critical = self.entry(i).critical;
            let r = &mut self.e[i];
            let Some(p) = r.now.as_mut() else { continue };
            p.seen = Seen {
                up: p.ready && p.ended.is_none(),
                met: if p.ended.is_none() { p.met } else { 0 },
                ended: p.ended.is_some(),
            };
            let success = class == Class::Once && p.ended == Some(Some(0));
            if critical && p.seen.ended && !success && self.ending != Some(i) {
                // From here nothing may start.
                self.halted = true;
            }
        }
    }

    fn is_up(&self, i: usize) -> bool {
        self.ending != Some(i) && self.e[i].now.as_ref().is_some_and(|p| p.seen.up)
    }

    /// The conditions, by their place, that hold.
    fn holds(&self, c: usize) -> bool {
        let entry = self.place(&self.m.conditions.iter().nth(c).unwrap().entry);
        let met = |p: &Instance| p.seen.met >> c & 1 != 0;
        self.ending != Some(entry) && self.e[entry].now.as_ref().is_some_and(met)
    }

    /// Whether the entry is running past its deadline, not ready.
    fn is_late(&self, i: usize) -> bool {
        let within = u64::from(self.entry(i).ready_within_ms);
        let late = |p: &Instance| p.since.is_some_and(|t| self.now >= t + within) && !p.seen.ended;
        !self.is_up(i) && self.e[i].now.as_ref().is_some_and(late)
    }

    /// The managers and the offerers that `i` needs.
    fn needs(&self, i: usize) -> Vec<usize> {
        let e = self.entry(i);
        let grants = e.grants.iter().map(|g| self.place(&g.manager));
        let offers = e
            .routes
            .iter()
            .filter_map(|r| Some(self.place(&r.offer?.by)));
        grants.chain(offers).collect()
    }

    /// Checks that `i` may start: each wait holds, or is over.
    fn check_waits(&self, i: usize) {
        let since = self.e[i].waits_since.expect("it wasn't waiting to start");
        for w in self.entry(i).waits.iter() {
            match w {
                Wait::Condition(name) => {
                    let c = self
                        .m
                        .conditions
                        .iter()
                        .position(|c| c.name == name)
                        .unwrap();
                    assert!(self.holds(c), "e{i} starts before its condition {c}");
                }
                Wait::Ready(name) => {
                    let j = self.place(&name);
                    let e = self.entry(j);
                    let r = &self.e[j];
                    let given_up = e.on_late == OnLate::GoOn
                        && (self.is_late(j)
                            || r.now.is_none() && self.now >= since + u64::from(e.ready_within_ms));
                    assert!(
                        self.is_up(j) || r.over || given_up,
                        "e{i} starts before e{j} is ready"
                    );
                }
            }
        }
        for m in self.needs(i) {
            assert!(self.is_up(m), "e{i} starts without its manager e{m}");
        }
    }

    // The steps.

    /// Does what the plan asks for.
    fn step(&mut self, step: Step) -> Outcome {
        self.note(format_args!("step {step:?}"));
        self.check_step(step);
        // The step takes its time, and things happen in it.
        let took = match self.rng.below(20) {
            0 => self.rng.below(4_000),
            1..=5 => self.rng.below(100),
            _ => 0,
        };
        if self.rng.percent(4) {
            self.meddle();
        }
        let before = self.now;
        let (took, late) = self.within(step, took);
        if !matches!(step, Step::Spawn { .. }) {
            self.pass(before + took);
        }
        let outcome = match late {
            // It may have done it all the same.
            Some(m) => {
                self.instance(m).failed = true;
                Outcome::NoAnswer
            }
            None => self.take(step),
        };
        if matches!(step, Step::Spawn { .. }) {
            // The process runs before the step returns.
            self.pass(before + took);
        }
        self.note(format_args!("  -> {outcome:?}"));
        outcome
    }

    /// How long a step takes that would take `took`: a call to a server that
    /// has failed if it isn't answered in time ends with its time, and the
    /// server is given too. All such calls that one start needs of a server
    /// fit the time that the server has to be ready.
    fn within(&mut self, step: Step, took: u64) -> (u64, Option<usize>) {
        let (client, server, within_ms) = match step {
            Step::Mint {
                client,
                manager,
                within_ms,
                ..
            }
            | Step::Allow {
                client,
                manager,
                within_ms,
                ..
            } => (client, manager, within_ms),
            Step::Duplicate {
                client,
                by,
                within_ms,
                ..
            } => (client, by, within_ms),
            _ => return (took, None),
        };
        let all = u64::from(self.entry(server).ready_within_ms);
        let run = self.e[server].run;
        let asked = self.e[client].asked.entry(server).or_default();
        if asked.0 != run {
            *asked = (run, 0);
        }
        assert_eq!(within_ms, all.saturating_sub(asked.1).max(1), "{step:?}");
        let time = took.min(within_ms);
        asked.1 += time;
        (time, (took > within_ms).then_some(server))
    }

    /// What must hold when the plan asks for this step.
    fn check_step(&mut self, step: Step) {
        let i = step.entry();
        let undoes = |place: u8, w: &mut World| {
            assert_eq!(w.ending.unwrap_or(i), i, "two ends at once");
            w.ending = Some(i);
            let p = w.e[i].now.as_mut().expect("there is something to undo");
            let repeats = matches!(place, 5 | 6);
            assert!(
                place > p.undone || repeats && place == p.undone,
                "undone out of order, or twice: {step:?}"
            );
            p.undone = place;
        };
        match step {
            Step::StopJob(_) => undoes(1, self),
            Step::Release(_) => undoes(2, self),
            Step::ReadExit(_) => undoes(3, self),
            Step::EndSessions(_) => undoes(4, self),
            Step::CloseSession { .. } if self.ending == Some(i) => undoes(5, self),
            Step::EndSessionsAt { .. } if self.ending == Some(i) => undoes(6, self),
            Step::Teardown(_) => undoes(7, self),
            Step::EndJob(_) => undoes(8, self),
            Step::Mint {
                client, manager, ..
            }
            | Step::Allow {
                client, manager, ..
            } if self.starting != Some(i) => {
                // The manager has a new instance, and the client runs.
                assert!(self.is_up(manager));
                let p = self.e[client].now.as_ref().expect("the client runs");
                assert!(p.spawned && self.ending.is_none());
            }
            Step::DropGiven { .. } => {
                let p = self.e[i].now.as_ref().expect("it runs");
                assert!(p.spawned);
            }
            // B may not have seen yet that it has ended.
            Step::Fault(run) => {
                let p = self.e[i].now.as_ref().expect("it runs");
                assert!(p.spawned && !p.seen.ended && p.undone == 0);
                assert_eq!(run.run, self.e[i].run);
                assert!(self.ending.is_none(), "another end is under way");
            }
            // The client of what is owed hasn't started again.
            Step::CloseSession { .. } | Step::EndSessionsAt { .. } if !self.starts => {
                assert!(self.starting.is_none() && self.ending.is_none());
                assert!(self.e[i].now.is_none() && !self.e[i].owes.is_empty());
                let due = |o: &(bool, usize, usize, u16, u64)| self.now >= o.4 + OWED_RETRY_MS;
                assert!(self.e[i].owes.iter().all(due), "too soon");
                *self.kinds.entry("owed, and it never started").or_default() += 1;
            }
            // Everything else is part of a start: what the last run's end
            // still owes comes first.
            _ => {
                assert!(!self.halted, "a start goes on after a critical end");
                assert!(self.ending.is_none(), "a start goes on during an end");
                match self.starting {
                    Some(j) => assert_eq!(i, j, "two starts at once"),
                    None => {
                        self.check_waits(i);
                        self.starting = Some(i);
                        self.e[i].asked.clear();
                        self.e[i].had_turn = true;
                        assert!(self.e[i].now.is_none(), "it runs already");
                    }
                }
            }
        }
    }

    /// Does the step in the world.
    fn take(&mut self, step: Step) -> Outcome {
        let i = step.entry();
        let fails = !self.quiet && self.rng.percent(2);
        let failed = Outcome::Failed(self.rng.below(50) as u32);
        match step {
            Step::Check { .. } => {
                assert!(!self.e[i].checked, "checked twice");
                if fails {
                    return failed;
                }
                self.e[i].checked = true;
            }
            Step::MakeJob { run, .. } => {
                let last = self.e[i].run;
                assert_eq!(run.run, last + 1, "runs count one by one");
                assert!(run.run <= MAX_RUN && self.runs.insert((i, run.run)));
                assert!(self.e[i].now.is_none(), "it has a job already");
                self.e[i].run = run.run;
                if fails {
                    return failed;
                }
                let calls = if self.rng.percent(15) {
                    self.rng.below(8) as u32
                } else {
                    u32::MAX
                };
                self.e[i].over = false;
                self.e[i].succeeded = false;
                self.e[i].now = Some(Instance {
                    calls_left: calls,
                    ..Instance::default()
                });
            }
            Step::Adopt(run) => {
                let adoption = self.keeper.adopt(run).expect("K's slot is free");
                if fails {
                    return failed;
                }
                adoption.copied();
                self.instance(i).adopted = true;
            }
            Step::Lend(_) => {
                if fails {
                    return failed;
                }
            }
            Step::Issue(run) => {
                self.row(i).open(run.run);
                self.instance(i).issued = true;
            }
            Step::Mint { manager, .. } => {
                let number = step.grant_number().unwrap();
                return self.call(manager, fails, Some(number), |table| {
                    let had = table.insert(number, HashSet::new());
                    assert!(had.is_none(), "the number is in use");
                });
            }
            Step::Allow { manager, allow, .. } => {
                let number = step.grant_number().unwrap();
                return self.call(manager, fails, Some(number), |table| {
                    let grant = table.get_mut(&number).expect("there is such a grant");
                    assert!(grant.insert(allow), "allowed already");
                });
            }
            Step::Duplicate { route, by, .. } => {
                let outcome = self.call(by, fails, None, |_| {});
                if outcome == Outcome::Done {
                    let run = self.e[by].run;
                    let had = self.e[i].duplicates.insert(route, run);
                    // One of an ended run of the server is dead.
                    assert!(had.is_none_or(|h| h < run), "it has a duplicate already");
                }
                return outcome;
            }
            Step::Spawn { run, spawn } => {
                assert!(self.spawns.insert(spawn), "two spawns with one number");
                self.check_grants(i);
                if fails {
                    return failed;
                }
                let deeds = self.deeds(i);
                let now = self.now;
                let p = self.instance(i);
                assert!(p.adopted && p.issued && !p.spawned);
                p.spawned = true;
                p.since = Some(now);
                p.deeds = deeds;
                *self.started.entry((i, run.run)).or_default() += 1;
                self.starting = None;
                self.e[i].waits_since = None;
                self.e[i].said = now;
            }
            Step::DropGiven { .. } => {}
            Step::Fault(_) => {
                *self.kinds.entry("made to fault").or_default() += 1;
                if fails {
                    return failed;
                }
                let now = self.now;
                let p = self.instance(i);
                // Nothing that it had in mind comes before.
                p.deeds.insert(0, (now, Deed::End(None)));
                self.pass(now);
            }

            Step::StopJob(_) => self.instance(i).stopped = true,
            Step::Release(run) => {
                assert!(self.keeper.release(run), "K has the job");
                self.instance(i).adopted = false;
            }
            Step::ReadExit(_) => {
                assert!(self.instance(i).stopped, "its thread may still run");
                let ended = self.instance(i).ended;
                return Outcome::Exit(ended.flatten());
            }
            Step::EndSessions(_) => self.instance(i).issued = false,
            Step::CloseSession { route, by, .. } => {
                let run = self.e[i].duplicates.get(&route).copied();
                assert_eq!(run, Some(self.e[by].run), "no such duplicate");
                let last = self.ending != Some(i);
                let answered = !self.rng.percent(20) || self.quiet;
                if answered || last {
                    self.e[i].duplicates.remove(&route);
                }
                self.owe((false, route, by), i, !answered && !last);
                if !answered {
                    return Outcome::NoAnswer;
                }
            }
            Step::EndSessionsAt { manager, grant, .. } => {
                let number = step.grant_number().unwrap();
                let there = self.e[manager]
                    .now
                    .as_ref()
                    .map(|p| p.table.contains_key(&number));
                assert_eq!(there, Some(true), "no such grant");
                let answered = !self.rng.percent(20) || self.quiet;
                self.owe(
                    (true, grant, manager),
                    i,
                    !answered && self.ending == Some(i),
                );
                if !answered {
                    return Outcome::NoAnswer;
                }
            }
            Step::Teardown(run) => {
                let p = self.instance(i);
                assert!(p.spawned && !p.adopted && !p.issued);
                p.spawned = false;
                *self.torn_down.entry((i, run.run)).or_default() += 1;
            }
            Step::EndJob(run) => {
                let p = self.instance(i);
                assert!(p.stopped && !p.spawned && !p.adopted && !p.issued);
                *self.jobs_ended.entry((i, run.run)).or_default() += 1;
                self.e[i].now = None;
            }
        }
        Outcome::Done
    }

    /// Whether the client `i` still owes the end of a grant's sessions, or of
    /// a duplicate, at a server.
    fn owe(&mut self, (grant, place, server): (bool, usize, usize), i: usize, owes: bool) {
        let run = self.e[server].run;
        let now = self.now;
        let all = &mut self.e[i].owes;
        all.retain(|&(g, p, ..)| (g, p) != (grant, place));
        if owes {
            all.push((grant, place, server, run, now));
        }
    }

    fn instance(&mut self, i: usize) -> &mut Instance {
        self.e[i].now.as_mut().expect("it has a job")
    }

    /// A call of the entry `m`, which may have ended since B looked.
    fn call(
        &mut self,
        m: usize,
        fails: bool,
        grant: Option<u32>,
        f: impl FnOnce(&mut HashMap<u32, HashSet<usize>>),
    ) -> Outcome {
        let lost = self.rng.percent(1) && !self.quiet;
        let p = self.instance(m);
        assert!(p.spawned && p.handed_over, "it has no minter yet");
        if p.stopped || p.calls_left == 0 {
            p.failed = true;
            return Outcome::NoAnswer;
        }
        p.calls_left -= 1;
        if fails {
            p.refused.extend(grant);
            return Outcome::Failed(4);
        }
        f(&mut p.table);
        if lost {
            // It did it, and the answer is lost. It would answer the next.
            p.failed = true;
            return Outcome::NoAnswer;
        }
        Outcome::Done
    }

    /// Before its spawn: every grant is whole, in its manager's run of
    /// now, and there is a duplicate of every offered session.
    fn check_grants(&self, i: usize) {
        let e = self.entry(i);
        for (n, g) in e.grants.iter().enumerate() {
            let m = self.place(&g.manager);
            let number = aspis_boot::badge::grant_number(i, n).unwrap();
            let table = &self.e[m].now.as_ref().expect("its manager runs").table;
            let allowed = table.get(&number).map(HashSet::len);
            assert_eq!(allowed, Some(g.allows.len()), "grant {n} of e{i}");
        }
        for (n, r) in e.routes.iter().enumerate() {
            if let Some(o) = r.offer {
                let run = self.e[self.place(&o.by)].run;
                assert_eq!(self.e[i].duplicates.get(&n), Some(&run));
            }
        }
    }

    // The lines, from which the model learns what B decided.

    fn line(&mut self, line: Line) {
        let text = line.text(&self.m).to_string();
        self.note(format_args!("log {:?}: {text}", line.level()));
        *self.kinds.entry(kind(line)).or_default() += 1;
        let now = self.now;
        match line {
            Line::Ended { run, how } => self.ended(run, how),
            Line::Late { run, .. } => {
                assert!(self.is_late(run.entry), "it isn't late");
                self.e[run.entry].said = now;
            }
            Line::Holding { run, .. } => self.e[run.entry].said = now,
            Line::Waiting { entry, on, why, .. } => {
                self.e[entry].said = now;
                if let (On::Ready(e), plan::Overdue::NeverRequested) = (on, why) {
                    assert!(self.entry(e).start == Start::OnRequest);
                    assert!(self.e[e].now.is_none() && !self.e[e].over);
                }
                if let (On::Ready(e), plan::Overdue::NotReady) = (on, why) {
                    assert!(self.entry(entry).start == Start::OnRequest);
                    assert!(self.is_late(e) && self.needs(entry).contains(&e));
                }
            }
            Line::Complete { entries } => {
                assert!(!self.complete, "complete twice");
                self.complete = true;
                let up = (0..self.e.len()).filter(|&i| {
                    let in_order = self.entry(i).start == Start::InOrder;
                    in_order && (self.is_up(i) || self.e[i].succeeded)
                });
                assert_eq!(entries, up.count());
                for i in 0..self.e.len() {
                    if self.entry(i).start == Start::InOrder {
                        assert!(self.e[i].had_turn, "e{i} had no turn");
                    }
                }
            }
            Line::Halted { entry } => {
                assert!(self.entry(entry).critical);
                self.halted = true;
            }
            Line::Lost { .. } => panic!("a line was lost"),
            Line::Started { .. }
            | Line::Ready { .. }
            | Line::Without { .. }
            | Line::Unanswering { .. }
            | Line::Trouble { .. }
            | Line::Refused { .. } => {}
        }
    }

    /// An end is over: nothing of the run may be left.
    fn ended(&mut self, run: Run, how: How) {
        let i = run.entry;
        assert!(self.e[i].now.is_none(), "a part of e{i} is left");
        assert_eq!(run.run, self.e[i].run);
        let (class, critical) = (self.entry(i).class, self.entry(i).critical);
        // Its manager is only slow, and it holds nobody up.
        if let How::NotStarted(Why::Manager(m)) = how
            && self.entry(i).start == Start::OnRequest
            && self.starting != Some(i)
        {
            let slow = self.is_late(m) && self.ending != Some(m);
            assert!(!slow, "e{i} is given up, and e{m} may still be ready");
        }
        if self.starting == Some(i) {
            self.starting = None;
        }
        self.ending = None;
        let r = &mut self.e[i];
        r.over = !self.restarts.borrow().contains_key(&i);
        r.had_turn = true;
        r.waits_since = None;
        r.succeeded = class == Class::Once && how == How::Exit(0);
        if critical && !r.succeeded && how != How::Stopped {
            self.halted = true;
        }
    }

    /// Follows the plan's view of who waits to start, and checks it: an
    /// in-order entry gets its turn after the one before.
    fn follow(&mut self, plan: &Boot) {
        self.follow_turns(plan);
        for i in 0..self.e.len() {
            let view = plan.view(i).unwrap();
            assert_eq!(view.run, self.e[i].run);
            assert_eq!(
                matches!(view.state, State::Running),
                self.e[i].now.as_ref().is_some_and(|p| p.spawned) && self.ending != Some(i),
                "e{i}: {view:?}"
            );
        }
    }

    /// The entries that began to wait. The plan may begin a start in the
    /// same go, so this is asked after its answer too.
    fn follow_turns(&mut self, plan: &Boot) {
        for i in 0..self.e.len() {
            let state = plan.view(i).unwrap().state;
            let begun = matches!(state, State::Waiting | State::Starting | State::Ending);
            if !begun || self.e[i].waits_since.is_some() || self.e[i].now.is_some() {
                continue;
            }
            if !self.e[i].had_turn && self.entry(i).start == Start::InOrder {
                for j in 0..i {
                    let earlier = self.entry(j).start == Start::InOrder;
                    assert!(!earlier || self.e[j].had_turn, "e{i} before e{j}");
                }
            }
            self.e[i].waits_since = Some(self.now);
            self.e[i].said = self.now;
            self.e[i].over = false;
            self.restarts.borrow_mut().remove(&i);
        }
    }

    /// B waits, with nothing left to do. So nothing that can start is
    /// left, and whatever waits has a line, now or to come.
    fn check_wait(&self, plan: &Boot, until: Option<u64>) {
        assert!(self.starting.is_none() && self.ending.is_none());
        assert!(until.is_none_or(|u| u > self.now), "a wait that is over");
        // What an ended client owes a server that still runs is asked again,
        // whether the client starts again or not.
        for (i, r) in self.e.iter().enumerate().filter(|(_, r)| r.now.is_none()) {
            for &(_, _, server, run, since) in &r.owes {
                let there = &self.e[server];
                if there.run != run || there.now.as_ref().is_none_or(|p| p.seen.ended) {
                    continue;
                }
                // The rest of the end may take some seconds.
                let soon = until.is_some_and(|u| u <= self.now + OWED_RETRY_MS);
                let late = self.now >= since + OWED_RETRY_MS + 60_000;
                assert!(soon && !late, "e{i} owes e{server} for good");
            }
        }
        for (i, r) in self.e.iter().enumerate() {
            let Some(p) = &r.now else { continue };
            assert!(!p.seen.ended, "B sleeps through the end of e{i}");
            assert!(!p.failed, "e{i} didn't answer, and B leaves it be");
            // What a running client holds works at every manager that is up.
            for (n, g) in self.entry(i).grants.iter().enumerate() {
                let m = self.place(&g.manager);
                let number = aspis_boot::badge::grant_number(i, n).unwrap();
                let run = &self.e[m].now;
                let Some(manager) = run.as_ref().filter(|_| self.is_up(m)) else {
                    continue;
                };
                let allowed = manager.table.get(&number).map(HashSet::len);
                assert!(
                    allowed == Some(g.allows.len()) || manager.refused.contains(&number),
                    "grant {n} of e{i} isn't whole"
                );
            }
        }
        if self.halted {
            return;
        }
        for (&i, &at) in self.restarts.borrow().iter() {
            let ended = matches!(plan.view(i).unwrap().state, State::Stopped(_));
            assert!(
                ended && until.is_some_and(|u| u <= at),
                "e{i} starts again at {at}, not {until:?}: {:?}",
                plan.view(i)
            );
        }
        // The late entries that hold the boot.
        let holds = |i: usize| self.is_late(i) && self.entry(i).on_late == OnLate::Hold;
        let held = (0..self.e.len()).any(holds);
        for i in (0..self.e.len()).filter(|&i| holds(i)) {
            self.check_said(i, until);
        }
        for i in 0..self.e.len() {
            if self.e[i].waits_since.is_none() {
                continue;
            }
            let in_order = self.entry(i).start == Start::InOrder;
            // One that starts in its turn is held, and the line that says
            // so is the late entry's.
            if held && in_order {
                continue;
            }
            for w in self.entry(i).waits.iter() {
                if let Wait::Condition(n) = w {
                    let c = self.m.conditions.iter().find(|c| c.name == n).unwrap();
                    let gone = self.e[self.place(&c.entry)].over;
                    assert!(!gone, "e{i} waits for a condition nothing can meet");
                }
            }
            let ready = self.entry(i).waits.iter().all(|w| match w {
                Wait::Ready(n) => self.is_up(self.place(&n)),
                Wait::Condition(n) => {
                    self.holds(self.m.conditions.iter().position(|c| c.name == n).unwrap())
                }
            });
            let needs = self.needs(i).into_iter().all(|m| self.is_up(m));
            assert!(
                !(ready && needs),
                "e{i} can start, and B waits: a missed wait"
            );
            self.check_said(i, until);
        }
        // An in-order entry that never had its turn, though nothing holds
        // the boot and nothing before it waits.
        let first = (0..self.e.len())
            .filter(|&i| self.entry(i).start == Start::InOrder)
            .find(|&i| !self.e[i].had_turn);
        if let Some(i) = first {
            // One before it may have been asked for again while it still
            // had its turn.
            let waits = |j| plan.view(j).unwrap().state == State::Waiting;
            assert!((0..=i).any(waits) || held, "e{i} has no turn");
        }
        assert!(first.is_some() || self.complete || until.is_some() || self.waits_for_ready());
    }

    /// Whether an entry runs that isn't ready, with a line about it.
    fn waits_for_ready(&self) -> bool {
        (0..self.e.len()).any(|i| self.e[i].now.is_some() && !self.is_up(i))
    }

    /// The last line about a wait isn't too old, and B wakes for the next.
    fn check_said(&self, i: usize, until: Option<u64>) {
        let until = until.expect("a wait with no end and no line");
        // The longest of the deadlines, then a line every so often. A step
        // may take 4 s, and several come in a row.
        let longest = 3_100 + DEADLINE_LOG;
        assert!(until <= self.now + longest, "no line before {until}");
        // A line about an entry that runs speaks for whoever waits for it.
        let ready = |w: Wait<'_>| match w {
            Wait::Ready(n) => Some(self.place(&n)),
            Wait::Condition(_) => None,
        };
        let waits: Vec<usize> = self.entry(i).waits.iter().filter_map(ready).collect();
        let about = self.needs(i).into_iter().chain(waits);
        let running = about.filter(|&j| self.e[j].now.is_some());
        let said = running
            .map(|j| self.e[j].said)
            .fold(self.e[i].said, u64::max);
        let since = self.now - said;
        assert!(
            since <= longest + 60_000,
            "no line about e{i} for {since} ms"
        );
    }
}

/// What the runs must reach between them.
const KINDS: [&str; 25] = [
    "made to fault",
    "owed, and it never started",
    "started",
    "ready",
    "late, held",
    "late, going on",
    "holding",
    "never requested",
    "not running",
    "not ready",
    "not met",
    "without",
    "exit",
    "fault",
    "stopped",
    "unanswering",
    "not started: manager",
    "not started: condition",
    "not started: step",
    "not started: no answer",
    "not started: no more",
    "halted",
    "refused",
    "trouble",
    "complete",
];

fn kind(line: Line) -> &'static str {
    match line {
        Line::Started { .. } => "started",
        Line::Ready { .. } => "ready",
        Line::Late { hold: true, .. } => "late, held",
        Line::Late { hold: false, .. } => "late, going on",
        Line::Holding { .. } => "holding",
        Line::Waiting { why, .. } => match why {
            plan::Overdue::NeverRequested => "never requested",
            plan::Overdue::NotRunning => "not running",
            plan::Overdue::NotReady => "not ready",
            plan::Overdue::NotMet => "not met",
        },
        Line::Without { .. } => "without",
        Line::Ended { how, .. } => match how {
            How::Exit(_) => "exit",
            How::Fault(_) => "fault",
            How::Stopped => "stopped",
            How::Unanswering => "unanswering",
            How::NotStarted(why) => match why {
                Why::Manager(_) => "not started: manager",
                Why::Condition(_) => "not started: condition",
                Why::Step(..) => "not started: step",
                Why::NoAnswer(_) => "not started: no answer",
                Why::NoMoreStarts => "not started: no more",
                // `plan.rs` counts to the last run.
                Why::RunsUsedUp => "not started: runs used up",
            },
        },
        Line::Unanswering { .. } => "no answer",
        Line::Trouble { .. } => "trouble",
        Line::Halted { .. } => "halted",
        Line::Refused { .. } => "refused",
        Line::Complete { .. } => "complete",
        Line::Lost { .. } => "lost",
    }
}

/// One run of the simulation. Returns the world as it ended.
fn simulate(seed: u64, m: Manifest<'static>) -> World {
    assert!(passes(&m), "the manifest passes the checks");
    let mut w = Guard(World::new(m.clone(), Rng::new(seed)), seed);
    let w = &mut w.0;
    let policy = Sometimes {
        rng: Rng::new(!seed),
        restarts: w.restarts.clone(),
    };
    let mut plan = Plan::new(&m, 1, policy).expect("every name is one");
    let mut waits_in_a_row = 0;
    for n in 0..MOST_STEPS {
        if n == STEPS {
            // The rest is a shutdown: everything that runs is stopped.
            w.quiet = true;
        }
        w.look();
        plan.read(w.now, &w.table);
        w.follow(&plan);
        let action = plan.next(w.now);
        w.follow_turns(&plan);
        match action {
            Action::Step(step) => {
                w.starts = plan.view(step.entry()).unwrap().state == State::Starting;
                let outcome = w.step(step);
                plan.done(w.now, outcome);
                waits_in_a_row = 0;
            }
            Action::Log(line) => {
                w.line(line);
                waits_in_a_row = 0;
            }
            Action::Wait { until } => {
                w.check_wait(&plan, until);
                waits_in_a_row += 1;
                if w.quiet {
                    // One stop at a time, until nothing runs.
                    let running = plan.started().next();
                    match running {
                        Some(i) => {
                            plan.no_more_starts();
                            w.halted = true;
                            w.row(i).ask(Asker::Monitor, Want::Stop);
                        }
                        None => {
                            return std::mem::replace(w, World::new(manifest_of(vec![]), Rng(1)));
                        }
                    }
                    continue;
                }
                if w.rng.percent(10) {
                    w.meddle();
                    continue;
                }
                let deed = w.next_deed().map(|(at, _)| at);
                match (until, deed) {
                    (None, None) if waits_in_a_row > 5 => w.quiet = true,
                    (None, None) => w.meddle(),
                    (u, d) => {
                        let at = u.unwrap_or(u64::MAX).min(d.unwrap_or(u64::MAX));
                        w.pass(at);
                    }
                }
            }
        }
    }
    panic!("the plan has no end");
}

/// Prints the seed, and what the run did, when it fails.
struct Guard(World, u64);

impl Drop for Guard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let trace = &self.0.trace;
            let from = trace.len().saturating_sub(6_000);
            let from = (from..trace.len()).find(|&i| trace.is_char_boundary(i));
            for (i, e) in self.0.m.entries.iter().enumerate() {
                let waits: Vec<String> = e.waits.iter().map(|w| format!("{w:?}")).collect();
                eprintln!(
                    "e{i}: {:?} {:?} {:?} critical {} within {} waits {waits:?}",
                    e.start, e.on_late, e.class, e.critical, e.ready_within_ms
                );
            }
            eprintln!("...{}", &trace[from.unwrap_or(0)..]);
            eprintln!("FAILED with BOOT_SEED={}", self.1);
        }
    }
}

#[test]
fn random_boots_keep_every_promise() {
    let alone = std::env::var("BOOT_SEED")
        .ok()
        .map(|s| s.parse::<u64>().expect("a seed"));
    let seeds = match alone {
        Some(seed) => seed..seed + 1,
        None => 0..runs(RUNS),
    };
    let mut manifests: HashMap<u64, Manifest<'static>> = HashMap::new();
    let (mut complete, mut halted, mut spawns, mut restarts) = (0u64, 0u64, 0u64, 0u64);
    let mut kinds: HashMap<&str, u64> = HashMap::new();
    let total = seeds.end - seeds.start;
    for seed in seeds {
        let of = seed % MANIFESTS;
        let m = manifests
            .entry(of)
            .or_insert_with(|| random_manifest(&mut Rng::new(of ^ 0xc19)))
            .clone();
        let w = simulate(seed, m);
        // Each process that ran was torn down once, and each job ended.
        assert_eq!(w.started, w.torn_down, "BOOT_SEED={seed}");
        assert!(w.started.values().all(|n| *n == 1), "BOOT_SEED={seed}");
        assert!(w.jobs_ended.values().all(|n| *n == 1), "BOOT_SEED={seed}");
        assert!(w.e.iter().all(|r| r.now.is_none()), "BOOT_SEED={seed}");
        if alone.is_some() {
            println!("{}", w.trace);
        }
        complete += u64::from(w.complete);
        halted += u64::from(w.kinds.contains_key("halted"));
        for (kind, n) in &w.kinds {
            *kinds.entry(*kind).or_default() += n;
        }
        spawns += w.spawns.len() as u64;
        restarts += w.started.keys().filter(|(_, run)| *run > 1).count() as u64;
    }
    println!(
        "{total} boots: {complete} complete, {halted} halted, {spawns} spawns, {restarts} restarts"
    );
    if alone.is_none() {
        // The runs reach what they are for.
        let mut reached: Vec<_> = kinds.iter().collect();
        reached.sort_unstable();
        println!("{reached:?}");
        for kind in KINDS {
            assert!(kinds.contains_key(kind), "no run reaches {kind:?}");
        }
        assert!(complete * 5 > total, "too few boots complete");
        assert!(halted * 20 > total, "too few boots stop at a critical end");
        assert!(spawns > 3 * total && restarts * 2 > total, "too few starts");
    }
}
