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
//! answering, and the answer to a `mint` is lost, and some never give one
//! running client its grants again; entries report that they failed or that
//! they wait, and the memory server cuts their jobs off. In one boot of ten
//! the root server asks some of them whether they still answer, and one of
//! those stops answering. In half of these boots something else holds the
//! root server up every few seconds, for good. In some boots two entries are
//! those that the power key needs, and a node that would reboot stays as it is.
//! In one boot of five some entries need more cores than others, and the node
//! has one to four. In one boot of four the machine is restored now and then, and some entries
//! end of it.
//!
//! After every step of the plan the model checks what it says at each
//! check. It keeps its own account of what happened, and shares no code
//! with the plan.
//!
//! The policy is the root server's, [`Supervisor`], and so:
//!
//! - no entry has more counted restarts within a window than its bound;
//! - each restore frees one end of each entry at most from counting, and only
//!   one with the status for it, of a run that was spawned before the restore;
//! - a client with `restart_with` never runs with an old run of its manager
//!   once B has caught up, nor one that has an offered session of a server and
//!   can't bind again;
//! - a client with `start_without` never waits for that manager, whether it
//!   comes later, never, or doesn't answer, and nothing that the manager does
//!   ends a start or a run of the client. Its capability is made once, and works
//!   at each run of the manager that B has seen up;
//! - every critical end leads to a restart or a reboot, unless somebody asked
//!   for it, or the entry waits for one that is critical too, or the node has
//!   fewer cores than it needs;
//! - an entry that needs more cores than there are never starts, and that is
//!   said, and no failure;
//! - no manager is ended more often for leaving one running client without its
//!   grants than the client's bound says, before one run serves all of them;
//! - a run that said that it failed never counts as a success;
//! - after a critical end nothing starts, but for what the power key needs in a
//!   node that stays: once each, not held up by any wait, and never the entry
//!   that the node stays for. One that runs then has its start when its run
//!   ends, and a request that was refused just before isn't lost;
//! - a server that went on without an answer for its `liveness_ms` is ended
//!   before anything else is asked of it, and none is ended sooner;
//! - no server goes without an answer for longer than four times its
//!   `liveness_ms`, but for the time in which B did something else;
//! - once nothing happens any more, the plan comes to rest. If every process
//!   that starts from then on is well, all that isn't given up is up.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::rc::Rc;

use aspis_boot::badge::{Message, Run};
use aspis_boot::cells::*;
use aspis_boot::check::{
    Cores, DISK_KEY_PROGRAM, Flavor, Inputs, NOTHING_TO_DO, SLOT_KEY_PROGRAM, check,
};
use aspis_boot::env::MAX_RUN;
use aspis_boot::manifest::types::*;
use aspis_boot::plan::{self, *};
use aspis_boot::supervise::{DEFAULT_BOUND, RESTORED, Supervisor};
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
/// The plan is at rest when it has asked for no step in this long, and no
/// process has anything left to do. It is longer than any backoff. What the
/// plan waits for then is the time of a line that comes again.
const AT_REST_MS: u64 = 150_000;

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
        if rng.percent(30) {
            let restarts = 1 + rng.below(8) as u32;
            // From the shortest that its waits leave half of.
            let least = 2 * 10 * ((1 << restarts) - 1);
            let window_ms = least.max(1_000) + rng.below(100_000) as u32;
            let longest = window_ms / 2 / ((1 << restarts) - 1);
            e.restart_bound = Some(RestartBound {
                restarts,
                window_ms,
                backoff_ms: longest.min(10 + rng.below(900) as u32),
            });
        }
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
        // A task that ends manages nobody.
        for by in (0..i).filter(|&by| entries[by].class != Class::Once) {
            if rng.percent(20) {
                let mut g = grant(&format!("g{by}"), &name(by), "main");
                if rng.percent(50) {
                    g.allows = seq(vec![allowed(1, 1, None), allowed(2, 1, None)]);
                }
                g.restart_with = e.class == Class::Restart && rng.percent(40);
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
    make_critical(&mut entries, &conditions, rng);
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

/// What a critical entry needs is critical too. Half of those that need one
/// that isn't, and that no critical one needs, are made uncritical, and what
/// the others need critical.
fn make_critical(entries: &mut [Entry<'static>], conditions: &[Condition<'_>], rng: &mut Rng) {
    let mut needed = vec![false; entries.len()];
    // What an entry needs comes earlier.
    for i in (0..entries.len()).rev() {
        if !entries[i].critical {
            continue;
        }
        let e = &entries[i];
        let mut needs: Vec<String> = e.grants.iter().map(|g| g.manager.to_string()).collect();
        needs.extend(
            e.routes
                .iter()
                .filter_map(|r| Some(r.offer?.by.to_string())),
        );
        for w in e.waits.iter() {
            let Wait::Condition(n) = w else { continue };
            let maker = conditions.iter().find(|c| c.name == n);
            needs.extend(maker.map(|c| c.entry.to_string()));
        }
        let needs = |e: &Entry<'_>| needs.contains(&e.name.to_string());
        let missing = entries[..i].iter().any(|e| !e.critical && needs(e));
        if missing && !needed[i] && rng.percent(50) {
            entries[i].critical = false;
            if entries[i].class == Class::Reboot {
                entries[i].class = Class::Restart;
            }
            continue;
        }
        for (e, needed) in entries[..i].iter_mut().zip(&mut needed) {
            if needs(e) {
                (e.critical, *needed) = (true, true);
            }
        }
    }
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
        data: &|_| false,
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
    /// Report `failed` with this detail, and then something milder.
    Fail(u32),
    /// Report that it waits, and that it doesn't any more.
    Waits(bool),
    /// The memory server cuts its job off.
    CutOff,
    /// End: with an exit status, or by a fault.
    End(Option<u64>),
}

/// What the memory server's numbers of the jobs of `run` of the entry `i`
/// are here: its own, and its cache job's.
fn numbers(i: usize, run: u16) -> [u32; 2] {
    let job = 1_000 * i as u32 + u32::from(run);
    [job, 1_000_000 + job]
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
    /// The detail of its first report that it failed.
    says_failed: Option<u32>,
    cut_off: bool,
    waits: bool,
    /// Since when it could get ready: B's first look at it, or at the end of
    /// what it waited for.
    tries_since: Option<u64>,
    /// It ran already when nobody meddled any more.
    old: bool,
    /// The manager of each grant with `restart_with`, and its run when this
    /// one was started.
    with: Vec<(usize, u16)>,
    /// How many restores B knew of when it spawned it.
    restores: u64,
    /// Whether B knew of more when it read how it ended.
    restored: bool,
    /// How it ended, if it did, for K.
    ended: Option<Option<u64>>,
    /// Its managers' tables: the grant's number and its allowed
    /// interfaces, and the duplicates of its sessions.
    table: HashMap<u32, HashSet<usize>>,
    /// It answers nothing any more after this many calls.
    calls_left: u32,
    /// It didn't answer a call that can't be asked again.
    failed: bool,
    /// When the root server is to ask next whether it still answers, from
    /// when it said that the run is ready.
    ask_due: Option<u64>,
    /// The asks in a row that it left unanswered: when the first was given,
    /// how many they are, and when the last was over.
    silent: Option<(u64, u32, u64)>,
    /// All that it left unanswered since its last answer.
    silence: Option<Silence>,
    /// The longest that it took to answer.
    longest: u64,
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

/// The asks that a server left unanswered since its last answer.
#[derive(Clone, Copy, Debug)]
struct Silence {
    asks: u64,
    /// When the first was given, and how long B had been busy by then.
    since: (u64, u64),
    /// How long B was busy with these asks themselves.
    own: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    up: bool,
    met: u8,
    ended: bool,
    says_failed: Option<u32>,
    cut_off: bool,
    waits: bool,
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
    /// The grants whose capabilities B made itself.
    own: HashSet<usize>,
    /// What lasts of it is made.
    lasting: bool,
    checked: bool,
    /// What its last end still owes: the route or the grant (true), the
    /// server, the server's run, and since when.
    owes: Vec<(bool, usize, usize, u16, u64)>,
    /// How long its calls for a grant or a duplicate took at each server,
    /// since its start began, and the run of the server.
    asked: HashMap<usize, (u16, u64)>,
    /// What each asker asked for last, if B hasn't seen it.
    wants: [Option<Want>; 2],
    /// Somebody asked for it to stop, and for nothing since, as B knows.
    stay: bool,
    /// How often somebody asked for a stop or a restart, and how many ends
    /// the plan took for asked.
    wishes: u32,
    asked_ends: u32,
    /// It is past its bound, and stays stopped.
    given_up: bool,
    /// It waits for what it lacked.
    lacks: bool,
    /// There was nothing to do for its last run, and it stays stopped.
    idle: bool,
    /// How many calls in a row that were to give it its grants again, while
    /// it ran, had no answer: since a run of its managers served all clients,
    /// and since B last waited with that so. The plan's own count lies between.
    ungranted: u32,
    ungranted_most: u32,
}

/// What the root server is to ask of the watchdog's driver next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asks {
    Arm,
    Pet,
    Disarm,
    Nothing,
}

/// The watchdog, and what its driver was asked.
#[derive(Clone, Copy, Debug)]
struct Dog {
    entry: usize,
    timeout: u64,
    /// Whether this boot may arm it, and when that changes, if it does.
    may: bool,
    may_from: Option<u64>,
    /// The hardware: when it was last armed or petted, if it is armed.
    fed: Option<u64>,
    /// The driver takes no more calls from this time on, until so many of its
    /// runs were ended for it.
    hangs: Option<(u64, u32)>,
    /// It refuses to arm it.
    refuses: bool,
    /// The run that the rest is about.
    run: u16,
    asks: Asks,
    due: u64,
    /// How many calls in a row this run left unanswered.
    unanswered: u32,
}

/// When the policy starts each entry again.
type Restarts = Rc<RefCell<HashMap<usize, u64>>>;
/// The policy's last verdict, with what it was on, until the model takes it.
type Verdicts = Rc<RefCell<Option<(End, Verdict)>>>;
/// How often the machine was restored.
type Restores = Rc<Cell<u64>>;

/// [`Supervisor`], with the model's own count of what it restarts.
struct Watched {
    policy: Supervisor,
    restarts: Restarts,
    verdicts: Verdicts,
    /// Each entry's bound: how many, and within which time.
    bounds: Vec<(usize, u64)>,
    /// How long a run must have answered to end a row of those that hang, and
    /// how many such a row has.
    works: Vec<u64>,
    hung: Vec<usize>,
    /// When each entry ended, of the ends that count and that a restart came
    /// of.
    counted: Vec<Vec<u64>>,
    restores: Restores,
    /// How many ends of each entry were free since a restore came.
    freed: Vec<u64>,
}

impl Watched {
    fn new(m: &Manifest<'_>, w: &World) -> Watched {
        let bound = |e: Entry<'_>| {
            let b = e.restart_bound.unwrap_or(DEFAULT_BOUND);
            (b.restarts as usize, u64::from(b.window_ms))
        };
        Watched {
            policy: Supervisor::new(m, 1),
            restarts: w.restarts.clone(),
            verdicts: w.verdicts.clone(),
            bounds: m.entries.iter().map(bound).collect(),
            works: {
                let liveness = m.entries.iter().map(|e| e.liveness_ms.unwrap_or(0));
                let both = m.entries.iter().map(bound).zip(liveness);
                both.map(|((_, window), ms)| window.max(ms.into()))
                    .collect()
            },
            hung: vec![0; m.entries.len()],
            counted: vec![Vec::new(); m.entries.len()],
            restores: w.restores.clone(),
            freed: vec![0; m.entries.len()],
        }
    }
}

impl Policy for Watched {
    fn on_end(&mut self, now: u64, end: &End) -> Verdict {
        assert!(!end.was_up || !matches!(end.how, How::NotStarted(_)));
        let i = end.run.entry;
        let verdict = self.policy.on_end(now, end);
        if end.worked_ms.is_some_and(|ms| ms >= self.works[i]) {
            self.hung[i] = 0;
        }
        if end.was_up && end.how == How::Unanswering && end.worked_ms.is_some() {
            self.hung[i] += 1;
        }
        let mut restarts = self.restarts.borrow_mut();
        restarts.remove(&i);
        if let Verdict::Restart { after_ms } = verdict {
            restarts.insert(i, now + after_ms);
            // The rest are asked for, or follow a manager's end.
            if after_ms > 0 {
                let (most, window) = self.bounds[i];
                let all = &mut self.counted[i];
                all.push(now);
                let within = all.iter().filter(|&&at| now - at <= window).count();
                assert!(within <= most, "{within} restarts of e{i} in {window} ms");
                assert!(self.hung[i] <= most, "e{i} hangs without end");
            } else if end.asked != AskedFor::Restart && !end.with_manager {
                assert!(end.restored && end.how == How::Exit(RESTORED));
                self.freed[i] += 1;
                let restores = self.restores.get();
                assert!(self.freed[i] <= restores, "e{i}: {restores} restores");
            }
        }
        if self.policy.past().is_some() {
            self.hung[i] = 0;
        }
        *self.verdicts.borrow_mut() = Some((*end, verdict));
        verdict
    }

    fn past(&self) -> Option<Past> {
        self.policy.past()
    }

    fn on_grants(&mut self, client: usize, answered: bool) -> bool {
        self.policy.on_grants(client, answered)
    }
}

/// What the rest of a run is like, once nobody meddles any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rest {
    NotYet,
    /// What runs does what it had in mind, and then nothing. What starts from
    /// here on does nothing at all.
    Still,
    /// The same, but what starts from here on is ready in time, meets its
    /// conditions, and stays up.
    Well,
}

struct World {
    rest: Rest,
    restarts: Restarts,
    verdicts: Verdicts,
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
    /// The entries that the power key needs, if this node stays as it is where
    /// others reboot.
    for_key: Vec<usize>,
    /// The cores online, if somebody said how many.
    cores: Option<usize>,
    /// Those of them that have a start left after that.
    last_starts: HashSet<usize>,
    /// Those of them that ran when the node stopped.
    ran_on: HashSet<usize>,
    /// Those that somebody asked for after the end that stopped the boot, and
    /// before the node stayed.
    asked_late: HashSet<usize>,
    /// The entry whose process was torn down last, until its end is over.
    torn: Option<usize>,
    /// Nothing happens any more but what B does.
    quiet: bool,
    spawns: HashSet<u64>,
    runs: HashSet<(usize, u16)>,
    started: HashMap<(usize, u16), u32>,
    torn_down: HashMap<(usize, u16), u32>,
    jobs_ended: HashMap<(usize, u16), u32>,
    complete: bool,
    /// The manager and the running client that it never gives its grants again,
    /// if there is one like that.
    hangs: Option<(usize, usize)>,
    /// The entry that stops answering whether it still does, and from when on,
    /// if there is one like that.
    mute: Option<(usize, u64)>,
    /// The entry that gets the page with the disk's key, if there is one, and
    /// whether there is no page.
    keyed: Option<(usize, bool)>,
    /// The entry behind that one that gets the page with the slot's key, if
    /// there is one.
    slotted: Option<usize>,
    /// The watchdog, in some runs.
    dog: Option<Dog>,
    /// How long something holds B up, and how long after that the next time,
    /// if anything does.
    holds: Option<(u64, u64)>,
    /// When it next does.
    held_next: u64,
    /// How long B was busy so far, with its steps or held up.
    busy: u64,
    /// Whether the last run of an entry had said that it failed.
    said_failed: HashMap<usize, bool>,
    /// What the run that has just ended was started with ([`Instance::with`]),
    /// and whether one of those was gone, as B knew when it was undone.
    outlived: HashMap<usize, (Vec<(usize, u16)>, bool)>,
    /// Runs, one of which each the plan takes for gone: B is about to end it.
    must_end: Vec<Vec<(usize, u16)>>,
    /// When the plan last asked for a step.
    stepped: u64,
    /// How often each kind of line came, and each reason for a start that
    /// failed.
    kinds: HashMap<&'static str, u64>,
    trace: String,
    restores: Restores,
    /// How many of them B knows of.
    told: u64,
    /// What draws the restores and what comes of them, in a boot that has any.
    restorer: Option<Rng>,
    /// Whether the last run of an entry was restored, as B read its end.
    restored: HashMap<usize, bool>,
}

const DEADLINE_LOG: u64 = REPEAT_MS;

impl World {
    fn new(m: Manifest<'static>, rng: Rng) -> World {
        World {
            rest: Rest::NotYet,
            restarts: Restarts::default(),
            verdicts: Verdicts::default(),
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
            cores: None,
            for_key: Vec::new(),
            last_starts: HashSet::new(),
            ran_on: HashSet::new(),
            asked_late: HashSet::new(),
            torn: None,
            quiet: false,
            spawns: HashSet::new(),
            runs: HashSet::new(),
            started: HashMap::new(),
            torn_down: HashMap::new(),
            jobs_ended: HashMap::new(),
            complete: false,
            hangs: None,
            mute: None,
            keyed: None,
            slotted: None,
            dog: None,
            holds: None,
            held_next: 0,
            busy: 0,
            said_failed: HashMap::new(),
            outlived: HashMap::new(),
            must_end: Vec::new(),
            stepped: 0,
            kinds: HashMap::new(),
            trace: String::new(),
            restores: Restores::default(),
            told: 0,
            restorer: None,
            restored: HashMap::new(),
        }
    }

    /// The machine may be restored now. Most of what runs ends of it, at once
    /// or a little later, and a few things end with that status for nothing.
    fn restore(&mut self) {
        let Some(mut rng) = self.restorer.take_if(|_| !self.quiet) else {
            return;
        };
        let comes = rng.percent(2);
        if comes {
            self.restores.set(self.restores.get() + 1);
            self.note(format_args!("the machine is restored"));
        }
        for r in &mut self.e {
            let Some(p) = r.now.as_mut().filter(|p| p.spawned && !p.stopped) else {
                continue;
            };
            if rng.percent(if comes { 60 } else { 1 }) {
                let at = self.now + [0, rng.below(3_000)][rng.below(2) as usize];
                let place = p.deeds.partition_point(|(t, _)| *t <= at);
                p.deeds.insert(place, (at, Deed::End(Some(RESTORED))));
            }
        }
        self.restorer = Some(rng);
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
                p.waits = false;
            }
            Deed::Fail(detail) => {
                for (status, detail) in [(Status::FAILED, detail), (Status::DEGRADED, 9)] {
                    row.report(run, Report::new(status, detail));
                }
                p.says_failed = p.says_failed.or(Some(detail));
                p.waits = false;
            }
            Deed::Waits(waits) => {
                let status = if waits {
                    Status::WAITING
                } else {
                    Status::RUNNING
                };
                row.report(run, Report::new(status, 99));
                p.waits = waits;
            }
            Deed::CutOff => {
                // The job of an even run, and the cache job of an odd one.
                let [job, cache] = numbers(i, run);
                let number = if run.is_multiple_of(2) { job } else { cache };
                let job = self.table.job(number);
                assert_eq!(job, Some(Run { entry: i, run }));
                row.cut_off(run);
                p.cut_off = true;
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
        match self.rest {
            Rest::NotYet => {}
            Rest::Still => return Vec::new(),
            Rest::Well => {
                let mut deeds = vec![Deed::HandOver, Deed::Ready];
                deeds.extend((1..4).map(Deed::Report));
                return deeds.into_iter().map(|d| (self.now, d)).collect();
            }
        }
        // It finds nothing to do, or says so when it was ready already.
        let nothing = self.keyed.is_some_and(|(k, _)| k == i) && self.rng.percent(40);
        if nothing {
            let at = self.now + self.rng.below(within);
            let mut deeds = vec![(at, Deed::End(Some(NOTHING_TO_DO)))];
            if self.rng.percent(20) {
                deeds.insert(0, (self.now, Deed::HandOver));
                deeds.insert(1, (self.now, Deed::Ready));
            }
            return deeds;
        }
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
        if rng.percent(5) {
            deeds.push((rng.below(20_000), Deed::Fail(rng.below(5) as u32)));
        }
        if rng.percent(2) {
            // Both before B can look.
            let at = rng.below(20_000);
            deeds.push((at, Deed::Fail(rng.below(5) as u32)));
            deeds.push((at, Deed::End(Some(0))));
        }
        if rng.percent(3) {
            deeds.push((rng.below(20_000), Deed::CutOff));
        }
        if rng.percent(10) {
            let from = rng.below(within);
            deeds.push((from, Deed::Waits(true)));
            if rng.percent(50) {
                deeds.push((from + rng.below(20 * within), Deed::Waits(false)));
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
        self.ask(i, asker, want);
        self.note(format_args!("somebody asks to {want:?} e{i}"));
    }

    fn ask(&mut self, i: usize, asker: Asker, want: Want) {
        self.row(i).ask(asker, want);
        self.e[i].wants[asker as usize] = Some(want);
        self.e[i].wishes += u32::from(matches!(want, Want::Stop | Want::Restart));
    }

    // What the model takes from what B has seen.

    /// B looks at the cells.
    fn look(&mut self) {
        let now = self.now;
        for i in 0..self.e.len() {
            self.look_at_wants(i);
            let r = &mut self.e[i];
            let Some(p) = r.now.as_mut() else { continue };
            let waited = p.seen.waits;
            p.seen = Seen {
                up: p.ready && p.ended.is_none(),
                met: if p.ended.is_none() { p.met } else { 0 },
                ended: p.ended.is_some(),
                says_failed: p.says_failed,
                cut_off: p.cut_off,
                waits: p.waits,
            };
            if p.spawned && (p.tries_since.is_none() || p.waits || waited) {
                p.tries_since = Some(now);
            }
        }
    }

    /// B takes what was asked of the entry, one asker after the other.
    fn look_at_wants(&mut self, i: usize) {
        let in_order = self.entry(i).start == Start::InOrder;
        let r = &mut self.e[i];
        let mut idle = !r.had_turn && r.waits_since.is_none() && r.now.is_none();
        for want in std::mem::take(&mut r.wants).into_iter().flatten() {
            match want {
                // B refuses these.
                Want::Start if in_order => {}
                Want::Restart | Want::Stop if in_order && idle => {}
                Want::Stop if idle => {}
                Want::Start | Want::Restart => (r.stay, idle) = (false, false),
                Want::Stop => {
                    r.stay = true;
                    if self.restarts.borrow_mut().remove(&i).is_some() {
                        // It calls off a restart that was to come.
                        r.over = true;
                    }
                }
                Want::Fault => {}
            }
        }
    }

    /// From here on nobody asks for anything, every call is answered, and
    /// only the processes that run do what they had in mind.
    fn settle(&mut self) {
        self.quiet = true;
        self.stepped = self.now;
        self.rest = if self.rng.percent(50) {
            Rest::Still
        } else {
            Rest::Well
        };
        for p in self.e.iter_mut().filter_map(|r| r.now.as_mut()) {
            p.old = true;
        }
        let rest = self.rest;
        self.note(format_args!("the rest is {rest:?}"));
    }

    fn is_up(&self, i: usize) -> bool {
        self.ending != Some(i) && self.e[i].now.as_ref().is_some_and(|p| p.seen.up)
    }

    /// Whether the boot goes on without `i` if there is nothing for it to do.
    fn is_spared(&self, i: usize) -> bool {
        self.keyed == Some((i, true))
    }

    /// Whether nobody has asked for the entry, which starts on request.
    fn is_unasked(&self, i: usize) -> bool {
        let r = &self.e[i];
        let idle = !r.had_turn && r.waits_since.is_none() && r.now.is_none();
        idle && self.entry(i).start == Start::OnRequest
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
        let needed = e.grants.iter().filter(|g| !g.start_without);
        let grants = needed.map(|g| self.place(&g.manager));
        let offers = e
            .routes
            .iter()
            .filter_map(|r| Some(self.place(&r.offer?.by)));
        grants.chain(offers).collect()
    }

    /// Checks that `i` may start: each wait holds, or is over.
    fn check_waits(&self, i: usize) {
        let since = self.e[i].waits_since.expect("it wasn't waiting to start");
        // A last start waits for nobody but its managers.
        for w in self.entry(i).waits.iter().filter(|_| !self.halted) {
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
                    let within = u64::from(e.ready_within_ms);
                    let spared =
                        self.is_spared(i) && self.is_unasked(j) && self.now >= since + within;
                    assert!(
                        self.is_up(j) || r.over || given_up || spared,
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
        if let Step::Arm { run, .. } | Step::Pet { run, .. } | Step::Disarm { run, .. } = step {
            let outcome = self.ask_dog(step, run);
            self.note(format_args!("  -> {outcome:?}"));
            return outcome;
        }
        self.check_step(step);
        if let Step::Alive { run, .. } = step {
            let outcome = self.alive(run.entry);
            self.note(format_args!("  -> {outcome:?}"));
            return outcome;
        }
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
        let hangs = self.hangs_at(step);
        let (took, late) = self.within(step, if hangs { u64::MAX } else { took });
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
        let is_needed = |w: &World| match step {
            Step::Mint { client, grant, .. } | Step::Allow { client, grant, .. } => {
                let g = w.entry(client).grants.iter().nth(grant);
                g.is_some_and(|g| !g.start_without)
            }
            _ => true,
        };
        let again = self.gives_again(step).is_some() && is_needed(self);
        if outcome == Outcome::NoAnswer && again {
            let r = &mut self.e[step.entry()];
            r.ungranted += 1;
            r.ungranted_most += 1;
        }
        if matches!(step, Step::Spawn { .. }) {
            // The process runs before the step returns.
            self.pass(before + took);
        }
        self.note(format_args!("  -> {outcome:?}"));
        outcome
    }

    /// Whether B may arm the watchdog, if that has just changed.
    fn may_arm(&mut self) -> Option<bool> {
        let now = self.now;
        let dog = self.dog.as_mut()?;
        dog.may_from.take_if(|at| now >= *at)?;
        dog.may = !dog.may;
        dog.asks = if dog.may { Asks::Arm } else { Asks::Disarm };
        dog.due = now;
        Some(dog.may)
    }

    /// B has looked at the cells: a new run of the driver that is up is to be
    /// armed, or disarmed. **While the driver answers, no pet comes late:** by
    /// no more than one step takes, and one thing that holds B up.
    fn look_at_dog<P: Policy>(&mut self, plan: &Plan<P>) {
        let now = self.now;
        let Some(mut dog) = self.dog else { return };
        let run = self.e[dog.entry].run;
        if !self.is_up(dog.entry) {
            return;
        }
        if dog.run != run {
            dog.run = run;
            // Somebody may have kept it away for long. `tests/watchdog.rs` has
            // what goes on by itself.
            dog.fed = dog.fed.map(|_| now);
            dog.asks = if dog.may { Asks::Arm } else { Asks::Disarm };
            (dog.due, dog.unanswered) = (now, 0);
        }
        self.dog = Some(dog);
        let stuck = plan.stuck(now).is_some();
        if stuck {
            *self.kinds.entry("stuck").or_default() += 1;
        }
        // A run that left a call of anybody's unanswered is to end, and is
        // called no more. Its end may have to wait for another's.
        let failed = self.e[dog.entry].now.as_ref().is_some_and(|p| p.failed);
        let gives = match dog.asks {
            Asks::Arm | Asks::Pet => !self.halted && !stuck,
            Asks::Disarm => true,
            Asks::Nothing => false,
        };
        // The longest step, and the longest hold.
        let late = 4_000 + 3_300;
        assert!(
            !gives || failed || now <= dog.due + late,
            "no {:?} since {}",
            dog.asks,
            dog.due
        );
        let starves = dog.fed.is_some_and(|at| now >= at + 2 * dog.timeout);
        assert!(
            !starves || !gives || dog.unanswered > 0,
            "a healthy node is reset"
        );
    }

    /// The watchdog's driver is asked for something. Most answer at once.
    fn ask_dog(&mut self, step: Step, run: Run) -> Outcome {
        let from = self.now;
        let within = 1_000;
        let mut dog = self.dog.expect("there is no watchdog");
        let i = dog.entry;
        assert!(
            self.is_up(i)
                && run
                    == Run {
                        entry: i,
                        run: self.e[i].run
                    }
        );
        assert!(from >= dog.due, "{step:?} before {}", dog.due);
        let asks = match step {
            Step::Arm { timeout_ms, .. } => {
                assert_eq!(u64::from(timeout_ms), dog.timeout);
                Asks::Arm
            }
            Step::Pet { .. } => Asks::Pet,
            _ => Asks::Disarm,
        };
        assert_eq!(asks, dog.asks);
        assert!(
            !self.halted || asks == Asks::Disarm,
            "a pet in a node that is to reboot"
        );
        // A row goes on for 15 s, or 60 s with what holds B up in between.
        let most = if self.holds.is_some() { 60 } else { 18 };
        assert!(dog.unanswered < most, "e{i} never answers, and isn't ended");
        let hangs = dog.hangs.is_some_and(|(at, _)| from >= at) && !self.quiet;
        let (mut answers, took) = match self.rng.below(40) {
            _ if self.quiet => (true, 0),
            _ if hangs => (false, within),
            0 => (false, within),
            1..=6 => (true, self.rng.below(within)),
            _ => (true, 0),
        };
        // One that nobody answered may have been done all the same.
        let done = answers || self.rng.percent(30);
        self.pass(from + took);
        if self.instance(i).stopped {
            answers = false;
            self.pass(from + within);
        }
        let mut outcome = Outcome::Done;
        match asks {
            Asks::Arm if dog.refuses => outcome = Outcome::Refused(1),
            Asks::Pet if dog.fed.is_none() => outcome = Outcome::Refused(2),
            Asks::Arm | Asks::Pet if done => dog.fed = Some(self.now),
            Asks::Disarm if done => dog.fed = None,
            _ => {}
        }
        if answers {
            dog.unanswered = 0;
            (dog.asks, dog.due) = match (asks, outcome) {
                (Asks::Disarm, _) => (Asks::Nothing, 0),
                (Asks::Arm, Outcome::Refused(_)) => (Asks::Disarm, self.now),
                (_, Outcome::Refused(_)) => (Asks::Arm, self.now),
                _ => (Asks::Pet, from + dog.timeout / 4),
            };
            // Something else turned it off.
            if self.rng.percent(2) {
                dog.fed = None;
            }
        } else {
            dog.unanswered += 1;
            dog.due = from + within;
            outcome = [Outcome::NoAnswer, Outcome::Failed(5)][usize::from(took == 0)];
        }
        self.dog = Some(dog);
        outcome
    }

    /// The entry is asked whether it still answers. Most do at once.
    fn alive(&mut self, i: usize) -> Outcome {
        let from = self.now;
        let within = 1_000;
        let mute = self.mute.is_some_and(|(m, at)| m == i && from >= at);
        let (mut outcome, took) = match self.rng.below(50) {
            _ if self.quiet => (Outcome::Done, 0),
            _ if mute => (Outcome::NoAnswer, within),
            // One long turn, and a session that is closed for once.
            0 => (Outcome::NoAnswer, within),
            1 => (Outcome::Failed(5), 0),
            2..=9 => (Outcome::Done, self.rng.below(within)),
            _ => (Outcome::Done, 0),
        };
        self.pass(from + took);
        if self.instance(i).stopped {
            // Nobody is left to answer.
            outcome = Outcome::NoAnswer;
            self.pass(from + within);
        }
        let now = self.now;
        let liveness = self.liveness(i).expect("nobody asks it");
        let busy = self.busy;
        let p = self.instance(i);
        let since = p.silent.filter(|&(_, _, over)| from <= over + 250);
        let (since, silent) = since.map_or((from, 0), |(since, n, _)| (since, n));
        if outcome == Outcome::Done {
            (p.silent, p.silence) = (None, None);
            p.ask_due = Some(from + liveness / 4);
            return outcome;
        }
        let over = now.max(from + within);
        p.silent = Some((since, silent + 1, over));
        p.ask_due = Some(over);
        let all = p.silence.get_or_insert(Silence {
            asks: 0,
            since: (from, busy),
            own: 0,
        });
        all.asks += 1;
        all.own += now - from;
        let in_a_row = silent + 1 >= 3 && now - since >= liveness;
        let in_all = all.asks * within >= 4 * liveness;
        p.failed = in_a_row || in_all;
        if in_all && !in_a_row {
            *self.kinds.entry("silent between the holds").or_default() += 1;
        }
        outcome
    }

    /// Something holds B up, if it is time.
    fn hold(&mut self) {
        let Some((long, after)) = self.holds.filter(|_| !self.quiet) else {
            return;
        };
        if self.now >= self.held_next {
            self.pass(self.now + long);
            self.busy += long;
            self.held_next = self.now + after;
        }
    }

    /// No server that is up has been silent for too long, whatever else B did.
    fn check_silence(&self) {
        for i in (0..self.e.len()).filter(|&i| self.is_up(i)) {
            let silence = self.e[i].now.as_ref().and_then(|p| p.silence);
            let (Some(all), Some(liveness)) = (silence, self.liveness(i)) else {
                continue;
            };
            let (at, busy) = all.since;
            let elsewhere = self.busy - busy - all.own;
            let silent = self.now - at - elsewhere;
            assert!(
                silent < 4 * liveness + 1_000,
                "e{i} is silent for {silent} ms, and lives"
            );
        }
    }

    /// Whether the node can't go on without it: not the watchdog's driver in a
    /// boot that may not arm the watchdog.
    /// Whether the node has fewer cores than the entry needs.
    fn is_left_out(&self, i: usize) -> bool {
        let needs = self.entry(i).fewest_cores;
        self.cores.is_some_and(|online| online < needs.into())
    }

    fn is_critical(&self, i: usize) -> bool {
        self.entry(i).critical && !self.dog.is_some_and(|d| d.entry == i && !d.may)
    }

    fn liveness(&self, i: usize) -> Option<u64> {
        self.entry(i).liveness_ms.map(u64::from)
    }

    /// The manager that a step asks to give a running client its grants again.
    fn gives_again(&self, step: Step) -> Option<usize> {
        match step {
            Step::Mint {
                client, manager, ..
            }
            | Step::Allow {
                client, manager, ..
            } if self.starting != Some(client) => Some(manager),
            _ => None,
        }
    }

    /// Whether it is the one that never gets its answer.
    fn hangs_at(&self, step: Step) -> bool {
        let asked = self.gives_again(step).map(|m| (m, step.entry()));
        asked.is_some() && asked == self.hangs && !self.quiet
    }

    /// Whether every running client has its answers from every manager that is
    /// up.
    fn all_granted(&self) -> bool {
        (0..self.e.len()).all(|i| {
            let running = self.e[i].now.as_ref().is_some_and(|p| p.spawned);
            let ended = self.e[i].now.as_ref().is_some_and(|p| p.seen.ended);
            let e = self.entry(i);
            !running
                || ended
                || e.grants.iter().enumerate().all(|(n, g)| {
                    let m = self.place(&g.manager);
                    let number = aspis_boot::badge::grant_number(i, n).unwrap();
                    let manager = self.e[m].now.as_ref().filter(|_| self.is_up(m));
                    manager.is_none_or(|p| {
                        let allowed = p.table.get(&number).map(HashSet::len);
                        allowed == Some(g.allows.len()) || p.refused.contains(&number)
                    })
                })
        })
    }

    /// Ends the rows of the running clients whose managers are all up, if
    /// every client has its answers. `waits` says that B waits.
    fn count_grants(&mut self, waits: bool) {
        if !self.all_granted() {
            return;
        }
        for i in 0..self.e.len() {
            let e = self.entry(i);
            let mut needed = e.grants.iter().filter(|g| !g.start_without);
            let up = needed.all(|g| self.is_up(self.place(&g.manager)));
            if up && self.e[i].now.as_ref().is_some_and(|p| p.spawned) {
                self.e[i].ungranted = 0;
                if waits {
                    self.e[i].ungranted_most = 0;
                }
            }
        }
    }

    /// How many restarts the entry's bound allows.
    fn restarts_of(&self, i: usize) -> u32 {
        let bound = self.entry(i).restart_bound;
        bound.unwrap_or(DEFAULT_BOUND).restarts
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
        if let Step::Mint { grant, at, .. }
        | Step::Allow { grant, at, .. }
        | Step::EndSessionsAt { grant, at, .. } = step
        {
            let g = self.entry(i).grants.iter().nth(grant).unwrap();
            let manager = self.entry(self.place(&g.manager));
            let served = manager.serves.iter().find(|s| s.name == g.endpoint);
            assert_eq!(Some(at), served.map(|s| s.serves_at), "{step:?}");
        }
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
                // What it got for good. A page with a key isn't.
                let for_good = [Resource::Seed, Resource::Pool];
                let e = self.entry(i);
                let is = e.routes.iter().any(|r| for_good.contains(&r.resource));
                assert!(is, "e{i}");
            }
            // B may not have seen yet that it has ended.
            Step::Fault(run) => {
                let p = self.e[i].now.as_ref().expect("it runs");
                assert!(p.spawned && !p.seen.ended && p.undone == 0);
                assert_eq!(run.run, self.e[i].run);
                assert!(self.ending.is_none(), "another end is under way");
            }
            Step::Alive { run, within_ms } => {
                assert!(self.starting.is_none() && self.ending.is_none());
                assert!(self.is_up(i) && run.run == self.e[i].run && within_ms == 1_000);
                let p = self.e[i].now.as_ref().expect("it runs");
                assert!(!p.failed, "e{i} didn't answer in time, and isn't ended");
                let due = p.ask_due.expect("it isn't ready, for the log");
                assert!(self.now >= due, "it is asked before {due}");
                // No other is, while one leaves its asks unanswered.
                let first = |r: &Record| {
                    let p = r.now.as_ref();
                    p.is_some_and(|p| p.silent.is_some() && p.ask_due <= Some(self.now))
                };
                let waits = (0..self.e.len()).any(|j| self.is_up(j) && first(&self.e[j]));
                assert!(!waits || p.silent.is_some(), "another one goes before");
            }
            // The client of what is owed hasn't started again.
            Step::CloseSession { .. } | Step::EndSessionsAt { .. } if !self.starts => {
                assert!(self.starting.is_none() && self.ending.is_none());
                assert!(self.e[i].now.is_none());
                let which = match step {
                    Step::CloseSession { route, .. } => (false, route),
                    Step::EndSessionsAt { grant, .. } => (true, grant),
                    _ => unreachable!(),
                };
                let owed = self.e[i].owes.iter().find(|o| (o.0, o.1) == which);
                let since = owed.expect("it had its answer").4;
                assert!(self.now >= since + OWED_RETRY_MS, "too soon");
                *self.kinds.entry("owed, and it never started").or_default() += 1;
            }
            // Everything else is part of a start: what the last run's end
            // still owes comes first.
            _ => {
                let last = self.last_starts.contains(&i);
                assert!(!self.halted || last, "a start goes on after a critical end");
                assert!(self.ending.is_none(), "a start goes on during an end");
                assert!(!self.is_left_out(i), "e{i} has too few cores");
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
            Step::Arm { .. } | Step::Pet { .. } | Step::Disarm { .. } => {
                unreachable!("ask_dog has them")
            }
            Step::Check { .. } => {
                assert!(!self.e[i].checked, "checked twice");
                if fails {
                    return failed;
                }
                self.e[i].checked = true;
            }
            Step::MintOwn {
                grant,
                manager,
                first,
                ..
            } => {
                let g = self.entry(i).grants.iter().nth(grant).unwrap();
                assert!(g.start_without && self.place(&g.manager) == manager);
                assert_eq!(first, !self.e[manager].lasting, "{step:?}");
                if fails {
                    return failed;
                }
                if self.e[manager].now.is_none() {
                    *self.kinds.entry("made before its manager").or_default() += 1;
                }
                self.e[manager].lasting = true;
                assert!(self.e[i].own.insert(grant), "made twice");
            }
            Step::MakeJob { run, first } => {
                assert_eq!(first, !self.e[i].lasting, "{step:?}");
                let last = self.e[i].run;
                assert_eq!(run.run, last + 1, "runs count one by one");
                assert!(run.run <= MAX_RUN && self.runs.insert((i, run.run)));
                assert!(self.e[i].now.is_none(), "it has a job already");
                self.e[i].run = run.run;
                if fails {
                    return failed;
                }
                self.e[i].lasting = true;
                let [job, cache] = numbers(i, run.run);
                self.row(i).register(run.run, job);
                self.row(i).register_cache(run.run, cache);
                let calls = if self.rng.percent(15) && !self.quiet {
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
                let with = self.with(i);
                let told = self.told;
                let p = self.instance(i);
                p.with = with;
                p.restores = told;
                assert!(p.adopted && p.issued && !p.spawned);
                p.spawned = true;
                p.since = Some(now);
                p.deeds = deeds;
                *self.started.entry((i, run.run)).or_default() += 1;
                if self.slotted == Some(i) && run.run > 1 {
                    *self.kinds.entry("a key service ran again").or_default() += 1;
                }
                self.starting = None;
                self.e[i].waits_since = None;
                self.e[i].said = now;
                if self.last_starts.remove(&i) {
                    let kind = match self.ran_on.remove(&i) {
                        true => "started again in a node that stays",
                        false => "started in a node that stays",
                    };
                    *self.kinds.entry(kind).or_default() += 1;
                    if self.asked_late.remove(&i) {
                        *self.kinds.entry("asked for just before").or_default() += 1;
                    }
                }
            }
            Step::DropGiven { .. } => {}
            Step::Alive { .. } => unreachable!("it takes its own time"),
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
                let told = self.told;
                let p = self.instance(i);
                p.restored = told > p.restores;
                let ended = p.ended;
                return Outcome::Exit(ended.flatten());
            }
            Step::EndSessions(_) => self.instance(i).issued = false,
            Step::CloseSession { route, by, .. } => {
                let run = self.e[i].duplicates.get(&route).copied();
                assert_eq!(run, Some(self.e[by].run), "no such duplicate");
                let last = self.lets_go(i);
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
                let last = self.lets_go(i);
                self.owe((true, grant, manager), i, !answered && !last);
                if !answered {
                    return Outcome::NoAnswer;
                }
            }
            Step::Teardown(run) => {
                let p = self.instance(i);
                assert!(p.spawned && !p.adopted && !p.issued);
                p.spawned = false;
                *self.torn_down.entry((i, run.run)).or_default() += 1;
                self.torn = Some(i);
            }
            Step::EndJob(run) => {
                let p = self.instance(i);
                assert!(p.stopped && !p.spawned && !p.adopted && !p.issued);
                let with = std::mem::take(&mut p.with);
                let (failed, exit) = (p.says_failed.is_some(), p.ended);
                let restored = p.restored;
                self.restored.insert(i, restored);
                self.said_failed.insert(i, failed);
                if failed && exit == Some(Some(0)) {
                    *self.kinds.entry("said failed, exit 0").or_default() += 1;
                }
                let outlived = self.is_outlived(&with);
                self.outlived.insert(i, (with, outlived));
                *self.jobs_ended.entry((i, run.run)).or_default() += 1;
                self.e[i].now = None;
            }
        }
        Outcome::Done
    }

    /// Whether an end of `i` that has no answer now is let go, as at its next
    /// start. Else it is asked again. A start that fails is undone, and that is
    /// an end.
    fn lets_go(&self, i: usize) -> bool {
        self.starting == Some(i) && self.ending != Some(i)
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

    /// The managers with whose runs of now `i` starts again.
    fn with(&self, i: usize) -> Vec<(usize, u16)> {
        let e = self.entry(i);
        let with = e.grants.iter().filter(|g| g.restart_with);
        let with = with.map(|g| self.place(&g.manager));
        // An offered session can't be bound again without a grant.
        let offers = e.routes.iter().filter_map(|r| Some(r.offer?.by));
        let alone = offers.filter(|by| !e.grants.iter().any(|g| g.manager == *by));
        let alone = alone.map(|by| self.place(&by));
        let alone = alone.filter(|_| e.class == Class::Restart);
        with.chain(alone).map(|m| (m, self.e[m].run)).collect()
    }

    /// Whether a manager that `with` names isn't up on its run any more.
    fn is_outlived(&self, with: &[(usize, u16)]) -> bool {
        with.iter()
            .any(|&(m, run)| !self.is_up(m) || self.e[m].run != run)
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
            if g.start_without {
                assert!(self.e[i].own.contains(&n), "grant {n} of e{i}");
                continue;
            }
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
            Line::NeverReady { run, .. } => {
                let i = run.entry;
                let last = self.last_starts.contains(&i);
                assert!(!self.halted || last, "ended for good");
                let p = self.e[i].now.as_ref().expect("it runs");
                assert!(!self.is_up(i) && !p.seen.waits, "it is up, or waits");
                assert!(self.entry(i).class != Class::Once, "a task takes its time");
                let within = 4 * u64::from(self.entry(i).ready_within_ms);
                let since = p.since.expect("it began");
                assert!(now >= since + within, "given up too soon");
            }
            Line::Lacks { entry, on } => {
                assert!(self.e[entry].now.is_none());
                self.e[entry].lacks = true;
                match on {
                    On::Ready(m) => assert!(self.needs(entry).contains(&m)),
                    On::Condition(c) => assert!(!self.holds(c)),
                }
            }
            Line::GivenUp {
                entry,
                critical,
                past,
            } => {
                assert_eq!(critical, self.is_critical(entry));
                if let Past::NotAnswering { .. } = past {
                    *self.kinds.entry("hung in a row").or_default() += 1;
                }
                self.e[entry].given_up = true;
            }
            Line::Lost { .. } => panic!("a line was lost"),
            Line::Ready { run } => {
                let liveness = self.liveness(run.entry);
                self.instance(run.entry).ask_due = liveness.map(|ms| now + ms / 4);
            }
            Line::Unanswering { run } => {
                let dog = self
                    .dog
                    .filter(|d| d.entry == run.entry && d.run == run.run);
                let silent = dog.is_some_and(|d| d.unanswered >= 3);
                let p = self.instance(run.entry);
                assert!(p.failed || silent, "it answered, or has more time");
                if p.silent.is_some_and(|(_, n, _)| n >= 3) {
                    *self.kinds.entry("mute, and ended").or_default() += 1;
                }
            }
            Line::Answered { run, after_ms, .. } => {
                let p = self.instance(run.entry);
                assert!(after_ms > p.longest, "it took longer before");
                p.longest = after_ms;
            }
            Line::NoWatchdog => {
                let dog = self.dog.expect("the manifest names one");
                assert!(self.complete && !self.e[dog.entry].had_turn);
            }
            Line::Stuck { entry, .. } => assert!(self.is_critical(entry)),
            Line::MayReset { entry } => {
                let dog = self.dog.expect("the manifest names one");
                // A driver that isn't started for want of cores disarms nothing.
                assert!(!dog.may || self.is_left_out(entry));
                assert!(dog.entry == entry && self.e[entry].over);
            }
            Line::Started { .. }
            | Line::Armed { .. }
            | Line::Disarmed { .. }
            | Line::CantArm { .. }
            | Line::WasOff { .. }
            | Line::Without { .. }
            | Line::Trouble { .. }
            | Line::Refused { .. } => {}
        }
    }

    /// An end is over: nothing of the run may be left.
    fn ended(&mut self, run: Run, how: How) {
        let i = run.entry;
        // A start that came to nothing was the last one. A run's end leaves the
        // start that comes after it.
        if self.torn.take() != Some(i) {
            self.last_starts.remove(&i);
        }
        assert!(self.e[i].now.is_none(), "a part of e{i} is left");
        assert_eq!(run.run, self.e[i].run);
        let class = self.entry(i).class;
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
        // A driver that hangs does so in some runs, or in all of them.
        if let Some(dog) = self
            .dog
            .as_mut()
            .filter(|d| d.entry == i && d.run == run.run)
            && how == How::Unanswering
            && dog.unanswered >= 3
        {
            *self.kinds.entry("its driver hung").or_default() += 1;
            let runs = dog.hangs.map_or(0, |(_, n)| n);
            dog.hangs = dog.hangs.filter(|_| runs > 1).map(|(at, n)| (at, n - 1));
        }
        let r = &mut self.e[i];
        r.had_turn = true;
        r.waits_since = None;
        r.succeeded = class == Class::Once && how == How::Exit(0);
        r.given_up = false;
        let failed = self.said_failed.remove(&i) == Some(true);
        assert!(!failed || how != How::Exit(0), "e{i} said that it failed");
        if let How::Ungranted(m) = how {
            assert!(self.needs(i).contains(&m));
            let most = self.e[i].ungranted_most;
            assert!(most > self.restarts_of(i), "e{i} is ended after {most}");
        }
        (self.e[i].ungranted, self.e[i].ungranted_most) = (0, 0);
        self.judged(run, how);
    }

    /// What the policy was told of an end, and what it said.
    fn judged(&mut self, run: Run, how: How) {
        let i = run.entry;
        let told = self.verdicts.borrow_mut().take();
        let (with, outlived) = self.outlived.remove(&i).unwrap_or_default();
        let restored = self.restored.remove(&i).unwrap_or_default();
        let Some((end, verdict)) = told else {
            assert_eq!(how, How::NotStarted(Why::NoMoreStarts));
            self.e[i].over = true;
            return;
        };
        assert_eq!((end.run, end.how), (run, how));
        assert_eq!(end.restored, restored, "e{i}");
        if how == How::Exit(RESTORED) && end.class == Class::Restart {
            let kind = match (restored, verdict) {
                (true, Verdict::Restart { after_ms: 0 }) => "restored, and free",
                (false, Verdict::Restart { .. }) => "restored, it says",
                _ => "restored, and given up",
            };
            *self.kinds.entry(kind).or_default() += 1;
        }
        assert!(!outlived || end.with_manager, "e{i} is blamed for its end");
        assert_eq!(end.spared, self.is_spared(i));
        // Nobody asked for what it needs. That is said, or the boot goes on
        // without what may be missing.
        if let How::NotStarted(Why::Manager(m)) = how
            && self.is_unasked(m)
        {
            let passed_over = self.entry(m).on_late == OnLate::GoOn;
            assert!(passed_over || end.spared, "e{i} should wait for e{m}");
            if !passed_over {
                *self.kinds.entry("spared, without a driver").or_default() += 1;
            }
        }
        let own = end.asked == AskedFor::Nothing && !end.with_manager;
        // Without a store there is no key service, and that is no failure.
        if let How::NotStarted(Why::Manager(m)) = how
            && self.slotted == Some(i)
            && self.is_spared(m)
            && own
        {
            assert_eq!(verdict, Verdict::GoOn, "e{i} has no store");
            *self.kinds.entry("no store, no key service").or_default() += 1;
            if self.is_critical(i) {
                *self.kinds.entry("the same of a critical one").or_default() += 1;
            }
        }
        let idle = how == How::Exit(NOTHING_TO_DO) && end.spared && !end.was_up && own;
        if idle {
            assert_eq!(verdict, Verdict::GoOn, "there is nothing for e{i}");
            *self.kinds.entry("spared, with nothing to do").or_default() += 1;
        } else if how == How::Exit(NOTHING_TO_DO) && self.is_critical(i) && own {
            assert_ne!(verdict, Verdict::GoOn, "e{i} has something to do");
            *self.kinds.entry("nothing to do, a failure").or_default() += 1;
        }
        self.e[i].idle = idle;
        if end.with_manager && !outlived {
            self.must_end.push(with);
        }
        // A manager that leaves a call unanswered is to blame for that start.
        match how {
            How::NotStarted(Why::NoAnswer(_)) => assert!(end.unanswered, "e{i} is blamed"),
            How::NotStarted(Why::Step(..)) => {}
            _ => assert!(!end.unanswered, "e{i} was started"),
        }
        if end.asked != AskedFor::Nothing {
            self.e[i].asked_ends += 1;
            let r = &self.e[i];
            assert!(r.asked_ends <= r.wishes, "nobody asked for it");
        }
        let too_few = matches!(how, How::NotStarted(Why::TooFewCores(_)));
        if too_few {
            assert!(self.is_left_out(i), "e{i} has the cores that it needs");
            if own {
                assert_eq!(verdict, Verdict::GoOn, "no restart brings a core");
            }
            if self.is_critical(i) {
                *self.kinds.entry("critical, and left out").or_default() += 1;
            }
        }
        let waits = matches!(how, How::NotStarted(Why::Manager(_) | Why::Condition(_)));
        let fine = end.asked != AskedFor::Nothing
            || waits
            || too_few
            || idle
            || end.unanswered
            || self.e[i].succeeded;
        if self.is_critical(i) && !fine {
            assert_ne!(verdict, Verdict::GoOn, "a critical end came to nothing");
        }
        if self.e[i].stay && self.restarts.borrow_mut().remove(&i).is_some() {
            *self.kinds.entry("a restart called off").or_default() += 1;
        }
        self.e[i].over = !self.restarts.borrow().contains_key(&i);
        if end.with_manager {
            *self.kinds.entry("with its manager").or_default() += 1;
        }
    }

    /// Follows the plan's view of who waits to start, and checks it: an
    /// in-order entry gets its turn after the one before.
    fn follow<P: Policy>(&mut self, plan: &Plan<P>) {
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
    fn follow_turns<P: Policy>(&mut self, plan: &Plan<P>) {
        for i in 0..self.e.len() {
            let state = plan.view(i).unwrap().state;
            let begun = matches!(state, State::Waiting | State::Starting | State::Ending);
            if !begun || self.e[i].waits_since.is_some() || self.e[i].now.is_some() {
                continue;
            }
            if !self.e[i].had_turn && self.entry(i).start == Start::InOrder && !self.halted {
                for j in 0..i {
                    let earlier = self.entry(j).start == Start::InOrder;
                    assert!(!earlier || self.e[j].had_turn, "e{i} before e{j}");
                }
            }
            self.e[i].waits_since = Some(self.now);
            self.e[i].said = self.now;
            self.e[i].over = false;
            self.e[i].given_up = false;
            self.e[i].idle = false;
            if std::mem::take(&mut self.e[i].lacks) {
                *self.kinds.entry("back, after what it lacked").or_default() += 1;
            }
            self.restarts.borrow_mut().remove(&i);
        }
    }

    /// The boot stopped for the end of the entry `cause`, and the node stays as
    /// it is.
    fn stays(&mut self, cause: usize) {
        let runs = |r: &Record| r.now.as_ref().is_some_and(|p| p.spawned);
        let left = self.for_key.iter().copied().filter(|&i| i != cause);
        self.last_starts = left.collect();
        let ran = self.last_starts.iter().copied();
        self.ran_on = ran.filter(|&i| runs(&self.e[i])).collect();
        self.asked_late.retain(|i| self.last_starts.contains(i));
    }

    /// In half of the cases, somebody asks for what starts on request between
    /// the line that the boot stopped and the root server's word that the node
    /// stays. The plan refuses it, and the model remembers it.
    fn ask_late(&mut self) {
        let on_request = |&i: &usize| self.entry(i).start == Start::OnRequest;
        let who: Vec<usize> = self.for_key.iter().copied().filter(on_request).collect();
        for i in who {
            if self.rng.percent(50) {
                self.ask(i, Asker::Monitor, Want::Start);
                self.note(format_args!("e{i} is asked for just before the node stays"));
                self.asked_late.insert(i);
            }
        }
        self.look();
    }

    /// B waits, with nothing left to do. So nothing that can start is
    /// left, and whatever waits has a line, now or to come.
    fn check_wait<P: Policy>(&self, plan: &Plan<P>, until: Option<u64>) {
        assert!(self.starting.is_none() && self.ending.is_none());
        assert!(until.is_none_or(|u| u > self.now), "a wait that is over");
        self.check_policy(until);
        self.check_silence();
        if let Some(dog) = self.dog.filter(|d| self.is_up(d.entry) && !self.halted) {
            let wakes = until.is_some_and(|u| u <= dog.due);
            let calm = dog.asks == Asks::Nothing || plan.stuck(self.now).is_some();
            assert!(wakes || calm, "a pet is due at {}, not {until:?}", dog.due);
        }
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
            if let Some(due) = p.ask_due.filter(|_| self.is_up(i)) {
                let wakes = until.is_some_and(|u| u <= due);
                assert!(wakes, "e{i} is to be asked at {due}, not {until:?}");
            }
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
        for &i in &self.last_starts {
            let idle = plan.view(i).unwrap().state == State::Idle;
            let asked_for = self.entry(i).start == Start::InOrder || self.asked_late.contains(&i);
            let runs = self.e[i].now.as_ref().is_some_and(|p| p.spawned);
            let waits = !self.needs(i).into_iter().all(|m| self.is_up(m));
            let fine = idle && !asked_for || runs || self.e[i].stay || waits;
            assert!(fine, "e{i} has a start left");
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

    /// What the policy promises when B waits.
    fn check_policy(&self, until: Option<u64>) {
        for with in &self.must_end {
            let gone = |&(m, run): &(usize, u16)| self.e[m].run != run || self.e[m].now.is_none();
            assert!(with.iter().any(gone), "none of {with:?} is gone");
        }
        for (i, r) in self.e.iter().enumerate() {
            let Some(p) = &r.now else { continue };
            assert!(!self.is_outlived(&p.with), "e{i} outlives its manager");
            assert!(!p.seen.cut_off, "e{i} is cut off, and runs");
            if self.halted && !self.last_starts.contains(&i) {
                continue;
            }
            assert!(p.seen.says_failed.is_none(), "e{i} failed, and runs");
            let ungranted = r.ungranted;
            let most = self.restarts_of(i);
            let few = ungranted <= most || self.halted;
            assert!(few, "e{i} has had {ungranted} hung managers");
            let task = self.entry(i).class == Class::Once;
            if !self.is_up(i) && !task && !p.seen.waits {
                let within = 4 * u64::from(self.entry(i).ready_within_ms);
                let at = p.tries_since.expect("B has seen it") + within;
                let wakes = until.is_some_and(|u| u <= at);
                assert!(self.now < at && wakes, "e{i} is never given up");
            }
        }
    }

    /// The plan is at rest, and every process that started since nobody
    /// meddles is well. So what can be up is up.
    fn check_well(&self) {
        // From the first on: what an entry needs is earlier, or starts on
        // request.
        let mut away: HashSet<usize> = HashSet::new();
        for _ in 0..self.e.len() {
            for (i, r) in self.e.iter().enumerate() {
                let e = self.entry(i);
                let conditions = e.waits.iter().filter_map(|w| match w {
                    Wait::Condition(n) => self.m.conditions.iter().find(|c| c.name == n),
                    Wait::Ready(_) => None,
                });
                let makers = conditions.map(|c| self.place(&c.entry));
                let lacks = self.needs(i).into_iter().chain(makers);
                // Nobody waits for one whose turn came, and that this node
                // leaves out.
                let holds =
                    |m: &usize| !self.is_left_out(*m) || self.entry(*m).start == Start::OnRequest;
                let waits = e.waits.iter().filter_map(|w| match w {
                    Wait::Ready(n) => Some(self.place(&n)).filter(holds),
                    Wait::Condition(_) => None,
                });
                let asked = e.start == Start::InOrder || r.had_turn;
                let task = e.class == Class::Once;
                // One that ran before may say that it waits, or never meet a
                // condition.
                let old = r.now.as_ref().is_some_and(|p| p.old);
                let reason = self.is_left_out(i)
                    || r.stay
                    || r.given_up
                    || r.idle
                    || !asked
                    || task
                    || old
                    || lacks.chain(waits).any(|m| away.contains(&m));
                if reason {
                    away.insert(i);
                }
            }
        }
        // An entry before it in order may hold the boot, or have no turn.
        let first = (0..self.e.len())
            .filter(|&i| self.entry(i).start == Start::InOrder)
            .find(|&i| away.contains(&i) && !self.is_left_out(i));
        for (i, r) in self.e.iter().enumerate() {
            let turn = r.had_turn || first.is_none_or(|f| i < f);
            if turn && !away.contains(&i) {
                assert!(self.is_up(i), "e{i} is away for no reason");
            }
        }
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
const KINDS: [&str; 65] = [
    "critical, and left out",
    "not started: cores",
    "restored, and free",
    "restored, it says",
    "no store, no key service",
    "the same of a critical one",
    "a key service ran again",
    "spared, without a driver",
    "spared, with nothing to do",
    "nothing to do, a failure",
    "hung in a row",
    "may still reset",
    "armed",
    "armed by a second run",
    "disarmed",
    "can't be armed",
    "wasn't armed",
    "no watchdog",
    "its driver hung",
    "silent between the holds",
    "answered",
    "mute, and ended",
    "ungranted",
    "said failed, exit 0",
    "at rest",
    "at rest, and all is well",
    "back, after what it lacked",
    "never ready",
    "lacks a manager",
    "lacks a condition",
    "given up",
    "given up, critical",
    "failed",
    "cut off",
    "with its manager",
    "made before its manager",
    "a restart called off",
    "made to fault",
    "started in a node that stays",
    "started again in a node that stays",
    "asked for just before",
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
            How::Failed(_) => "failed",
            How::CutOff => "cut off",
            How::Ungranted(_) => "ungranted",
            How::NotStarted(why) => match why {
                Why::Manager(_) => "not started: manager",
                Why::Condition(_) => "not started: condition",
                Why::TooFewCores(_) => "not started: cores",
                Why::Step(..) => "not started: step",
                Why::NoAnswer(_) => "not started: no answer",
                Why::NoMoreStarts => "not started: no more",
                // `plan.rs` counts to the last run.
                Why::RunsUsedUp => "not started: runs used up",
            },
        },
        Line::Unanswering { .. } => "no answer",
        Line::NeverReady { .. } => "never ready",
        Line::Answered { .. } => "answered",
        Line::Lacks { on, .. } => match on {
            On::Ready(_) => "lacks a manager",
            On::Condition(_) => "lacks a condition",
        },
        Line::GivenUp { critical, .. } => match critical {
            true => "given up, critical",
            false => "given up",
        },
        Line::Trouble { .. } => "trouble",
        Line::Halted { .. } => "halted",
        Line::Stuck { .. } => "stuck, says a line",
        Line::Armed { run, .. } if run.run > 1 => "armed by a second run",
        Line::Armed { .. } => "armed",
        Line::Disarmed { .. } => "disarmed",
        Line::CantArm { .. } => "can't be armed",
        Line::WasOff { .. } => "wasn't armed",
        Line::NoWatchdog => "no watchdog",
        Line::MayReset { .. } => "may still reset",
        Line::Refused { .. } => "refused",
        Line::Complete { .. } => "complete",
        Line::Lost { .. } => "lost",
    }
}

/// In some runs, picks a manager that never gives one of its running clients
/// its grants again. Its own bound forgets fast, so that the client's counts.
fn hang_for_one(w: &mut World) {
    let mut entries: Vec<Entry<'static>> = w.m.entries.iter().collect();
    let mut pairs = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let plain = e.grants.iter().filter(|g| !g.restart_with);
        pairs.extend(plain.map(|g| (w.place(&g.manager), i)));
    }
    if pairs.is_empty() || !w.rng.percent(40) {
        return;
    }
    let (manager, client) = pairs[w.rng.below(pairs.len() as u64) as usize];
    let bound = |restarts, window_ms, backoff_ms| {
        Some(RestartBound {
            restarts,
            window_ms,
            backoff_ms,
        })
    };
    entries[manager].restart_bound = bound(8, 5_100, 10);
    entries[client].restart_bound = bound(1 + w.rng.below(3) as u32, 60_000, 100);
    w.m.entries = seq(entries);
    w.hangs = Some((manager, client));
    w.note(format_args!("e{manager} never grants to e{client} again"));
}

/// In one run of ten, has the root server ask some entries whether they still
/// answer. From some time on one of them doesn't, in any of its runs.
fn mute_one(w: &mut World, seed: u64) {
    // A generator of its own, so that the other boots stay what they were.
    let mut rng = Rng::new(seed ^ 0xa11e);
    let mut entries: Vec<Entry<'static>> = w.m.entries.iter().collect();
    // The question comes on the entry's offer number 0, which another entry
    // may have here.
    let routes = entries.iter().flat_map(|e| e.routes.iter());
    let taken = routes.filter_map(|r| r.offer).filter(|o| o.number == 0);
    let taken: HashSet<usize> = taken.map(|o| w.place(&o.by)).collect();
    let free: Vec<usize> = (0..entries.len()).filter(|i| !taken.contains(i)).collect();
    if free.is_empty() || !rng.percent(10) {
        return;
    }
    let mute = free[rng.below(free.len() as u64) as usize];
    for i in free {
        let e = &mut entries[i];
        if i == mute || rng.percent(50) {
            e.lifecycle = true;
            e.stop_within_ms = 100;
            e.liveness_ms = Some(4_000 + rng.below(12_000) as u32);
        }
    }
    w.m.entries = seq(entries);
    assert!(passes(&w.m), "the manifest passes the checks");
    let expected = w.m.entries.iter().map(|e| Expected::of(&w.m, &e.name));
    w.expected = expected.collect();
    let from = rng.below(120_000);
    w.mute = Some((mute, from));
    if rng.percent(50) {
        let often = [
            (2_000, 5_000),
            (300, 3_700),
            (260 + rng.below(3_000), 1_500),
        ];
        w.holds = Some(often[rng.below(3) as usize]);
    }
    w.note(format_args!("e{mute} answers no more, from {from} on"));
}

/// In one run of three, one of the entries gets the page with the disk's key,
/// and in two of three of those the boot stub had none to hand over. It may
/// find in any of its runs that there is nothing for it to do.
fn key_one(w: &mut World, seed: u64) {
    let mut rng = Rng::new(seed ^ 0xd15c);
    let mut entries: Vec<Entry<'static>> = w.m.entries.iter().collect();
    if entries.is_empty() || !rng.percent(33) {
        return;
    }
    // Rather one with a grant on an entry that somebody must ask for.
    let on_request = |m: usize| w.entry(m).start == Start::OnRequest;
    let asks = |e: &Entry<'_>| e.grants.iter().any(|g| on_request(w.place(&g.manager)));
    let picked: Vec<usize> = (0..entries.len()).filter(|&i| asks(&entries[i])).collect();
    let i = match picked.is_empty() || rng.percent(30) {
        true => rng.below(entries.len() as u64) as usize,
        false => picked[rng.below(picked.len() as u64) as usize],
    };
    // What it needs comes before it, and stops after it.
    for e in &mut entries[..i] {
        e.stops = StopPhase::Device;
    }
    let e = &mut entries[i];
    e.executable = s(DISK_KEY_PROGRAM);
    e.never_debug = true;
    e.stops = StopPhase::Storage;
    let routes = e
        .routes
        .iter()
        .chain([route("disk_key", Resource::DiskKey)]);
    e.routes = seq(routes.collect());
    let mut m = w.m.clone();
    m.entries = seq(entries);
    assert!(passes(&m), "the manifest passes the checks");
    // The storage server isn't the watchdog's driver.
    if w.dog.is_some_and(|d| d.entry == i) {
        return;
    }
    w.m = m;
    w.keyed = Some((i, rng.percent(66)));
    let keyed = w.keyed;
    w.note(format_args!(
        "the disk's key, and whether there is none: {keyed:?}"
    ));
}

/// In some of those runs, an entry that has a grant on that one gets the page
/// with the slot's key, or a later one that gets such a grant. In half of them
/// both are critical.
fn slot_key_one(w: &mut World, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x5107);
    let Some((store, _)) = w.keyed else { return };
    let mut entries: Vec<Entry<'static>> = w.m.entries.iter().collect();
    let of = entries[store].name.clone();
    let isnt_dog = |i: &usize| w.dog.is_none_or(|d| d.entry != *i);
    let later: Vec<usize> = (store + 1..entries.len()).filter(isnt_dog).collect();
    if later.is_empty() || rng.percent(20) {
        return;
    }
    let has = |i: &usize| entries[*i].grants.iter().any(|g| g.manager == of);
    let i = match later.iter().find(|i| has(i)) {
        Some(i) => *i,
        None => later[rng.below(later.len() as u64) as usize],
    };
    let critical = rng.percent(50);
    entries[store].critical |= critical;
    let e = &mut entries[i];
    if e.grants.iter().all(|g| g.manager != of) {
        let mut g = grant("slot", &of, "main");
        g.restart_with = e.class == Class::Restart;
        e.grants = seq(e.grants.iter().chain([g]).collect());
    }
    e.critical |= critical;
    e.executable = s(SLOT_KEY_PROGRAM);
    e.never_debug = true;
    let mine = route("slot_key", Resource::SlotKey);
    e.routes = seq(e.routes.iter().chain([mine]).collect());
    let before = std::mem::replace(&mut w.m.entries, seq(entries));
    if !passes(&w.m) {
        // Such as a grant on one that ends for good, or a critical one that
        // needs one that isn't.
        w.m.entries = before;
        return;
    }
    // The new grant's manager has to announce its endpoint.
    let expected = w.m.entries.iter().map(|e| Expected::of(&w.m, &e.name));
    w.expected = expected.collect();
    w.slotted = Some(i);
    w.note(format_args!("the slot's key goes to e{i}"));
}

/// In one run of five, one of the entries drives the node's watchdog. In half
/// of those it stops answering at some time, in its first runs or in all. Some
/// boots may not arm it, for good or for a while.
fn watch_one(w: &mut World, seed: u64) {
    let mut rng = Rng::new(seed ^ 0xd06);
    let mut entries: Vec<Entry<'static>> = w.m.entries.iter().collect();
    let routes = entries.iter().flat_map(|e| e.routes.iter());
    let taken = routes.filter_map(|r| r.offer).filter(|o| o.number == 1);
    let taken: HashSet<usize> = taken.map(|o| w.place(&o.by)).collect();
    // What it needs would have to be critical too.
    let alone = |e: &Entry<'_>| e.grants.is_empty() && e.routes.iter().all(|r| r.offer.is_none());
    let can = |i: usize| {
        let e = &entries[i];
        let waits = e.waits.iter().all(|w| matches!(w, Wait::Ready(_)));
        !taken.contains(&i) && alone(e) && waits && e.class != Class::Once
    };
    let free: Vec<usize> = (0..entries.len()).filter(|&i| can(i)).collect();
    if free.is_empty() || !rng.percent(20) {
        return;
    }
    let i = free[rng.below(free.len() as u64) as usize];
    entries[i].critical = true;
    let timeout_ms = 8_000 + rng.below(60_000) as u32;
    w.m.entries = seq(entries);
    w.m.watchdog = Some(Watchdog {
        by: s(&format!("e{i}")),
        timeout_ms,
    });
    assert!(passes(&w.m), "the manifest passes the checks");
    let expected = w.m.entries.iter().map(|e| Expected::of(&w.m, &e.name));
    w.expected = expected.collect();
    let hangs = rng.percent(50);
    w.dog = Some(Dog {
        entry: i,
        timeout: timeout_ms.into(),
        may: false,
        // At once, later, or never.
        may_from: match rng.below(10) {
            0 => None,
            1 => Some(rng.below(100_000)),
            _ => Some(0),
        },
        fed: rng.percent(20).then_some(0),
        hangs: hangs.then(|| (rng.below(200_000), 1 + rng.below(6) as u32)),
        refuses: rng.percent(5),
        run: 0,
        asks: Asks::Nothing,
        due: 0,
        unanswered: 0,
    });
    let dog = w.dog;
    w.note(format_args!("e{i} drives the watchdog: {dog:?}"));
}

/// In one run of five, some entries need more cores than others, and the node
/// has one to four. Who can't start without one needs as many.
fn few_cores(w: &mut World, seed: u64) {
    let mut rng = Rng::new(seed ^ 0xc0e5);
    if !rng.percent(20) {
        return;
    }
    let mut entries: Vec<Entry<'static>> = w.m.entries.iter().collect();
    let online = 1 + rng.below(4) as usize;
    for i in 0..entries.len() {
        if !rng.percent(25) {
            continue;
        }
        let before = entries[i].fewest_cores;
        entries[i].fewest_cores = 2 + rng.below(3) as u8;
        let mut m = w.m.clone();
        m.entries = seq(entries.clone());
        if !passes(&m) {
            // Somebody else needs it on fewer.
            entries[i].fewest_cores = before;
        }
    }
    let needs: Vec<u8> = entries.iter().map(|e| e.fewest_cores).collect();
    w.m.entries = seq(entries);
    w.cores = Some(online);
    w.note(format_args!("{online} cores, and they need {needs:?}"));
}

/// In one run of three, one entry that starts in its turn has the device
/// manager's route, and one that starts on request the power key's, where there
/// are such entries. The node then stays as it is where others reboot.
fn keep_the_key(w: &mut World, seed: u64) {
    let mut rng = Rng::new(seed ^ 0x9e7);
    let mut entries: Vec<Entry<'static>> = w.m.entries.iter().collect();
    if !rng.percent(33) {
        return;
    }
    let kinds = [
        (Start::InOrder, Resource::DeviceAuthority),
        (Start::OnRequest, Resource::PowerKey),
    ];
    for (start, resource) in kinds {
        let all = (0..entries.len()).filter(|&i| entries[i].start == start);
        let all: Vec<usize> = all.collect();
        if all.is_empty() {
            continue;
        }
        let i = all[rng.below(all.len() as u64) as usize];
        let e = &mut entries[i];
        e.routes = seq(e.routes.iter().chain([route("key", resource)]).collect());
        if resource == Resource::PowerKey {
            e.stops = StopPhase::Last;
        }
        w.for_key.push(i);
    }
    let before = std::mem::replace(&mut w.m.entries, seq(entries));
    if !passes(&w.m) {
        // Such as one with too many routes, or that another one uses.
        w.m.entries = before;
        w.for_key.clear();
        return;
    }
    let who = w.for_key.clone();
    w.note(format_args!("the power key needs {who:?}"));
}

/// In one run of four, some entries start without a manager of theirs, which
/// may come after them, or need them.
fn free_some(w: &mut World, seed: u64) {
    let mut rng = Rng::new(seed ^ 0xf2ee);
    if !rng.percent(25) {
        return;
    }
    for i in 0..w.m.entries.len() {
        if !rng.percent(50) {
            continue;
        }
        let mut entries: Vec<Entry<'static>> = w.m.entries.iter().collect();
        let mut grants: Vec<Grant<'static>> = entries[i].grants.iter().collect();
        let of = rng.below(entries.len() as u64) as usize;
        let hangs = |g: &Grant<'_>| w.hangs == Some((w.place(&g.manager), i));
        let had = grants.iter().position(|g| !g.restart_with && !hangs(g));
        match had.filter(|_| rng.percent(50)) {
            Some(n) => grants[n].start_without = true,
            None if of == i => continue,
            None => {
                let mut g = grant("later", &format!("e{of}"), "main");
                g.start_without = true;
                grants.push(g);
            }
        }
        entries[i].grants = seq(grants);
        let before = std::mem::replace(&mut w.m.entries, seq(entries));
        if !passes(&w.m) {
            // Such as a grant on a task that ends.
            w.m.entries = before;
            continue;
        }
        w.note(format_args!("e{i} starts without a manager"));
    }
    let expected = w.m.entries.iter().map(|e| Expected::of(&w.m, &e.name));
    w.expected = expected.collect();
}

/// One run of the simulation. Returns the world as it ended.
fn simulate(seed: u64, m: Manifest<'static>) -> World {
    assert!(passes(&m), "the manifest passes the checks");
    let mut w = Guard(World::new(m.clone(), Rng::new(seed)), seed);
    let w = &mut w.0;
    hang_for_one(w);
    mute_one(w, seed);
    watch_one(w, seed);
    key_one(w, seed);
    slot_key_one(w, seed);
    free_some(w, seed);
    keep_the_key(w, seed);
    few_cores(w, seed);
    let mut rng = Rng::new(seed ^ 0x4e57);
    w.restorer = rng.percent(25).then_some(rng);
    let m = w.m.clone();
    let policy = Watched::new(&m, w);
    let mut plan = Plan::new(&m, 1, policy).expect("every name is one");
    if w.keyed.is_some_and(|(_, spared)| spared) {
        plan.without_disk_key();
    }
    if let Some(cores) = w.cores {
        plan.on_cores(cores);
    }
    run(w, plan)
}

/// Runs the plan in the world, until nothing runs any more.
fn run<P: Policy>(w: &mut World, mut plan: Plan<P>) -> World {
    let mut waits_in_a_row = 0;
    for n in 0..MOST_STEPS {
        if n == STEPS && w.rest == Rest::NotYet && !w.quiet {
            w.settle();
        }
        w.hold();
        w.restore();
        w.look();
        w.count_grants(false);
        plan.read(w.now, &w.table);
        w.told = w.restores.get();
        plan.restored(w.told);
        if let Some(may) = w.may_arm() {
            plan.may_arm(may, w.now);
        }
        w.look_at_dog(&plan);
        w.follow(&plan);
        let action = plan.next(w.now);
        w.follow_turns(&plan);
        match action {
            Action::Step(step) => {
                w.starts = plan.view(step.entry()).unwrap().state == State::Starting;
                let before = w.now;
                let outcome = w.step(step);
                w.busy += w.now - before;
                w.check_silence();
                plan.done(w.now, outcome);
                let asks = matches!(step, Step::Alive { .. } | Step::Pet { .. });
                if !asks {
                    w.stepped = w.now;
                }
                waits_in_a_row = 0;
            }
            Action::Log(line) => {
                w.line(line);
                if let Line::Halted { entry } = line
                    && !w.for_key.is_empty()
                {
                    w.ask_late();
                    plan.read(w.now, &w.table);
                    plan.stays(w.now);
                    w.stays(entry);
                }
                waits_in_a_row = 0;
            }
            Action::Wait { until } => {
                w.check_wait(&plan, until);
                w.count_grants(true);
                w.must_end.clear();
                waits_in_a_row += 1;
                if w.rest != Rest::NotYet {
                    let deed = w.next_deed().map(|(at, _)| at);
                    let next = until.into_iter().chain(deed).min();
                    let long = deed.is_none() && w.now >= w.stepped + AT_REST_MS;
                    if let Some(at) = next.filter(|_| !long) {
                        w.pass(at);
                        continue;
                    }
                    let mut kind = "at rest";
                    if w.rest == Rest::Well && !w.halted {
                        w.check_well();
                        kind = "at rest, and all is well";
                    }
                    *w.kinds.entry(kind).or_default() += 1;
                    w.rest = Rest::NotYet;
                }
                if w.quiet {
                    // One stop at a time, until nothing runs.
                    let running = plan.started().next();
                    match running {
                        Some(i) => {
                            plan.no_more_starts();
                            w.halted = true;
                            w.last_starts.clear();
                            w.ask(i, Asker::Monitor, Want::Stop);
                        }
                        None => {
                            let empty = World::new(manifest_of(vec![]), Rng(1));
                            return std::mem::replace(w, empty);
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
                    (None, None) if waits_in_a_row > 5 => w.settle(),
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
