// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The order of an orderly shutdown (ADR 0081, rule 4; C72): one node's by
//! hand, and random ones in seeded runs.
//!
//! In a seeded run a random manifest, which passes the crate's own checks,
//! is shut down with a random request. Each entry answers in time, answers
//! late, answers with garbage, hangs, or ends. Every step takes some time
//! of its own. The whole run is written down, and `holds` then checks it
//! against the manifest: it shares no code with the order.
//!
//! A failure prints its seed, and `SHUTDOWN_SEED=<seed>` runs that one
//! alone, with everything it did.

mod common;

use aspis_boot::badge::Run;
use aspis_boot::check::{Cores, Flavor, Inputs, check};
use aspis_boot::manifest::types::*;
use aspis_boot::shutdown::{
    Answers, How, Inside, Kind, Order, PRESS_MS, Phase, Pressed, Question, Reason, Request,
    Requests, Step, Stops, WORK_MS,
};
use common::*;
use idl_rt::view::{Array, Seq};

/// The seeded runs per change ([`runs`]), and the most steps that one may
/// take.
const RUNS: u64 = 2_000;
const MOST_STEPS: usize = 1_000;

/// When a shutdown begins.
const START: u64 = 7_000_000;

/// The phases of the record that an entry stops in, as the numbers of
/// `stop_phase`, with the times of each.
const ORDER: [(u8, &[usize]); 6] = [
    (1, &[1]),
    (2, &[2]),
    (3, &[3]),
    (4, &[4, 5, 6]),
    (7, &[7]),
    (8, &[8]),
];

fn passes(m: &Manifest<'_>) {
    let inputs = Inputs {
        executable: &|n| n == "server",
        cores: Cores::Any,
        flavor: Flavor::Test,
        spawn: None,
    };
    if let Err(r) = check(m, &inputs) {
        let e = r.entry.and_then(|i| m.entries.iter().nth(i));
        panic!("{:?} {}: {e:#?}", r.reason, r.reason);
    }
}

fn node() -> Manifest<'static> {
    let m = with_phases(manifest_of(servers()), PHASES_MS);
    passes(&m);
    m
}

/// The order of a shutdown of `m` that begins at `now`.
fn begin(m: &Manifest<'_>, within_ms: Option<u32>, scale: u32, now: u64) -> Order {
    Stops::of(m, scale).begin(within_ms, now)
}

/// A step, and when it was given.
#[derive(Clone, Copy, Debug)]
struct Given {
    at: u64,
    step: Step,
}

/// Runs a shutdown to [`Step::Power`]. `takes` gives the time that a step
/// takes and, for a question, how it goes.
fn run(order: &mut Order, mut takes: impl FnMut(Step, u64) -> (u64, How)) -> Vec<Given> {
    let mut now = START;
    let mut given = Vec::new();
    loop {
        let step = order.next(now);
        given.push(Given { at: now, step });
        assert!(given.len() <= MOST_STEPS, "it doesn't end: {given:?}");
        let (ms, how) = takes(step, now);
        now += ms;
        match step {
            Step::Ask { entry, .. } => order.answered(entry, how),
            Step::Power => return given,
            _ => {}
        }
    }
}

/// The steps as text, with the entries' names.
fn lines(m: &Manifest<'_>, given: &[Given]) -> Vec<String> {
    let name = |i: usize| m.entries.iter().nth(i).expect("an entry").name.to_string();
    let line = |g: &Given| match g.step {
        Step::Phase { phase, .. } => format!("{} {phase}", phase as u8),
        Step::Ask { entry, .. } => format!("ask {}", name(entry)),
        Step::Stop { entry } => format!("stop {}", name(entry)),
        Step::Clear { entry } => format!("clear {}", name(entry)),
        Step::Power => "power".to_owned(),
    };
    given.iter().map(line).collect()
}

/// Every step of a node like M4's: each question is followed by its stop,
/// `last` entries are left alone, and the jobs with secrets end after the
/// last question.
#[test]
fn a_node_stops_in_the_records_order() {
    let m = node();
    let mut order = begin(&m, None, 1, START);
    let given = run(&mut order, |_, _| (0, How::Finished));
    assert_eq!(
        lines(&m, &given),
        [
            "1 announce",
            "2 workloads",
            "stop asker",
            "3 servers",
            "ask keys",
            "stop keys",
            "stop names",
            "4 storage",
            "ask storage",
            "stop storage",
            "7 devices",
            "ask disk",
            "stop disk",
            "ask pcie",
            "stop pcie",
            "stop devices",
            "8 secrets",
            "ask entropy",
            "stop entropy",
            "clear keys",
            "clear storage",
            "clear disk",
            "clear entropy",
            "power",
        ]
    );
    let all = Answers {
        finished: 5,
        ..Answers::default()
    };
    assert_eq!(order.answers(), all);
    // Nothing comes after the power.
    assert_eq!(order.next(u64::MAX), Step::Power);
    // Storage has one question for its three phases, with their time.
    let storage = place("storage");
    let ask = given.iter().find_map(|g| match g.step {
        Step::Ask { entry, until } if entry == storage => Some(until - g.at),
        _ => None,
    });
    assert_eq!(ask, Some(60_000));
}

/// A request with no time asks nobody up to storage. The devices and the
/// secrets are asked all the same, each with its whole time, and nobody's
/// job goes without its stop.
#[test]
fn a_request_with_no_time_still_quiets_devices_and_clears_secrets() {
    let m = node();
    for within in [0, 1, 7_500] {
        let mut order = begin(&m, Some(within), 1, START);
        // Every question runs into its deadline.
        let given = run(&mut order, |step, now| match step {
            Step::Ask { until, .. } => (until - now, How::NoAnswer),
            _ => (3, How::Finished),
        });
        let asked: Vec<(String, u64)> = given
            .iter()
            .zip(lines(&m, &given))
            .filter_map(|(g, line)| match g.step {
                Step::Ask { until, .. } => Some((line, until - g.at)),
                _ => None,
            })
            .collect();
        let want = [("disk", 1_000), ("pcie", 2_000), ("entropy", 1_000)];
        assert_eq!(
            asked,
            want.map(|(name, ms)| (format!("ask {name}"), ms)),
            "within {within}"
        );
        let stops = given.iter().filter(|g| matches!(g.step, Step::Stop { .. }));
        assert_eq!(stops.count(), 8);
        assert_eq!(order.longest_ms(), 7_500 + WORK_MS);
        assert_eq!(order.answers().silent, 3);
    }
}

/// A request with some time gives it to the phases in their order.
#[test]
fn a_short_request_is_spent_in_order() {
    let m = node();
    // 9 s for phases 1 to 6. The key service takes its 5 s, and storage has
    // what is left.
    let mut order = begin(&m, Some(16_500), 1, START);
    let given = run(&mut order, |step, now| match step {
        Step::Ask { until, .. } => (until - now, How::NoAnswer),
        _ => (0, How::Finished),
    });
    let ask = |name: &str| {
        given.iter().find_map(|g| match g.step {
            Step::Ask { entry, until } if entry == place(name) => {
                Some((g.at - START, until - START))
            }
            _ => None,
        })
    };
    assert_eq!(ask("keys"), Some((0, 5_000)));
    assert_eq!(ask("storage"), Some((5_000, 9_000)));
    assert_eq!(ask("disk"), Some((9_000, 10_000)));
    assert_eq!(order.longest_ms(), 16_500 + WORK_MS);
    // More time than the phases have changes nothing.
    for within in [None, Some(80_000), Some(80_001), Some(u32::MAX)] {
        let order = begin(&m, within, 1, START);
        assert_eq!(order.longest_ms(), 80_000 + WORK_MS, "{within:?}");
    }
}

#[test]
fn every_time_is_scaled() {
    let m = node();
    for (within, ms) in [(None, 80_000), (Some(0), 7_500), (Some(9_000), 9_000)] {
        let mut order = begin(&m, within, 3, START);
        assert_eq!(order.longest_ms(), 3 * (ms + WORK_MS));
        let given = run(&mut order, |_, _| (0, How::Finished));
        for g in &given {
            match g.step {
                Step::Ask { entry, until } if entry == place("pcie") => {
                    assert_eq!(until - g.at, 6_000);
                }
                Step::Phase {
                    phase: Phase::Secrets,
                    until,
                } => assert_eq!(until - g.at, 6_000),
                _ => {}
            }
        }
    }
    // A scale of 0 is 1, and no scale overflows.
    assert_eq!(begin(&m, None, 0, 0).longest_ms(), 80_000 + WORK_MS);
    let mut order = begin(&m, None, u32::MAX, u64::MAX - 5);
    let mut now = u64::MAX - 5;
    for _ in 0..MOST_STEPS {
        if order.next(now) == Step::Power {
            return;
        }
        now = now.saturating_add(1);
    }
    panic!("it doesn't end at the end of time");
}

/// Before there is a manifest no entry has run: the power alone.
#[test]
fn without_a_manifest_there_is_only_the_power() {
    let mut order = Order::without_manifest(2, START);
    assert_eq!(order.next(START), Step::Power);
    order.answered(0, How::Finished);
    assert_eq!(order.next(START + 1), Step::Power);
    assert_eq!(order.longest_ms(), 2 * WORK_MS);
    assert_eq!(order.answers(), Answers::default());
}

/// A manifest with no entries goes through its phases.
#[test]
fn a_node_with_no_entries_goes_through_the_phases() {
    let m = with_phases(manifest_of(Vec::new()), PHASES_MS);
    passes(&m);
    let mut order = begin(&m, None, 1, START);
    let given = run(&mut order, |_, _| (1, How::Finished));
    assert_eq!(given.len(), 7);
}

/// An answer counts once, for the open question alone, and nobody who
/// forgets to say how a question went is asked again.
#[test]
fn an_answer_is_for_the_open_question() {
    let m = node();
    let mut order = begin(&m, None, 1, START);
    let keys = place("keys");
    order.answered(keys, How::Finished);
    while order.next(START)
        != (Step::Ask {
            entry: keys,
            until: START + 5_000,
        })
    {}
    order.answered(keys + 1, How::Finished);
    order.answered(usize::MAX, How::BadAnswer);
    assert_eq!(order.answers(), Answers::default());
    // Nobody says how it went.
    assert_eq!(order.next(START), Step::Stop { entry: keys });
    // It comes after all, too late.
    order.answered(keys, How::Finished);
    let silent = Answers {
        silent: 1,
        ..Answers::default()
    };
    assert_eq!(order.answers(), silent);
}

/// Time doesn't go back: an earlier time gives no earlier deadline.
#[test]
fn time_never_goes_back() {
    let m = node();
    let mut order = begin(&m, None, 1, START);
    order.next(START + 400);
    let Step::Phase { until, .. } = order.next(0) else {
        panic!("the second phase");
    };
    assert_eq!(until, START + 2_400);
}

#[test]
fn how_a_question_went_reads_well() {
    let all = [
        (How::Finished, "finished"),
        (How::Unfinished(3), "unfinished 3"),
        (How::NoAnswer, "no answer"),
        (How::BadAnswer, "bad answer"),
        (How::NotRunning, "not running"),
    ];
    for (how, text) in all {
        assert_eq!(how.to_string(), text);
    }
}

// Who may begin one.

/// A count that isn't a round number of milliseconds, and a second of it.
const HZ: u64 = 62_500_001;
const SECOND: u64 = HZ;

fn request(kind: Kind, reason: Reason, by: Option<usize>) -> Request {
    Request {
        kind,
        reason,
        within_ms: None,
        by,
    }
}

#[test]
fn the_first_request_wins() {
    let mut r = Requests::new(HZ);
    assert_eq!(r.running(), None);
    let first = Request {
        within_ms: Some(0),
        ..request(Kind::Reset, Reason::UPDATE, Some(3))
    };
    assert_eq!(r.ask(first), Ok(()));
    for later in [first, request(Kind::Off, Reason::OPERATOR, None)] {
        assert_eq!(r.ask(later), Err(first));
    }
    assert_eq!(r.running(), Some(first));
}

/// The table of what a press comes to, at each border. The driver's times
/// may come late, twice, in the wrong order, or be made up.
#[test]
fn what_a_press_comes_to() {
    let begins = Pressed::Begins(request(Kind::Off, Reason::POWER_KEY, Some(5)));
    let running = |r: &Requests| r.running().map(|r| (r.kind, r.reason));
    let t = 100 * SECOND;

    // It begins a shutdown, and a second one ends it.
    let mut r = Requests::new(HZ);
    assert_eq!(r.press(t, t, Some(5)), begins);
    assert_eq!(running(&r), Some((Kind::Off, Reason::POWER_KEY)));
    for (at, now) in [
        // Said again, however late.
        (t, t),
        (t, t + 60 * SECOND),
        // It bounced.
        (t + 1, t + 1),
        (t + SECOND - 1, t + SECOND - 1),
        // An earlier one, that comes later.
        (t - 1, t + 2 * SECOND),
        (0, t + 2 * SECOND),
        // One to come is one of now, which is still the same.
        (u64::MAX, t + SECOND - 1),
    ] {
        assert_eq!(r.press(at, now, Some(5)), Pressed::Same, "{at} at {now}");
    }
    // No later press moved the first, so one that is a second after it
    // counts, though one just before it didn't.
    assert_eq!(r.press(t + SECOND, t + SECOND, Some(5)), Pressed::Off);
    assert_eq!(r.press(u64::MAX, t + SECOND, Some(5)), Pressed::Off);

    // While something else's shutdown runs, a reboot too, the first press
    // is noted, and the second turns the power off.
    let mut r = Requests::new(HZ);
    assert_eq!(r.ask(request(Kind::Reset, Reason::OPERATOR, None)), Ok(()));
    let ago = t - 5 * SECOND;
    assert_eq!(r.press(ago, t, None), Pressed::Noted);
    assert_eq!(r.press(ago, t, None), Pressed::Same);
    assert_eq!(r.press(t, t, None), Pressed::Off);
    assert_eq!(running(&r), Some((Kind::Reset, Reason::OPERATOR)));

    // The press began it, so another's request comes too late.
    let mut r = Requests::new(HZ);
    assert_eq!(r.press(t, t, Some(5)), begins);
    let late = r.ask(request(Kind::Reset, Reason::FAILURE, None));
    assert_eq!(late.map_err(|r| r.reason), Err(Reason::POWER_KEY));
}

/// At the ends of the count nothing overflows, and a count of no frequency
/// makes every later press a second one.
#[test]
fn presses_at_the_ends_of_time() {
    let mut r = Requests::new(u64::MAX);
    assert!(matches!(r.press(0, 0, None), Pressed::Begins(_)));
    assert_eq!(r.press(1, u64::MAX, None), Pressed::Same);
    let mut r = Requests::new(0);
    assert!(matches!(r.press(7, 7, None), Pressed::Begins(_)));
    assert_eq!(r.press(7, 7, None), Pressed::Off);
    // A frequency under one count a millisecond rounds up.
    let mut r = Requests::new(1);
    assert_eq!(PRESS_MS, 1_000);
    assert!(matches!(r.press(7, 9, None), Pressed::Begins(_)));
    assert_eq!(r.press(7, 9, None), Pressed::Same);
    assert_eq!(r.press(8, 9, None), Pressed::Off);
}

/// Whoever presses every 300 ms gets through after a second.
#[test]
fn pressing_again_and_again_gets_through() {
    let mut r = Requests::new(1_000);
    let mut said = Vec::new();
    for at in (0..).step_by(300).take(6) {
        said.push(r.press(at, at, None));
        if said.last() == Some(&Pressed::Off) {
            break;
        }
    }
    let same = Pressed::Same;
    assert_eq!(said[1..], [same, same, same, Pressed::Off]);
}

#[test]
fn a_request_from_inside_stands_until_it_is_taken() {
    let inside = Inside::new();
    assert_eq!(inside.take(), None);
    for kind in [Kind::Off, Kind::Reset] {
        for reason in 0..=u8::MAX {
            assert!(inside.ask(kind, Reason(reason)));
            assert!(!inside.ask(Kind::Off, Reason::TEST), "the first stands");
            let want = request(kind, Reason(reason), None);
            assert_eq!(inside.take(), Some(want));
            assert_eq!(inside.take(), None);
        }
    }
}

#[test]
fn a_question_is_cut_when_its_run_ends() {
    let run = |entry, run| Run { entry, run };
    let never = || -> bool { panic!("nobody waits for that") };
    let q = Question::new();
    // Nobody asks.
    assert!(q.cut(run(0, 1), never));
    q.begin(run(3, 7));
    // Another entry's run, and another run of the same.
    assert!(q.cut(run(2, 7), never));
    assert!(q.cut(run(3, 8), never));
    // The asker isn't at its wait yet, and then it is.
    assert!(!q.cut(run(3, 7), || false));
    assert!(q.cut(run(3, 7), || true));
    // The asker can't go on to another wait in the middle of a cut.
    assert!(q.cut(run(3, 7), || {
        assert!(!q.end());
        true
    }));
    assert!(q.end());
    assert!(q.cut(run(3, 7), never), "the question is over");
}

/// Two threads, over and over: a run ends at any moment of its question. The
/// asker is never left waiting, and is never cut in another wait.
#[test]
fn a_question_and_a_run_that_ends_never_miss_each_other() {
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
    use std::thread::yield_now;
    use std::time::{Duration, Instant};
    const ROUNDS: u16 = 5_000;
    const LONG: Duration = Duration::from_secs(60);
    let (q, ended) = (Question::new(), AtomicU16::new(0));
    // Whether the asker waits, and for which question. A cut takes that away.
    let (waits, wrong) = (AtomicUsize::new(0), AtomicBool::new(false));
    let round = AtomicU16::new(0);
    let began = Instant::now();
    std::thread::scope(|s| {
        s.spawn(|| {
            for n in 1..=ROUNDS {
                while round.load(Ordering::Acquire) < n {
                    assert!(began.elapsed() < LONG, "no round {n}");
                    yield_now();
                }
                ended.store(n, Ordering::Release);
                let cancel = || {
                    let was = waits.swap(0, Ordering::AcqRel);
                    wrong.fetch_or(was != 0 && was != usize::from(n), Ordering::Relaxed);
                    was != 0
                };
                while !q.cut(Run { entry: 1, run: n }, cancel) {
                    assert!(began.elapsed() < LONG, "no cut in round {n}");
                    yield_now();
                }
            }
        });
        for n in 1..=ROUNDS {
            q.begin(Run { entry: 1, run: n });
            round.store(n, Ordering::Release);
            if ended.load(Ordering::Acquire) != n {
                waits.store(n.into(), Ordering::Release);
                while waits.load(Ordering::Acquire) != 0 {
                    assert!(began.elapsed() < LONG, "round {n} waits for ever");
                    yield_now();
                }
            }
            while !q.end() {
                yield_now();
            }
            // A wait that isn't the question's.
            waits.store(usize::MAX, Ordering::Release);
            yield_now();
            waits.store(0, Ordering::Release);
        }
    });
    assert!(!wrong.load(Ordering::Relaxed), "another wait was cut");
}

// The seeded runs.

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

/// The most entries of a random manifest.
const MOST: usize = 32;

/// What random manifests are made of, made once. The helpers in `common`
/// leak every text and list, which is little for 32 of each. For each seed
/// anew, the nightly's 40,000 took over 4 GiB.
struct Parts {
    /// The entry `e<i>`, a grant of it, and an offered session of it.
    entries: Vec<Entry<'static>>,
    grants: Vec<Grant<'static>>,
    offers: Vec<Route<'static>>,
    rest: Manifest<'static>,
}

impl Parts {
    fn new() -> Parts {
        let name = |i: usize| format!("e{i}");
        let one = |i: usize| {
            let mut e = entry(&name(i));
            // Half of a percent of core 1 each.
            e.jobs.shares = seq(vec![share(1, 1_000, 200_000)]);
            e.thread.period_us = 200_000;
            e.serves = seq(vec![served("main", 100)]);
            e
        };
        let mut rest = manifest_of(Vec::new());
        rest.trusted_core = None;
        Parts {
            entries: (0..MOST).map(one).collect(),
            grants: (0..MOST)
                .map(|j| grant(&format!("g{j}"), &name(j), "main"))
                .collect(),
            offers: (0..MOST)
                .map(|j| offered(&format!("o{j}"), &name(j), 1, 3))
                .collect(),
            rest,
        }
    }
}

/// Makes a random manifest that passes the checks, with up to [`MOST`]
/// entries, and gives it to `f`. It is gone afterwards.
fn with_random_manifest(rng: &mut Rng, parts: &Parts, f: impl FnOnce(&mut Rng, &Manifest<'_>)) {
    let count = rng.below(MOST as u64 + 1) as usize;
    let phases = [
        StopPhase::Workload,
        StopPhase::Server,
        StopPhase::Server,
        StopPhase::Storage,
        StopPhase::Device,
        StopPhase::Device,
        StopPhase::Secrets,
        StopPhase::Last,
    ];
    let mut entries: Vec<Entry<'_>> = parts.entries[..count]
        .iter()
        .map(|e| {
            let mut e = e.clone();
            e.stops = phases[rng.below(8) as usize];
            e.lifecycle = rng.percent(60);
            e.stop_within_ms = 1 + rng.below(2_000) as u32;
            // Rule 21: one with `last` hasn't the mark.
            e.never_debug = match e.stops {
                StopPhase::Secrets => true,
                StopPhase::Last => false,
                _ => rng.percent(15),
            };
            if rng.percent(15) {
                e.start = Start::OnRequest;
            }
            e
        })
        .collect();
    // Who uses whom: one that comes earlier and stops no earlier, or a
    // later one that starts on request, stops later and uses nobody.
    let kinds: Vec<(StopPhase, Start)> = entries.iter().map(|e| (e.stops, e.start)).collect();
    let mut given = 0;
    let mut lists = vec![(Vec::new(), Vec::new()); count];
    for (i, (e, (grants, routes))) in entries.iter().zip(&mut lists).enumerate() {
        if e.start == Start::OnRequest {
            continue;
        }
        for (j, &(stops, start)) in kinds.iter().enumerate() {
            let may = if j < i {
                e.stops == StopPhase::Last || e.stops <= stops
            } else {
                start == Start::OnRequest && j != i && e.stops < stops
            };
            if !may || !rng.percent(20) || given == 128 || grants.len() + routes.len() > 8 {
                continue;
            }
            given += 1;
            if rng.percent(50) {
                routes.push(parts.offers[j].clone());
            } else {
                grants.push(parts.grants[j].clone());
            }
        }
    }
    // No manager has more than 16 grants.
    for manager in &parts.entries[..count] {
        let mut left = 16;
        for (grants, _) in &mut lists {
            grants.retain(|g| {
                let of = g.manager == manager.name;
                left -= i32::from(of);
                !of || left >= 0
            });
        }
    }
    for (e, (grants, routes)) in entries.iter_mut().zip(&lists) {
        (e.grants, e.routes) = (Seq::Slice(grants), Seq::Slice(routes));
    }
    // Each phase has the time of its questions, and often some more.
    let asks = |phase: StopPhase| {
        let of = entries.iter().filter(|e| e.lifecycle && e.stops == phase);
        of.map(|e| e.stop_within_ms).sum::<u32>()
    };
    let more = |rng: &mut Rng, ms: u32| match rng.below(3) {
        0 => ms,
        _ => ms + rng.below(3_000) as u32,
    };
    let mut ms = [0; 9];
    ms[0] = more(rng, 0);
    ms[1] = more(rng, 0);
    ms[2] = more(rng, asks(StopPhase::Server));
    let storage = asks(StopPhase::Storage);
    ms[3] = storage / 2;
    ms[4] = more(rng, 0);
    ms[5] = more(rng, storage - storage / 2);
    ms[6] = more(rng, asks(StopPhase::Device)).max(500);
    ms[7] = more(rng, asks(StopPhase::Secrets)).max(500);
    ms[8] = more(rng, 0);
    let m = Manifest {
        entries: Seq::Slice(&entries),
        shutdown: Shutdown {
            phase_ms: Array(Seq::Slice(&ms)),
        },
        ..parts.rest.clone()
    };
    f(rng, &m);
}

/// What the runs met, so that a change of the manifests can't make them
/// check nothing.
#[derive(Debug, Default)]
struct Met {
    entries: usize,
    answers: Answers,
    /// Entries with `lifecycle` that weren't asked for want of time.
    no_time: usize,
    /// Questions cut by the phase's end.
    cut: usize,
    /// Pairs of a client and what it uses, both stopped.
    clients: usize,
    cleared: usize,
    /// Entries that no phase stops.
    left_running: usize,
    most_steps: usize,
}

/// Checks a run of `m`, from its request to the power. `asked` counts how
/// its questions went, as the world saw them.
fn holds(
    m: &Manifest<'_>,
    (within, scale): (Option<u32>, u64),
    given: &[Given],
    order: &Order,
    asked: Answers,
    met: &mut Met,
) {
    let entries: Vec<Entry<'_>> = m.entries.iter().collect();
    let ms: Vec<u64> = m.shutdown.phase_ms.iter().map(u64::from).collect();
    let end = given.last().expect("a step");
    assert_eq!(end.step, Step::Power, "the power is last");

    // The time.
    let kept = ms[6] + ms[7] + ms[8];
    let whole = ms
        .iter()
        .sum::<u64>()
        .min(within.map_or(u64::MAX, u64::from));
    let whole = whole.max(kept);
    assert_eq!(order.longest_ms(), scale * (whole + WORK_MS));
    let took = end.at - START;
    assert!(took <= order.longest_ms(), "it took {took} ms");
    assert_eq!(order.answers(), asked);

    let stop_at = |i: usize| {
        let is = |g: &Given| g.step == Step::Stop { entry: i };
        given.iter().position(is)
    };
    // Nobody stops before one of its clients.
    for (i, e) in entries.iter().enumerate() {
        let is_last = e.stops == StopPhase::Last;
        assert_eq!(stop_at(i).is_none(), is_last, "{} stops", &*e.name);
        // One with `last` runs until the power goes.
        let ends = |g: &Given| g.step == Step::Clear { entry: i };
        assert!(!is_last || !given.iter().any(ends), "{} ends", &*e.name);
        met.left_running += usize::from(is_last);
        let grants = e.grants.iter().map(|g| g.manager);
        let offers = e.routes.iter().filter_map(|r| Some(r.offer?.by));
        for used in grants.chain(offers) {
            let j = entries.iter().position(|e| e.name == used).expect("one");
            if let (Some(client), Some(used)) = (stop_at(i), stop_at(j)) {
                assert!(client < used, "{} stops before its server", &*e.name);
                met.clients += 1;
            }
        }
    }

    // The phases, and what is in each.
    let mut rest = given.iter().copied().peekable();
    for (number, times) in ORDER {
        let first = rest.next().expect("a phase");
        let Step::Phase { phase, until } = first.step else {
            panic!("a phase, not {first:?}");
        };
        assert_eq!(phase as u8, number);
        let own = first.at + scale * times.iter().map(|t| ms[t - 1]).sum::<u64>();
        let keeps = number >= 7;
        assert_eq!(
            until,
            if keeps {
                own
            } else {
                own.min(START + scale * (whole - kept))
            },
            "the end of phase {number}"
        );
        // Every entry of the phase, the last of the manifest first.
        for (i, e) in entries.iter().enumerate().rev() {
            if e.stops as u8 != number {
                continue;
            }
            let mut g = rest.next().expect("a step");
            if let Step::Ask { entry, until: by } = g.step {
                assert_eq!(entry, i, "in reverse order");
                assert!(e.lifecycle && number != 2, "nobody else is asked");
                let own = g.at + scale * u64::from(e.stop_within_ms);
                assert_eq!(by, if keeps { own } else { own.min(until) });
                assert!(by > g.at, "a question has some time");
                met.cut += usize::from(by < own);
                g = rest.next().expect("a step");
            } else if e.lifecycle && number != 2 {
                assert!(!keeps, "{} is asked, whatever the request", &*e.name);
                assert!(g.at >= until, "there was time to ask {}", &*e.name);
                met.no_time += 1;
            }
            assert_eq!(g.step, Step::Stop { entry: i }, "in reverse order");
        }
    }
    // Then the ends of the jobs with secrets, and of no other.
    for (i, e) in entries.iter().enumerate().rev() {
        if e.never_debug {
            let g = rest.next().expect("a step");
            assert_eq!(g.step, Step::Clear { entry: i });
            met.cleared += 1;
        }
    }
    assert_eq!(rest.next().map(|g| g.step), Some(Step::Power));
    assert_eq!(rest.next().map(|g| g.step), None);
    met.entries += entries.len();
    met.most_steps = met.most_steps.max(given.len());
}

fn seeded(seed: u64, parts: &Parts, met: &mut Met, show: bool) {
    with_random_manifest(&mut Rng::new(seed), parts, |rng, m| {
        shut_down(rng, m, met, show);
    });
}

/// Shuts down the node of `m` with a random request.
fn shut_down(rng: &mut Rng, m: &Manifest<'_>, met: &mut Met, show: bool) {
    passes(m);
    let whole: u32 = m.shutdown.phase_ms.iter().sum();
    let within = match rng.below(6) {
        0 | 1 => None,
        2 => Some(0),
        3 => Some(u32::MAX),
        _ => Some(rng.below(u64::from(whole) * 5 / 4 + 1) as u32),
    };
    let scale = [1, 1, 1, 2, 3, 100][rng.below(6) as usize];
    let mut order = begin(m, within, scale, START);
    let mut asked = Answers::default();
    let given = run(&mut order, |step, now| match step {
        Step::Ask { until, .. } => {
            let left = until - now;
            // The answer to a call that ran out comes a little later.
            let late = left + rng.below(11);
            let soon = rng.below(left + 1);
            match rng.below(6) {
                0 | 1 => {
                    asked.finished += 1;
                    (soon, How::Finished)
                }
                2 => {
                    asked.unfinished += 1;
                    (soon, How::Unfinished(rng.next() as u32))
                }
                3 => {
                    asked.bad += 1;
                    (soon, How::BadAnswer)
                }
                4 => {
                    asked.not_running += 1;
                    (soon, How::NotRunning)
                }
                _ => {
                    asked.silent += 1;
                    (late, How::NoAnswer)
                }
            }
        }
        Step::Stop { .. } => (rng.below(11), How::Finished),
        Step::Clear { .. } => (rng.below(16), How::Finished),
        Step::Phase { .. } | Step::Power => (rng.below(3), How::Finished),
    });
    if show {
        println!("within {within:?}, scale {scale}: {:?}", m.shutdown);
        for (g, line) in given.iter().zip(lines(m, &given)) {
            println!("{:>9} {line}: {:?}", g.at - START, g.step);
        }
    }
    holds(m, (within, scale.into()), &given, &order, asked, met);
    let all = &mut met.answers;
    all.finished += asked.finished;
    all.unfinished += asked.unfinished;
    all.silent += asked.silent;
    all.bad += asked.bad;
    all.not_running += asked.not_running;
}

#[test]
fn every_shutdown_ends_in_time_and_in_order() {
    let mut met = Met::default();
    let parts = Parts::new();
    if let Some(seed) = std::env::var("SHUTDOWN_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return seeded(seed, &parts, &mut met, true);
    }
    for seed in 0..runs(RUNS) {
        let run = std::panic::AssertUnwindSafe(|| seeded(seed, &parts, &mut met, false));
        if let Err(e) = std::panic::catch_unwind(run) {
            eprintln!("SHUTDOWN_SEED={seed} runs this one alone");
            std::panic::resume_unwind(e);
        }
    }
    println!("{met:?}");
    let a = met.answers;
    for (n, what) in [
        (met.entries / 10, "entries"),
        (a.finished, "answers"),
        (a.unfinished, "answers that leave something"),
        (a.silent, "hung entries"),
        (a.bad, "bad answers"),
        (a.not_running, "entries that ended"),
        (met.no_time, "questions there was no time for"),
        (met.clients, "clients"),
        (met.cleared, "jobs ended"),
        (met.left_running, "entries that only the power ends"),
    ] {
        assert!(n >= 500, "only {n} {what}");
    }
    assert!(met.cut >= 100, "only {} questions cut short", met.cut);
}
