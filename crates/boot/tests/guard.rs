// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The watchdog in an orderly shutdown (ADR 0081; ADR 0082, rule 7; C72, C73),
//! on modeled hardware. The real order and the real guard run together, as the
//! root server runs them.
//!
//! - [`Hardware`] is a generic watchdog of two stages, which takes any time or
//!   refuses all above its most, or the Raspberry Pi 4's, whose driver feeds it.
//! - [`Driver`] answers fast or slowly, hangs from one of its calls on, or has
//!   ended.
//! - A [`World`] has both and the clock. It notices a reset at every moment that
//!   time passes.
//!
//! A failure of the seeded runs prints its seed, and `GUARD_SEED=<seed>` runs
//! that one alone.

mod common;

use aspis_boot::check::{Cores, Flavor, Inputs, Reason, check};
use aspis_boot::guard::{Answer, CALL_MS, CALLS_MS, Guard, MARGIN_MS, Next, SPARE_MS};
use aspis_boot::guard::{TRIES, longest_step_ms};
use aspis_boot::manifest::types::*;
use aspis_boot::shutdown::{How, LONGEST_MS, Order, Step, Stops, WORK_MS, slow_clear_ms};
use common::random::{Parts, Rng, with_random_manifest};
use common::*;

const RUNS: u64 = 2_000;

/// When a shutdown begins.
const START: u64 = 7_000_000;
/// Production's usual time.
const USUAL: u32 = 60_000;
/// More steps than any shutdown has.
const MOST_STEPS: usize = 1_000;

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// Arm's generic watchdog: it resets the node after two of the times that it
    /// was armed with. It refuses a longer one than this.
    Generic { most: u64 },
    /// The Raspberry Pi 4's, with a driver that takes every time. The hardware
    /// has one stage of 15 s. The driver feeds it every 4 s for two of the times,
    /// and the last feed ends with them. It is modeled from its description in
    /// pull request 96.
    Pi,
}

const ANY: Kind = Kind::Generic { most: u64::MAX };

impl Kind {
    fn takes_all(self) -> bool {
        !matches!(self, Kind::Generic { most } if most < u64::MAX)
    }
}

#[derive(Clone, Copy, Debug)]
struct Hardware {
    kind: Kind,
    /// When it was armed last, and with what.
    since: u64,
    ms: u64,
}

impl Hardware {
    /// When it resets the node. `hung` is when its driver hung or ended, if it
    /// did.
    fn resets_at(&self, hung: Option<u64>) -> u64 {
        let end = self.since.saturating_add(self.ms.saturating_mul(2));
        match (self.kind, hung) {
            (Kind::Pi, Some(hung)) => {
                let fed = self.since + hung.saturating_sub(self.since) / 4_000 * 4_000;
                end.min(fed + 15_000)
            }
            _ => end,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Driver {
    /// How long each of its answers takes.
    takes: u64,
    /// The number of the call that it doesn't answer, from 0, and none after it.
    hangs_at: usize,
    /// The number of the call before which it has ended.
    ends_at: usize,
    /// It arms the hardware all the same when it answers too late.
    arms_late: bool,
}

const WELL: Driver = Driver {
    takes: 5,
    hangs_at: usize::MAX,
    ends_at: usize::MAX,
    arms_late: false,
};

/// How a shutdown came to its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// It came to the power, at this time.
    Power(u64),
    /// The hardware reset the node in the middle.
    Reset(u64),
    /// It hung, as it was told to, and the hardware resets the node then.
    Hung(u64),
}

struct World {
    now: u64,
    hardware: Hardware,
    driver: Driver,
    /// When the driver stopped feeding and answering.
    hung: Option<u64>,
    /// How long each call took.
    calls: Vec<u64>,
    /// The time that the log's line says, once.
    armed: Option<u32>,
    /// When the watchdog may reset the node, as the guard said when it gave up.
    gave_up: Option<Option<u64>>,
    /// How many places to hang at are still to come.
    until_hang: usize,
}

impl World {
    /// The node as a shutdown begins: the boot thread armed the watchdog with
    /// its usual time, and petted it last a quarter of that ago.
    fn new(kind: Kind, usual: u64, driver: Driver) -> World {
        let hardware = Hardware {
            kind,
            since: START - usual / 4,
            ms: usual,
        };
        World {
            now: START,
            hardware,
            driver,
            hung: None,
            calls: Vec::new(),
            armed: None,
            gave_up: None,
            until_hang: usize::MAX,
        }
    }

    fn resets_at(&self) -> u64 {
        self.hardware.resets_at(self.hung)
    }

    /// Time passes.
    fn pass(&mut self, ms: u64) -> Result<(), End> {
        let reset = self.resets_at();
        self.now += ms;
        match self.now < reset {
            true => Ok(()),
            false => Err(End::Reset(reset)),
        }
    }

    /// One of the places where the shutdown may hang.
    fn place(&mut self) -> Result<(), End> {
        match self.until_hang.checked_sub(1) {
            None => Err(End::Hung(self.resets_at())),
            Some(n) => {
                self.until_hang = n;
                Ok(())
            }
        }
    }

    /// What the root server does before a step (`supervise::Watch`).
    fn before_step(&mut self, guard: &mut Guard) -> Result<(), End> {
        self.place()?;
        loop {
            let call = match guard.next(self.now) {
                Next::Nothing => return Ok(()),
                Next::GivenUp { resets_in_ms } => {
                    assert_eq!(self.gave_up, None, "it is said once");
                    self.gave_up = Some(resets_in_ms.map(|ms| self.now + ms));
                    return Ok(());
                }
                Next::Call(call) => call,
            };
            assert_eq!(self.gave_up, None, "a call after it gave up");
            assert!(call.ms > 0 && call.within_ms > 0);
            let (number, began) = (self.calls.len(), self.now);
            assert!(number < MOST_STEPS, "calls without end");
            if number >= self.driver.ends_at {
                self.hung.get_or_insert(self.now);
                guard.is_gone();
                continue;
            }
            let hangs = number >= self.driver.hangs_at;
            if hangs {
                self.hung.get_or_insert(self.now);
            }
            let takes = self.driver.takes;
            let in_time = !hangs && takes <= call.within_ms;
            let can = match self.hardware.kind {
                Kind::Generic { most } => u64::from(call.ms) <= most,
                Kind::Pi => true,
            };
            self.pass(takes.min(call.within_ms))?;
            if can && (in_time || !hangs && self.driver.arms_late) {
                // It counts from the end of the call, which is the latest that
                // it can: a hung shutdown then lives longest.
                (self.hardware.since, self.hardware.ms) = (self.now, call.ms.into());
            }
            let answer = match (in_time, can) {
                (true, true) => Answer::Armed,
                (true, false) => Answer::Refused,
                (false, _) => Answer::None,
            };
            self.calls.push(self.now - began);
            if let Some(ms) = guard.went(call, self.now, answer) {
                assert_eq!(self.armed.replace(ms), None, "it is logged once");
            }
            self.place()?;
        }
    }

    /// Runs a shutdown to the power. `takes` gives the time of each step.
    fn run(
        &mut self,
        order: &mut Order,
        guard: &mut Guard,
        mut takes: impl FnMut(Step, u64) -> u64,
    ) -> End {
        let mut all = || -> Result<(), End> {
            self.before_step(guard)?;
            for _ in 0..MOST_STEPS {
                self.before_step(guard)?;
                let step = order.next(self.now);
                self.pass(takes(step, self.now))?;
                self.place()?;
                match step {
                    Step::Ask { entry, .. } => order.answered(entry, How::Finished),
                    Step::Power => {
                        // The pages with keys are cleared by now.
                        self.before_step(guard)?;
                        return self.place();
                    }
                    _ => {}
                }
            }
            panic!("it doesn't end");
        };
        match all() {
            Ok(()) => End::Power(self.now),
            Err(end) => end,
        }
    }

    /// What every shutdown keeps to, whatever the driver does.
    fn holds(&self, scale: u32) {
        let spent: u64 = self.calls.iter().sum();
        let most = CALLS_MS * u64::from(scale);
        assert!(spent <= most, "{spent} ms of {most} for {:?}", self.calls);
    }
}

fn passes(m: &Manifest<'_>) -> Result<(), Reason> {
    let inputs = Inputs {
        executable: &|n| n == "server",
        data: &|_| false,
        cores: Cores::Any,
        flavor: Flavor::Test,
        spawn: None,
    };
    check(m, &inputs).map(drop).map_err(|r| r.reason)
}

/// A node whose shutdown may take all of the 240 s, and whose questions fill all
/// of the phases: 100 s each for the key service and the storage server.
fn longest() -> Manifest<'static> {
    let mut e = servers();
    for (name, ms) in [
        ("keys", 100_000),
        ("storage", 100_000),
        ("disk", 5_000),
        ("pcie", 5_000),
        ("entropy", 10_000),
    ] {
        e[place(name)].stop_within_ms = ms;
    }
    let phases = [0, 0, 100_000, 100_000, 0, 0, 10_000, 10_000, 0];
    let m = with_phases(node_of(e), phases);
    assert_eq!(passes(&m), Ok(()));
    m
}

fn guard(order: &Order, usual_ms: u32, scale: u32) -> Guard {
    let usual = u64::from(usual_ms) * u64::from(scale);
    Guard::new(order.longest_ms(), usual, scale, START)
}

/// The times of a shutdown that uses all that it has: every question runs into
/// its deadline, and the clears take all of the root server's own work.
fn all_of_it(m: &Manifest<'_>, scale: u32) -> impl FnMut(Step, u64) -> u64 + use<> {
    let clears = m.entries.iter().filter(|e| e.never_debug).count() as u64;
    let own = WORK_MS * u64::from(scale) / clears;
    move |step, now| match step {
        Step::Ask { until, .. } => until - now,
        Step::Clear { .. } => own,
        _ => 0,
    }
}

/// The hardware that refuses the long time, just: it takes its usual one.
fn short(scale: u32) -> Kind {
    let most = u64::from(USUAL) * u64::from(scale) * 11 / 10;
    Kind::Generic { most }
}

/// A shutdown that takes all of its 240 s is never reset, on any hardware that
/// takes its usual time.
/// Hardware that takes the long time is asked once.
#[test]
fn the_longest_shutdown_is_never_reset() {
    let m = longest();
    for scale in [1, 3, 100] {
        for kind in [ANY, short(scale), Kind::Pi] {
            let mut order = Stops::of(&m, scale).begin(None, START);
            assert_eq!(order.longest_ms(), LONGEST_MS * u64::from(scale));
            let mut guard = guard(&order, USUAL, scale);
            let mut w = World::new(kind, u64::from(USUAL) * u64::from(scale), WELL);
            let end = w.run(&mut order, &mut guard, all_of_it(&m, scale));
            let End::Power(end) = end else {
                panic!("{end:?}, scale {scale}, {kind:?}");
            };
            // The first calls take some of the phases' time.
            let took = end - START;
            let longest = order.longest_ms();
            assert!(took >= longest - 100 && took <= longest + CALLS_MS * u64::from(scale));
            assert_eq!(w.gave_up, None);
            w.holds(scale);
            if kind.takes_all() {
                let half = (LONGEST_MS + SPARE_MS) / 2 * u64::from(scale);
                assert_eq!(w.armed.map(u64::from), Some(half));
                assert_eq!(w.calls.len(), 1);
            } else {
                assert_eq!(w.armed, Some(USUAL * scale));
                assert!(w.calls.len() > 3, "{:?}", w.calls);
            }
        }
    }
}

/// Wherever a shutdown hangs, the hardware resets the node: at the end at the
/// latest, on any hardware that takes its usual time, but for the time of the call
/// that armed it. With hardware that takes the long time that is the end itself,
/// once it is armed.
#[test]
fn a_hang_at_every_place_ends_in_a_reset() {
    let m = longest();
    for scale in [1, 3, 100] {
        let end = START + (LONGEST_MS + SPARE_MS) * u64::from(scale);
        for kind in [ANY, short(scale), Kind::Pi] {
            let mut hangs = 0;
            for place in 0.. {
                assert!(place < 5_000, "a run without end");
                let mut order = Stops::of(&m, scale).begin(None, START);
                let mut guard = guard(&order, USUAL, scale);
                let mut w = World::new(kind, u64::from(USUAL) * u64::from(scale), WELL);
                w.until_hang = place;
                match w.run(&mut order, &mut guard, all_of_it(&m, scale)) {
                    End::Hung(at) => {
                        assert!(at > w.now, "it was reset before");
                        assert!(at <= end + WELL.takes, "{} ms late", at - end);
                        if kind.takes_all() && w.armed.is_some() {
                            assert!(at + 2 >= end, "{} ms early", end - at);
                        }
                        hangs += 1;
                    }
                    End::Power(_) => break,
                    End::Reset(at) => panic!("reset at {at}, place {place}"),
                }
            }
            // Before and after each step, and after each call.
            assert!(hangs >= 50, "only {hangs}");
        }
    }
}

/// A driver that is bad in any way costs the shutdown 1.5 s in all, times the
/// scale. Once it has armed the watchdog, its first call without an answer is the
/// last. What the log then says of the reset is so.
#[test]
fn a_bad_driver_costs_no_more_than_it_may() {
    let m = longest();
    let (mut resets, mut ends) = (0, 0);
    for scale in [1, 3, 100] {
        let of = |ms: u64| ms * u64::from(scale);
        let mut bad = Vec::new();
        for n in 0..12 {
            for takes in [of(5), of(100)] {
                let slow = Driver { takes, ..WELL };
                bad.push(Driver {
                    hangs_at: n,
                    ..slow
                });
                bad.push(Driver { ends_at: n, ..slow });
            }
        }
        for takes in [200, 499, 500, 501, 800] {
            for arms_late in [false, true] {
                bad.push(Driver {
                    takes: of(takes),
                    arms_late,
                    ..WELL
                });
            }
        }
        for driver in bad {
            for kind in [ANY, short(scale)] {
                let mut order = Stops::of(&m, scale).begin(None, START);
                let mut guard = guard(&order, USUAL, scale);
                let mut w = World::new(kind, of(USUAL.into()), driver);
                let end = w.run(&mut order, &mut guard, all_of_it(&m, scale));
                w.holds(scale);
                match (w.armed, driver.hangs_at) {
                    // The call that hung, and none after it.
                    (Some(_), n) if n < 12 => assert!(w.calls.len() <= n + 1, "{driver:?}"),
                    (None, _) => assert!(w.calls.len() <= TRIES.into(), "{driver:?}"),
                    _ => {}
                }
                match end {
                    End::Power(_) => ends += 1,
                    End::Reset(at) => {
                        resets += 1;
                        let said = w.gave_up.expect("the log says why");
                        // Nothing armed it in this shutdown, or this did.
                        let least = said.unwrap_or(START + of(USUAL.into()) * 7 / 4);
                        assert!(at >= least, "{} ms early, {driver:?}", least - at);
                        let late = at - least;
                        assert!(driver.arms_late || late <= driver.takes, "{late} ms late");
                    }
                    End::Hung(_) => panic!("nobody told it to"),
                }
            }
        }
    }
    assert!(resets > 50 && ends > 50, "{resets} resets, {ends} ends");
}

/// Hardware with the usual time that refuses its long one gets an answer within
/// 100 ms, times the scale, for as long as the longest shutdown takes, with steps
/// of any length: nobody gives up.
#[test]
fn a_driver_that_takes_100_ms_is_good_enough() {
    let m = longest();
    for scale in [1, 3] {
        for step in [10, 1_000, 14_999, 15_000, 40_000, 103_500] {
            let of = |ms: u64| ms * u64::from(scale);
            let order = Stops::of(&m, scale).begin(None, START);
            let mut guard = guard(&order, USUAL, scale);
            let slow = Driver {
                takes: of(100),
                ..WELL
            };
            let mut w = World::new(short(scale), of(USUAL.into()), slow);
            let end = START + order.longest_ms() + of(CALLS_MS);
            while w.now < end {
                w.before_step(&mut guard).expect("no reset in a call");
                w.pass(of(step).min(end - w.now)).expect("no reset");
            }
            assert_eq!(w.gave_up, None, "steps of {step} ms: {:?}", w.calls);
            w.holds(scale);
        }
    }
}

/// The longest step that the manifest's check lets through is never reset, though
/// a quarter of the usual time has passed when it begins. One of 7/4 of the usual
/// time is the longest that isn't.
#[test]
fn the_longest_step_is_the_longest() {
    let m = longest();
    for usual in [5_000, 20_000, USUAL] {
        let kind = Kind::Generic { most: usual.into() };
        let after = |step: u64| {
            let order = Stops::of(&m, 1).begin(None, START);
            let mut guard = guard(&order, usual, 1);
            let mut w = World::new(kind, usual.into(), WELL);
            w.before_step(&mut guard).expect("no reset");
            // The last answered call began when its answer was not there yet.
            let began = w.now - WELL.takes;
            w.pass(began + u64::from(usual) / 4 - 1 - w.now)
                .expect("no reset");
            let calls = w.calls.len();
            w.before_step(&mut guard).expect("no reset");
            assert_eq!(w.calls.len(), calls, "it isn't time yet");
            w.pass(step)
        };
        let longest = longest_step_ms(usual);
        assert_eq!(after(longest), Ok(()));
        assert_eq!(after(longest + MARGIN_MS + CALL_MS), Ok(()));
        let past = longest + MARGIN_MS + CALL_MS + 1 + WELL.takes;
        assert!(matches!(after(past), Err(End::Reset(_))));
    }
    // The check holds just that, for a question as for a clear.
    let of = |ms: u32, pages: u32| {
        let mut e = servers();
        e[place("storage")].stop_within_ms = ms;
        e[place("disk")].jobs.limit_pages = pages;
        e[place("storage")].ready_within_ms = 5_000;
        let phases = [0, 0, 10_000, 100_000, 0, 0, 5_000, 2_000, 0];
        Manifest {
            watchdog: watchdog("watchdog", 20_000),
            ..with_phases(manifest_of(e), phases)
        }
    };
    assert_eq!(passes(&of(33_500, 512)), Ok(()));
    assert_eq!(passes(&of(33_501, 512)), Err(Reason::OutlastsWatchdog));
    assert_eq!(passes(&of(1_000, 33_000)), Ok(()));
    assert_eq!(passes(&of(1_000, 33_001)), Err(Reason::OutlastsWatchdog));
}

/// Hardware that refuses its usual time too, as a watchdog of 32 bits at 1 GHz
/// does, is off in the whole boot, and nobody asks it in a shutdown. If one begins
/// before the boot has disarmed it, both times are tried once, and no more.
#[test]
fn hardware_that_refuses_its_usual_time_is_left_alone() {
    let mut guard = Guard::new(LONGEST_MS, USUAL.into(), 1, START);
    let mut asked = Vec::new();
    while let Next::Call(call) = guard.next(START) {
        assert!(asked.len() < MOST_STEPS, "calls without end");
        asked.push(call.ms);
        assert_eq!(guard.went(call, START, Answer::Refused), None);
    }
    let half = ((LONGEST_MS + SPARE_MS) / 2) as u32;
    assert_eq!(asked, [half, USUAL]);
    // The loop took the one word that it is given up.
    assert_eq!(guard.next(START + 100_000), Next::Nothing);
}

/// After the end nobody is asked, and near it the time is what is left.
#[test]
fn after_the_end_nobody_is_asked() {
    let end = START + 1_000 + SPARE_MS;
    for (at, want) in [
        (end - 20_000, Some(10_000)),
        (end - 2, Some(1)),
        (end - 1, None),
        (end, None),
        (u64::MAX, None),
    ] {
        let mut guard = Guard::new(1_000, USUAL.into(), 1, START);
        let ms = match guard.next(at) {
            Next::Call(c) => Some(c.ms),
            _ => None,
        };
        assert_eq!(ms, want, "at {at}");
    }
    // No time overflows, and no time that a call can't name is asked for.
    let mut guard = Guard::new(u64::MAX, u64::MAX, u32::MAX, u64::MAX - 1);
    assert!(matches!(guard.next(u64::MAX), Next::Nothing));
    let mut guard = Guard::new(u64::MAX / 2, u64::MAX, u32::MAX, 0);
    let Next::Call(call) = guard.next(0) else {
        panic!("a call");
    };
    assert_eq!(call.ms, u32::MAX);
    assert_eq!(guard.went(call, 1, Answer::Armed), Some(u32::MAX));
    // It isn't the end's half, so it is renewed.
    assert_eq!(guard.next(2), Next::Nothing);
    assert!(matches!(guard.next(1 << 30), Next::Call(_)));
}

// The seeded runs.

#[derive(Debug, Default)]
struct Met {
    ends: usize,
    renewals: usize,
    hangs: usize,
    gave_up: usize,
    resets: usize,
}

/// A random node, hardware and driver, and a shutdown that may hang at a random
/// place.
fn one(rng: &mut Rng, m: &Manifest<'_>, met: &mut Met) {
    let scale = [1, 1, 3, 100][rng.below(4) as usize];
    let of = |ms: u64| ms * u64::from(scale);
    // Often a short one, since most of these shutdowns are.
    let more = [2_000, 2_000, 55_001][rng.below(3) as usize];
    let usual = 5_000 + rng.below(more) as u32;
    let whole: u32 = m.shutdown.phase_ms.iter().sum();
    let within = match rng.below(3) {
        0 => Some(rng.below(u64::from(whole) + 1) as u32),
        _ => None,
    };
    let kind = match rng.below(4) {
        0 => ANY,
        1 => Kind::Pi,
        // It takes its usual time, or some more.
        _ => Kind::Generic {
            most: of(usual.into()) * (100 + rng.below(30)) / 100,
        },
    };
    let mut order = Stops::of(m, scale).begin(within, START);
    let mut guard = guard(&order, usual, scale);
    // A good driver has an answer for each quarter of the usual time.
    let calls = (order.longest_ms() + of(SPARE_MS)) / (of(usual.into()) / 4) + 4;
    let good = Driver {
        takes: rng.below(of(CALLS_MS) / calls + 1),
        ..WELL
    };
    let is_good = rng.percent(60);
    let driver = match rng.below(3) {
        _ if is_good => good,
        0 => Driver {
            hangs_at: rng.below(6) as usize,
            ..good
        },
        1 => Driver {
            ends_at: rng.below(6) as usize,
            ..good
        },
        _ => Driver {
            takes: rng.below(of(600)),
            arms_late: rng.percent(50),
            ..good
        },
    };
    let mut w = World::new(kind, of(usual.into()), driver);
    if rng.percent(40) {
        w.until_hang = rng.below(120) as usize;
    }
    // What the clears and the other steps may take together.
    let mut own = of(WORK_MS);
    let clears: Vec<u64> = m.entries.iter().map(|e| of(slow_clear_ms(&e))).collect();
    let mut takes = |step: Step, now: u64| match step {
        // An answer that comes too late comes a little later.
        Step::Ask { until, .. } => match rng.below(3) {
            0 => rng.below(until - now + 1),
            _ => until - now + rng.below(100),
        },
        Step::Clear { entry } => {
            let ms = rng.below(clears[entry] + 1).min(own);
            own -= ms;
            ms
        }
        _ => {
            let ms = rng.below(20).min(own);
            own -= ms;
            ms
        }
    };
    let end = w.run(&mut order, &mut guard, &mut takes);
    w.holds(scale);
    met.renewals += usize::from(w.calls.len() > 3);
    met.gave_up += usize::from(w.gave_up.is_some());
    let last = START + order.longest_ms() + of(SPARE_MS) + driver.takes;
    match end {
        End::Power(_) => met.ends += 1,
        // A hung driver of the Pi's lets the board reset sooner. If no call was
        // answered yet, the watchdog runs as the boot left it.
        End::Hung(at) => {
            let last = match w.armed {
                Some(_) => last,
                None => last.max(START + 2 * of(usual.into())),
            };
            assert!(at <= last, "{} ms late", at - last);
            met.hangs += 1;
        }
        End::Reset(at) => {
            assert!(!is_good, "reset at {at}, with {kind:?} and {driver:?}");
            let feeds = matches!(kind, Kind::Pi);
            assert!(w.gave_up.is_some() || feeds, "nobody knows why");
            met.resets += 1;
        }
    }
    assert!(!is_good || w.gave_up.is_none(), "{driver:?}, {:?}", w.calls);
}

#[test]
fn a_good_driver_never_lets_a_shutdown_be_reset() {
    let mut met = Met::default();
    let parts = Parts::new();
    let mut run = |seed| {
        with_random_manifest(&mut Rng::new(seed), &parts, |rng, m| {
            assert_eq!(passes(m), Ok(()));
            one(rng, m, &mut met);
        });
    };
    let alone = std::env::var("GUARD_SEED").ok();
    if let Some(seed) = alone.and_then(|v| v.parse().ok()) {
        return run(seed);
    }
    for seed in 0..runs(RUNS) {
        let run = std::panic::AssertUnwindSafe(|| run(seed));
        if let Err(e) = std::panic::catch_unwind(run) {
            eprintln!("GUARD_SEED={seed} runs this one alone");
            std::panic::resume_unwind(e);
        }
    }
    println!("{met:?}");
    for (n, what) in [
        (met.ends, "shutdowns that came to the power"),
        (met.renewals, "with renewals"),
        (met.hangs, "that hung"),
        (met.gave_up, "whose driver was given up"),
        (met.resets, "that were reset"),
    ] {
        assert!(n >= 20, "only {n} {what}");
    }
}
