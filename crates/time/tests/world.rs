// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clock against a model of the world, in seeded runs.
//!
//! - With an honest driver: 2,000 seeds of 500 events, `KSCHED_RUNS_SCALE`
//!   times as many nightly. A true time, a count that drifts by up to 100
//!   ppm, a clock that ticks in whole seconds and is off by up to 1,000 s,
//!   silences, administrators who know the time to a second and some who
//!   are hours wrong, restarts with the last record, and in every third run
//!   pauses of the machine.
//! - With a driver that lies: always just past the estimate's end, as far
//!   as the window allows, or at random, for 20,000 readings. Five seeds
//!   for each.

mod common;

use aspis_interfaces::aspis::time::v1::types::State;
use aspis_time::{
    clock::{Clock, LARGEST_READING, PERSON, Reading, Refused, Source, USABLE, WINDOW},
    keeper::Desk,
    record::Record,
};
use common::{BUILD, DAY, HOUR, MINUTE, MS, Rng, S, World, date, ready, runs};

const EVENTS: u32 = 500;

/// What the runs came to, to see that they tried what they should, and how
/// near to the limits they came.
#[derive(Default, Debug)]
struct Seen {
    /// The largest uncertainty right after an honest reading, and the
    /// largest that `now` answered with.
    after_reading: u64,
    answered: u64,
    /// The largest error, as a part of the uncertainty, in thousandths.
    error: u64,
    /// The largest error after a pause and a reading that was taken.
    after_pause: u64,
    states: [u64; 5],
    refused: u64,
    back: u64,
    starts: u64,
    changes: u64,
    readings: u64,
}

/// One run of the honest world.
struct Run<'a> {
    rng: Rng,
    world: World,
    clock: Clock,
    desk: Desk,
    /// The time that was vouched for, less the true time.
    vouched: i128,
    /// What was stored last, and `vouched` and `offset` then.
    stored: Option<(Record, i128, bool)>,
    /// Whether what was vouched for has to be within the uncertainty: not
    /// while a pause isn't made up for.
    sound: bool,
    /// Whether the machine stood still since the last reading. A confirmation
    /// then takes the wrong offset, which no rule can see.
    torn: bool,
    /// Whether the hardware clock's offset was taken without that, from a
    /// time above the floor.
    offset: bool,
    floor: i128,
    seen: &'a mut Seen,
}

impl Run<'_> {
    fn check(&mut self) {
        let now = self.world.count;
        let status = self.clock.status(now);
        self.seen.states[usize::from(status.state.0)] += 1;
        let floor = status.floor.as_nanos();
        assert!(floor >= self.floor, "the floor fell");
        self.floor = floor;
        let answer = self.clock.now(now);
        let usable = matches!(status.state, State::SYNCHRONIZED | State::HOLDOVER);
        assert_eq!(answer.is_ok(), usable, "{status:?}");
        if let Some(guess) = status.guess {
            let (time, uncertainty) = (guess.time.as_nanos(), i128::from(guess.uncertainty));
            assert!(time >= floor, "below the floor");
            let error = (time - self.world.truth - self.vouched).abs();
            if self.sound {
                // Even when it may not be relied on.
                assert!(error <= uncertainty, "{error} off, {status:?}");
                let part = error * 1_000 / uncertainty;
                self.seen.error = self.seen.error.max(part as u64);
            }
        }
        if let Ok(answer) = answer {
            assert!(answer.uncertainty <= USABLE);
            self.seen.answered = self.seen.answered.max(answer.uncertainty);
        }
    }

    /// Lets time pass, and looks whether the state changes when it was said
    /// to.
    fn pass(&mut self, time: u64) {
        let now = self.world.count;
        let state = self.clock.state(now);
        match self.clock.next_change(now) {
            Some(change) => {
                assert!(change > now);
                assert_eq!(self.clock.state(change - 1), state, "before {change}");
                assert_ne!(self.clock.state(change), state, "at {change}");
                self.seen.changes += 1;
            }
            None => assert_eq!(self.clock.state(now + 1_000 * DAY), state),
        }
        self.world.pass(time);
    }

    fn reading(&mut self) {
        let trusted = self.clock.clock(self.world.count).trusted;
        self.world.submit(&mut self.rng, &mut self.clock);
        self.torn = false;
        if !trusted {
            return;
        }
        let now = self.world.count;
        let shown = self.clock.clock(now);
        if self.sound {
            // An honest clock is never refused.
            assert_eq!(shown.problem, None, "{shown:?}");
        }
        if shown.problem.is_none() {
            assert_eq!(self.clock.state(now), State::SYNCHRONIZED);
            let answer = self.clock.now(now).unwrap();
            assert!(answer.uncertainty <= LARGEST_READING);
            let error = (answer.time.as_nanos() - self.world.truth - self.vouched).unsigned_abs();
            if self.sound {
                self.seen.after_reading = self.seen.after_reading.max(answer.uncertainty);
                self.seen.readings += 1;
            } else if self.offset {
                // After a short pause the overlap may leave out the true
                // time. Both are still in the reading.
                assert!(error <= u128::from(2 * LARGEST_READING), "{error} off");
                self.seen.after_pause = self.seen.after_pause.max(error as u64);
            }
        }
    }

    /// A person says what time it was at this moment, and answers up to an
    /// hour later.
    fn confirm(&mut self, wrong: i128, go_back: bool) {
        let error = self.rng.around(PERSON);
        let time = self.world.truth + wrong + error;
        let at = self.world.count;
        let late = self.rng.time(1, HOUR);
        self.pass(late);
        if self.rng.one_in(2) {
            self.world.submit(&mut self.rng, &mut self.clock);
            self.torn = false;
        }
        let now = self.world.count;
        if now - at > HOUR {
            return;
        }
        match self
            .desk
            .confirm(&mut self.clock, date(time), at, go_back, now)
        {
            Ok(_) => {
                self.vouched = wrong;
                // The time they meant may be a little below the floor.
                self.offset = !self.torn && (self.world.truth + wrong >= self.floor || go_back);
                self.sound = self.offset;
                if go_back {
                    self.floor = 0;
                    self.seen.back += 1;
                }
                self.store();
            }
            Err(e) => {
                let least = match e {
                    Refused::BeforeBuild(build) => build.as_nanos(),
                    Refused::BeforeFloor(floor) if !go_back => floor.as_nanos(),
                    _ => panic!("{e:?}"),
                };
                assert!(self.world.truth + wrong < least);
                self.seen.refused += 1;
            }
        }
    }

    fn store(&mut self) {
        self.stored = Some((self.clock.record(), self.vouched, self.offset));
        // The keeper's part is keeper_random.rs's.
        self.desk.job();
    }

    fn restart(&mut self) {
        (self.clock, self.desk) = ready();
        self.floor = BUILD as i128 * S as i128;
        self.sound = true;
        if let Some((record, vouched, offset)) = self.stored {
            self.clock.take_in(&record, self.world.count);
            (self.vouched, self.offset) = (vouched, offset);
            self.sound = offset;
            self.seen.starts += 1;
        }
    }
}

#[test]
fn an_honest_clock_is_never_wrong() {
    let mut seen = Seen::default();
    for seed in 0..runs(2_000) {
        let run =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| honest(seed, &mut seen)));
        if let Err(e) = run {
            eprintln!("an_honest_clock_is_never_wrong: seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
    println!("{seen:?}");
    // The runs tried everything.
    assert!(seen.states[1..].iter().all(|&n| n > 1_000), "{seen:?}");
    assert!(seen.refused > 100 && seen.back > 100 && seen.starts > 100);
    assert!(seen.after_reading > 2_500 * MS, "{seen:?}");
}

fn honest(seed: u64, seen: &mut Seen) {
    let mut rng = Rng::seeded(seed);
    let world = World::new(&mut rng);
    let (clock, desk) = ready();
    let mut run = Run {
        rng,
        world,
        clock,
        desk,
        vouched: 0,
        stored: None,
        sound: true,
        torn: false,
        offset: true,
        floor: 0,
        seen,
    };
    let pauses = seed.is_multiple_of(3);
    for _ in 0..EVENTS {
        match run.rng.below(100) {
            // The driver's usual round.
            0..=69 => {
                run.pass(10 * S);
                run.reading();
            }
            // It is silent for up to 12 days.
            70..=77 => {
                let silent = run.rng.time(S, 12 * DAY);
                run.pass(silent);
            }
            78..=81 => run.confirm(0, false),
            // Someone puts it right, even if the floor is above it.
            82..=83 => run.confirm(0, true),
            // Someone is up to 30 days wrong.
            84 => {
                let wrong = run.rng.around(30 * 24) * i128::from(HOUR);
                let back = run.rng.one_in(2);
                run.confirm(wrong, back);
            }
            85..=92 => {
                run.pass(HOUR);
                let now = run.world.count;
                run.desk.look(&mut run.clock, now);
                run.store();
            }
            93..=94 => run.restart(),
            95..=97 if pauses => {
                let pause = run.rng.time(MS, 2 * MINUTE);
                run.world.pause(pause);
                (run.sound, run.torn) = (false, true);
            }
            _ => {
                let time = run.rng.time(1, MINUTE);
                run.pass(time);
            }
        }
        run.check();
    }
}

/// How a driver lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lie {
    /// Up to 100 s from the line, on either side.
    Random,
    /// Just past the estimate's end, as wide and as slow as is allowed.
    Past { up: bool },
    /// The same, but never past the window.
    Within { up: bool },
}

#[test]
fn a_lying_driver_stays_in_the_window() {
    // What was left of the window at the closest approach of each driver.
    let mut least = Vec::new();
    for lie in [
        Lie::Random,
        Lie::Past { up: true },
        Lie::Past { up: false },
        Lie::Within { up: true },
        Lie::Within { up: false },
    ] {
        for every in [50 * MS, S, 10 * S] {
            // Each from a confirmation, and from a run's first reading.
            let left = (0..runs(5))
                .flat_map(|seed| [true, false].map(|c| lying(seed, lie, every, c)))
                .min();
            let left = left.unwrap();
            println!("{lie:?} every {every} ns: {left} ns left");
            least.push((lie, every, left));
        }
    }
    for (lie, every, left) in least {
        // One that knows the window gets to where its reading fills it, or
        // the overlap of two.
        if let Lie::Within { .. } = lie {
            assert!(
                left < i128::from(2 * LARGEST_READING),
                "{lie:?} every {every}: {left}"
            );
        }
    }
}

/// Runs one lying driver, and says how much of the window it left.
fn lying(seed: u64, lie: Lie, every: u64, confirmed: bool) -> i128 {
    let mut rng = Rng::seeded(seed);
    let mut world = World::new(&mut rng);
    let (mut clock, mut desk) = ready();
    world.submit(&mut rng, &mut clock);
    // The anchor: a time, and when.
    let mut at = world.count;
    let mut line = date(world.truth);
    desk.confirm(&mut clock, line, at, false, at).unwrap();
    if !confirmed {
        // The first reading of the next run is the anchor.
        let record = clock.record();
        (clock, _) = ready();
        clock.take_in(&record, at);
        world.submit(&mut rng, &mut clock);
        let shown = clock.clock(world.count);
        (line, at) = (shown.time.unwrap(), shown.at);
    }
    let trust = clock.record().trust.unwrap();
    let offset = i128::from(trust.offset_ms) * i128::from(MS);
    let apart = i128::from(trust.error_ms) * i128::from(MS);
    let mut floor = 0;
    let mut least = i128::MAX;
    let mut hour = world.count + HOUR;
    for _ in 0..20_000 {
        world.pass(every);
        let now = world.count;
        let window = i128::from(WINDOW) + i128::from((now - at).div_ceil(10_000));
        let on_line = line.as_nanos() + i128::from(now - at);
        let guess = clock.status(now).guess.unwrap();
        let (middle, half) = (guess.time.as_nanos(), i128::from(guess.uncertainty));
        // The reading as the clock will see it: from `low` to `high`.
        let wide = i128::from(S + 500 * MS) + 2 * apart;
        // What the drift of the read adds.
        let drift = i128::from(500 * MS / 10_000);
        let low = match lie {
            Lie::Random => on_line + rng.around(100 * S),
            Lie::Past { up: true } => middle + half + 2,
            Lie::Past { up: false } => middle - half - wide - drift - 2,
            Lie::Within { up: true } => {
                (middle + half + 2).min(on_line + window - wide - drift - 2 * i128::from(MS))
            }
            Lie::Within { up: false } => {
                (middle - half - wide - drift - 2).max(on_line - window + 2 * i128::from(MS))
            }
        };
        let reading = Reading {
            // It was read at `before`, half a second ago.
            earliest: date((low + apart - offset).max(0)),
            width: S,
            before: now - 500 * MS,
            after: now,
        };
        clock
            .reading(Source::HARDWARE_CLOCK, &reading, now)
            .unwrap();
        if now >= hour {
            clock.raise_floor(now);
            hour = now + HOUR;
        }
        let status = clock.status(now);
        assert!(status.floor.as_nanos() >= floor);
        floor = status.floor.as_nanos();
        if let Ok(answer) = clock.now(now) {
            let time = answer.time.as_nanos();
            assert!(time >= floor);
            let from = (time - on_line).abs();
            assert!(
                from <= window,
                "seed {seed}, {lie:?} every {every}: {from} from the line, {window} allowed"
            );
            least = least.min(window - from);
        }
    }
    least
}
