// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clock against a model of the world, in seeded runs.
//!
//! - With an honest driver: 2,000 seeds of 500 events, `KSCHED_RUNS_SCALE`
//!   times as many nightly. A true time, a count that drifts by up to 100
//!   ppm, a clock that ticks in whole seconds and is off by up to 1,000 s,
//!   silences, administrators who know the time to a second and some who
//!   are hours wrong, and restarts with the last record. In half of the runs
//!   the machine stands still for up to 30 days at a time, in half of them
//!   the hardware clock jumps as far in either direction, and may jump back:
//!   at any moment, also while a person is being asked.
//! - With a driver that lies: always just past the estimate's end, as far
//!   as the window allows, or at random, for 20,000 readings. Five seeds
//!   for each.

mod common;

use aspis_interfaces::aspis::time::{control::v1::types::Problem, v1::types::State};
use aspis_time::{
    clock::{Clock, LARGEST_READING, PERSON, Reading, Refused, Source, USABLE, WINDOW},
    keeper::Desk,
    record::Record,
};
use common::{BUILD, DAY, HOUR, MINUTE, MS, Rng, S, World, date, ready, runs};

const EVENTS: u32 = 500;

/// What a pause or a jump may be without tearing the clock's line, but for
/// the drift: twice a reading's width with the time that it took. The rest
/// is what the floor may cut off a person's time.
const UNNOTICED: u64 = 2 * (S + 500 * MS) + S + 100 * MS;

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
    /// The largest distance from what the clock says, right after a reading
    /// that was taken after a pause or a jump.
    after_pause: u64,
    /// The largest error that `now` answered with between a pause and the
    /// next reading. Nothing bounds it.
    unseen: u64,
    /// The most that a stored offset was wrong by, beyond its error.
    offset: u64,
    states: [u64; 5],
    refused: u64,
    /// Answers refused because the clock had moved, and offsets that the
    /// next reading ended or proved after a pause or a jump.
    moved: u64,
    ended: u64,
    proved: u64,
    /// Readings that had to be a jump, and that had to end one.
    jumped: u64,
    healed: u64,
    /// Readings inside the window and below the floor.
    low: u64,
    back: u64,
    starts: u64,
    changes: u64,
    readings: u64,
}

/// What has happened to the count or the clock since a reading that a later
/// one is to be held against.
#[derive(Clone, Copy, Default)]
struct Gap {
    /// That reading's moment.
    from: u64,
    /// How often the machine stood still, and the clock jumped.
    pauses: u32,
    jumps: u32,
    /// Whether a reading has come since the last of them that was sure to
    /// show it. A small one may show later.
    read: bool,
}

impl Gap {
    /// The most of it that no reading shows. None if a jump may have made up
    /// for something else, which no reading ever shows.
    fn unnoticed(self, now: u64) -> Option<i128> {
        let one = self.jumps == 0 || self.jumps == 1 && self.pauses == 0;
        one.then_some(unnoticed(now - self.from))
    }
}

/// How far the clock may move in this time without tearing its line.
fn unnoticed(time: u64) -> i128 {
    i128::from(UNNOTICED + 2 * time.div_ceil(10_000))
}

/// One run of the honest world.
struct Run<'a> {
    rng: Rng,
    world: World,
    clock: Clock,
    desk: Desk,
    /// The time that was vouched for, less the true time.
    vouched: i128,
    /// What was stored last, and `vouched` then.
    stored: Option<(Record, i128)>,
    /// Whether what was vouched for has to be within the uncertainty.
    sound: bool,
    /// What has disturbed the clock since the last reading before the last
    /// confirmation, or since the run began. Without it no reading of a
    /// trusted clock may be refused.
    gap: Option<Gap>,
    /// Whether the time was cut off at the floor, or the stored floor is no
    /// longer below the clock.
    cut: bool,
    /// How long the machine stood still since the last reading, and how far
    /// the clock moved from the count.
    paused: u64,
    moved: i128,
    /// The last reading, and the first of the run.
    read: u64,
    first: Option<u64>,
    /// When the anchor was set, and how far the clock has moved from it.
    anchor: Option<u64>,
    off_line: i128,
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
            } else if usable && self.paused > 0 {
                self.seen.unseen = self.seen.unseen.max(error as u64);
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

    fn gap(&mut self) -> &mut Gap {
        let from = self.read;
        let gap = self.gap.get_or_insert(Gap {
            from,
            ..Gap::default()
        });
        gap.read = false;
        gap
    }

    /// The machine stands still.
    fn pause(&mut self) {
        let most = self.rng.pick(&[5 * S, 2 * MINUTE, 30 * DAY]);
        let time = self.rng.time(MS, most);
        self.world.pause(time);
        self.gap().pauses += 1;
        self.off_line += i128::from(time);
        self.paused += time;
        self.moved += i128::from(time);
        self.sound = false;
    }

    /// The hardware clock jumps.
    fn jump(&mut self, by: i128) {
        self.world.jump(by);
        self.gap().jumps += 1;
        self.off_line += by;
        self.moved += by;
    }

    /// The driver reads the clock and hands it in.
    fn submit(&mut self) {
        self.world.submit(&mut self.rng, &mut self.clock);
        let since = self.world.count - self.read;
        if let Some(gap) = &mut self.gap {
            gap.read |= self.moved.abs() > unnoticed(since);
        }
        self.read = self.world.count;
        self.first = self.first.or(Some(self.read));
        (self.paused, self.moved) = (0, 0);
        let shown = self.clock.clock(self.read);
        if shown.trusted && shown.problem.is_none() {
            if self.anchor.is_none() {
                (self.anchor, self.off_line) = (Some(self.read), 0);
            }
            if self.gap.is_some() || self.cut {
                // It follows the clock now.
                self.sound = false;
            }
        }
    }

    /// The date that the trusted clock says, less the true time.
    fn says(&self) -> Option<i128> {
        let trust = self.clock.record().trust?;
        Some(self.world.off + i128::from(trust.offset_ms) * i128::from(MS))
    }

    fn reading(&mut self) {
        let trusted = self.clock.clock(self.world.count).trusted;
        let proven = self.clock.record().trust.is_some();
        let anchor = self.anchor;
        self.submit();
        if !trusted {
            return;
        }
        let now = self.world.count;
        let shown = self.clock.clock(now);
        if self.gap.is_none() && !self.cut {
            // An honest clock is never refused.
            assert_eq!(shown.problem, None, "{shown:?}");
        }
        if !proven {
            self.first(shown.problem);
        } else if let Some(anchor) = anchor {
            self.window(anchor, shown.problem);
        }
        if shown.problem.is_some() {
            return;
        }
        assert_eq!(self.clock.state(now), State::SYNCHRONIZED);
        let answer = self.clock.now(now).unwrap();
        assert!(answer.uncertainty <= LARGEST_READING);
        // After a short pause the overlap may leave out what the clock says.
        // Both are still in the reading.
        let from = answer.time.as_nanos() - self.world.truth - self.says().unwrap();
        assert!(from.abs() <= i128::from(2 * LARGEST_READING), "{from} off");
        if self.gap.is_some() || self.cut {
            self.seen.after_pause = self.seen.after_pause.max(from.unsigned_abs() as u64);
        } else {
            self.seen.after_reading = self.seen.after_reading.max(answer.uncertainty);
            self.seen.readings += 1;
        }
        // The offset is written once it is proven.
        self.store();
    }

    /// The first reading since a confirmation. It proves the offset, or ends
    /// the trust.
    fn first(&mut self, problem: Option<Problem>) {
        let now = self.world.count;
        if problem.is_some() {
            assert_eq!(problem, Some(Problem::JUMPED));
            assert!(self.gap.is_some(), "nothing had happened");
            assert!(!self.clock.clock(now).trusted);
            assert_eq!(self.clock.state(now), State::UNSYNCHRONIZED);
            self.seen.ended += 1;
            return;
        }
        let trust = self.clock.record().trust.expect("it is proven");
        let wrong = (self.says().unwrap() - self.vouched).abs();
        let over = (wrong - i128::from(trust.error_ms) * i128::from(MS)).max(0);
        let most = match self.gap {
            None if self.cut => Some(i128::from(2 * S)),
            None => Some(0),
            Some(gap) => gap.unnoticed(now),
        };
        if let Some(most) = most {
            assert!(over <= most, "an offset {over} off, {most} may be");
            self.seen.offset = self.seen.offset.max(over as u64);
        }
        self.seen.proved += u64::from(self.gap.is_some());
    }

    /// Whether a reading of a proven clock went as the window says.
    fn window(&mut self, anchor: u64, problem: Option<Problem>) {
        let now = self.world.count;
        let far = self.off_line.abs();
        let drift = i128::from(2 * (now - anchor).div_ceil(10_000));
        let (window, spare) = (i128::from(WINDOW), i128::from(10 * S));
        let jumped = self.clock.state(now) == State::UNSYNCHRONIZED;
        if far > window + drift + spare {
            // However far, and in either direction.
            assert_eq!(problem, Some(Problem::JUMPED), "{far} off the line");
            assert!(jumped && self.clock.now(now).is_err());
            self.seen.jumped += 1;
        } else if far + drift + spare < window {
            assert_ne!(problem, Some(Problem::JUMPED), "{far} off the line");
            self.seen.healed += u64::from(problem.is_none() && far > 0);
        }
        if problem == Some(Problem::BEFORE_FLOOR) {
            let says = self.world.truth + self.says().unwrap();
            assert!(says <= self.floor, "it isn't below the floor");
            self.seen.low += 1;
        }
    }

    /// The person's answer came to nothing, so what had happened before it
    /// still counts.
    fn refused(&mut self, before: Option<Gap>) {
        self.gap = self.gap.or(before);
        let shown = self.clock.clock(self.world.count);
        if self.gap.is_some() && shown.trusted && shown.problem.is_none() {
            self.sound = false;
        }
    }

    /// A person says what time it was at this moment, and answers up to an
    /// hour later. Anything may happen meanwhile.
    fn confirm(&mut self, wrong: i128, go_back: bool, trouble: Trouble) {
        let error = self.rng.around(PERSON);
        let time = self.world.truth + wrong + error;
        let at = self.world.count;
        // What came before counts if no reading has shown it yet, or if this
        // confirmation is refused.
        let before = self.gap;
        if self.gap.is_some_and(|gap| gap.read) {
            self.gap = None;
        }
        let late = self.rng.time(1, HOUR);
        self.pass(late);
        let (truth, count) = (self.world.truth, self.world.count);
        if self.rng.one_in(3) {
            trouble.one(self);
        }
        let paused = self.world.truth - truth;
        assert_eq!(count, self.world.count);
        let more = self.rng.time(1, MINUTE);
        self.world.pass(more);
        let reading = self.rng.one_in(2);
        if reading {
            self.submit();
        }
        let now = self.world.count;
        if now - at > HOUR {
            self.refused(before);
            return;
        }
        let got = self
            .desk
            .confirm(&mut self.clock, date(time), at, go_back, now);
        if got == Err(Refused::ClockMoved) {
            let late = self.first.is_some_and(|first| first >= at);
            assert!(late || self.gap.is_some(), "nothing had happened");
            self.seen.moved += 1;
            self.refused(before);
            return;
        }
        if reading
            && let Some(gap) = self.gap
            && gap.jumps == 0
            && let Some(most) = gap.unnoticed(now)
        {
            assert!(paused <= most, "{paused} missing, and nobody noticed");
        }
        // What the count has of the time since then.
        let held = self.world.truth + wrong - paused;
        match got {
            Ok(_) => {
                self.vouched = wrong;
                // The time they meant may be a little below the floor.
                self.cut = held < self.floor && !go_back;
                self.sound = !self.cut && paused == 0;
                (self.anchor, self.off_line) = (Some(now), 0);
                if go_back {
                    self.floor = 0;
                    self.seen.back += 1;
                }
                assert_eq!(self.clock.record().trust, None, "nothing proves it");
                self.store();
            }
            Err(e) => {
                let least = match e {
                    Refused::BeforeBuild(build) => build.as_nanos(),
                    Refused::BeforeFloor(floor) if !go_back => floor.as_nanos(),
                    _ => panic!("{e:?}"),
                };
                assert!(held < least);
                self.refused(before);
                self.seen.refused += 1;
            }
        }
    }

    /// The main thread looks, and what it wants written is on the disk. The
    /// keeper's part is keeper_random.rs's.
    fn store(&mut self) {
        let now = self.world.count;
        self.desk.look(&mut self.clock, now);
        if let Some(job) = self.desk.job() {
            self.stored = Some((job.record, self.vouched));
        }
    }

    fn restart(&mut self) {
        (self.clock, self.desk) = ready();
        self.floor = BUILD as i128 * S as i128;
        (self.sound, self.cut, self.gap) = (true, false, None);
        (self.paused, self.moved, self.anchor) = (0, 0, None);
        self.first = None;
        let Some((record, vouched)) = self.stored else {
            return;
        };
        self.clock.take_in(&record, self.world.count);
        self.vouched = vouched;
        self.seen.starts += 1;
        if let Some(trust) = record.trust {
            // A new run believes the clock where it is.
            let says = self.says().unwrap();
            if (says - vouched).abs() > i128::from(trust.error_ms) * i128::from(MS) {
                self.vouched = says;
            }
            let above = self.world.truth + says - i128::from(record.floor) * i128::from(S);
            self.cut = !(0..=i128::from(399 * DAY)).contains(&above);
        }
    }
}

/// What may happen to the machine and the clock in a run.
#[derive(Clone, Copy)]
struct Trouble {
    pauses: bool,
    jumps: bool,
}

impl Trouble {
    fn one(self, run: &mut Run<'_>) {
        if self.pauses && (!self.jumps || run.rng.one_in(2)) {
            run.pause();
        } else if self.jumps {
            // Half of the time back to where it was at the anchor.
            let back = -run.off_line;
            let by = if back != 0 && run.rng.one_in(2) {
                back
            } else {
                let most = run.rng.pick(&[5 * S, 2 * MINUTE, 30 * DAY]);
                let by = i128::from(run.rng.time(MS, most));
                if run.rng.one_in(2) { by } else { -by }
            };
            run.jump(by);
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
    for n in [
        seen.refused,
        seen.moved,
        seen.ended,
        seen.proved,
        seen.jumped,
        seen.healed,
        seen.low,
        seen.back,
        seen.starts,
    ] {
        assert!(n > 100, "{seen:?}");
    }
    assert!(seen.after_reading > 2_500 * MS, "{seen:?}");
    // What nobody can see isn't in the uncertainty.
    assert!(seen.unseen > DAY, "{seen:?}");
}

fn honest(seed: u64, seen: &mut Seen) {
    let mut rng = Rng::seeded(seed);
    let world = World::new(&mut rng);
    let (clock, desk) = ready();
    let mut run = Run {
        rng,
        read: world.count,
        first: None,
        world,
        clock,
        desk,
        vouched: 0,
        stored: None,
        sound: true,
        gap: None,
        cut: false,
        paused: 0,
        moved: 0,
        anchor: None,
        off_line: 0,
        floor: 0,
        seen,
    };
    let trouble = Trouble {
        pauses: seed.is_multiple_of(4) || seed % 4 == 1,
        jumps: seed.is_multiple_of(4) || seed % 4 == 2,
    };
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
            78..=81 => run.confirm(0, false, trouble),
            // Someone puts it right, even if the floor is above it.
            82..=83 => run.confirm(0, true, trouble),
            // Someone is up to 30 days wrong.
            84 => {
                let wrong = run.rng.around(30 * 24) * i128::from(HOUR);
                let back = run.rng.one_in(2);
                run.confirm(wrong, back, trouble);
            }
            85..=92 => {
                run.pass(HOUR);
                run.store();
            }
            93..=94 => run.restart(),
            95..=97 => trouble.one(&mut run),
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
    // It is honest until the offset is proven.
    world.submit(&mut rng, &mut clock);
    if !confirmed {
        // The first reading of the next run is the anchor.
        let record = clock.record();
        (clock, _) = ready();
        clock.take_in(&record, world.count);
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
