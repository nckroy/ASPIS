// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The keeper, the desk and the clock together, in seeded runs: 1,000 seeds
//! of 200 events, `KSCHED_RUNS_SCALE` times as many nightly.
//!
//! A stored record with a floor below, inside and above what is confirmed
//! arrives before a confirmation and after it, up to 40 days after. The
//! node's UUID comes at once, late, or not before the end. The store is
//! offline, hangs, or says that the record is damaged. The record may be one
//! that the last run set and didn't commit. The bench checks
//! every step (common/bench.rs), and this file what the clock says.

mod common;

use aspis_interfaces::aspis::time::{
    control::v1::types::{Problem, StoreState},
    v1::types::State,
};
use aspis_time::{
    clock::{LARGEST_READING, PERSON, Refused, Taken},
    keeper::{Failure, LAST_DELAY, TRY},
    record::{Record, Trust},
};
use common::{
    DAY, HOUR, MINUTE, Rng, S, World,
    bench::{Bench, Disk, Late, Mode, Near, Op},
    date, runs,
};

const EVENTS: u32 = 200;
const OFFLINE: Mode = Mode::Fails(Failure::Unavailable);
const DAMAGED: Mode = Mode::Fails(Failure::Damaged);

/// How often each thing happened, to see that the runs try it.
#[derive(Default, Debug)]
struct Seen {
    /// Records from before a confirmation.
    whole: u64,
    /// Floors after one that were taken: up to the estimate's earliest end,
    /// to the time that was vouched for, and later than that.
    below: u64,
    honest: u64,
    inside: u64,
    /// Floors that overruled one: inside the estimate, which had grown since
    /// the confirmation, and above it.
    grown: u64,
    above: u64,
    /// Of those two, how many came after a `go_back`.
    above_back: u64,
    /// Late records after two confirmations or more, more than a day after
    /// the last one, and after a first try that took its 120 s.
    second: u64,
    holdover: u64,
    third: u64,
    /// Readings below the floor of a record that nobody confirmed before.
    refused: u64,
    /// The largest error of a clock that such a floor misled, after a
    /// reading was taken again.
    misled: u64,
    loading: u64,
    /// Records that the last run set and didn't commit.
    only_set: u64,
    /// Answers about a moment before the clock's first reading.
    unseen: u64,
    durable: u64,
}

struct Run<'a> {
    rng: Rng,
    b: Bench,
    /// Whether the time that was vouched for has to be in the estimate: not
    /// if a floor above it came, until the next confirmation.
    sound: bool,
    /// Whether the late record was counted.
    late: bool,
    /// When a person last confirmed, and whether with `go_back`.
    since: u64,
    back: bool,
    floor: i128,
    seen: &'a mut Seen,
}

impl Run<'_> {
    /// What was vouched for.
    fn time(&self) -> i128 {
        self.b.world.truth + self.b.vouched
    }

    fn confirm(&mut self, wrong: i128, go_back: bool) {
        let error = self.rng.around(PERSON);
        let (time, at) = (self.b.world.truth + wrong + error, self.b.now());
        let took = self.rng.time(1, 2 * MINUTE);
        self.pass(took);
        match self.b.confirm(date(time), at, go_back) {
            Ok(_) => {
                self.b.vouched = wrong;
                self.sound = go_back || self.time() >= self.floor;
                (self.since, self.back) = (self.b.now(), go_back);
                if go_back {
                    self.floor = 0;
                }
            }
            Err(Refused::Loading) => self.seen.loading += 1,
            Err(Refused::ClockMoved) => {
                // Only the run's first reading leaves a moment unseen.
                assert!(self.b.first.is_some_and(|first| first >= at));
                self.seen.unseen += 1;
            }
            Err(Refused::BeforeFloor(floor)) => {
                assert!(!go_back && self.b.world.truth + wrong < floor.as_nanos());
            }
            Err(Refused::BeforeBuild(build)) => {
                assert!(self.b.world.truth + wrong < build.as_nanos());
            }
            Err(e) => panic!("{e:?}"),
        }
        self.check();
    }

    fn pass(&mut self, time: u64) {
        self.b.pass(&mut self.rng, time);
        self.check();
    }

    fn check(&mut self) {
        let now = self.b.now();
        let status = self.b.clock.status(now);
        if let Some(late) = self.b.late.filter(|_| !self.late) {
            self.late = true;
            self.count(&late);
        }
        let floor = status.floor.as_nanos();
        assert!(floor >= self.floor, "the floor fell");
        self.floor = floor;
        // An honest clock is never refused, whatever floor came late. But
        // for a record that nobody confirmed before, with a floor in the
        // future.
        for (at, problem, below) in std::mem::take(&mut self.b.refused) {
            let whole = self.b.late.is_some_and(|l| l.taken == Taken::Whole);
            assert!(
                problem == Problem::BEFORE_FLOOR && below > 0 && whole && !self.sound,
                "refused at {at}: {problem:?}, {below} below, {:?}",
                self.b.late
            );
            self.seen.refused += 1;
        }
        let Some(guess) = status.guess else {
            return;
        };
        assert!(guess.time >= status.floor);
        let error = (guess.time.as_nanos() - self.time()).unsigned_abs();
        if self.sound {
            assert!(error <= guess.uncertainty.into(), "{error}, {status:?}");
        } else if status.state == State::SYNCHRONIZED && self.b.taken > self.b.late.map(|l| l.at) {
            // Both are in the last reading.
            assert!(error <= u128::from(2 * LARGEST_READING), "{error} off");
            self.seen.misled = self.seen.misled.max(error as u64);
        }
    }

    /// Counts a late record.
    fn count(&mut self, late: &Late) {
        if late.taken == Taken::Whole {
            self.seen.whole += 1;
            // Its trust is right, and so is the first reading.
            self.b.vouched = 0;
            self.sound = late.floor <= late.time;
            return;
        }
        if late.floor > late.time {
            self.sound = false;
        }
        let seen = &mut self.seen;
        let (earliest, latest) = late.ends.unwrap();
        if late.taken == Taken::Floor {
            let kind = if late.floor <= earliest {
                &mut seen.below
            } else if late.floor <= late.time {
                &mut seen.honest
            } else {
                &mut seen.inside
            };
            *kind += 1;
        } else {
            let kind = if late.floor <= latest {
                &mut seen.grown
            } else {
                &mut seen.above
            };
            *kind += 1;
            seen.above_back += u64::from(self.back);
        }
        seen.second += u64::from(self.b.clock.confirmed() > 1);
        seen.holdover += u64::from(late.at.saturating_sub(self.since) > DAY);
    }

    /// The store and the UUID are there. Within 5 minutes and one job, the
    /// last confirmation is on the disk.
    fn settle(&mut self) {
        let disk = self.b.disk();
        (disk.mode, disk.once, disk.node) = (Mode::Good, None, true);
        disk.changes += 1;
        self.pass(LAST_DELAY + TRY);
        let last = self.b.clock.confirmed();
        if last > self.b.overruled {
            assert_eq!(self.b.durable(), last);
            assert_eq!(self.b.store(), StoreState::READY);
            self.seen.durable += 1;
        } else {
            assert_eq!(self.b.durable(), 0);
        }
        if self.b.desk.expects() {
            // An hourly write began just now. It is over soon.
            self.pass(2 * S);
        }
        assert!(!self.b.desk.expects(), "{:?}", self.b.keeper.report());
    }

    /// Confirmations before the record, which comes minutes or days after.
    fn late_record(&mut self) {
        let slow = self.rng.one_in(4);
        let disk = self.b.disk();
        if slow {
            // The first try takes its whole time.
            (disk.node, disk.once, disk.mode) = (true, Some((0, Mode::Slow)), Mode::Hangs);
        } else {
            disk.mode = OFFLINE;
        }
        self.confirm(0, false);
        self.pass(TRY + S);
        assert_ne!(self.b.store(), StoreState::LOADING);
        for _ in 0..=self.rng.below(3) {
            let back = self.rng.one_in(4);
            self.confirm(0, back);
        }
        if slow {
            // The second one fails as well, and the third finds it.
            self.b.disk().mode = OFFLINE;
            for _ in 0..LAST_DELAY / S {
                if self.b.ops().iter().filter(|op| **op == Op::Settle).count() >= 2 {
                    break;
                }
                self.pass(S);
            }
            self.seen.third += 1;
        }
        let driver = self.b.driver.take();
        if self.rng.one_in(2) {
            self.silent(40 * DAY);
        }
        if self.rng.one_in(4) {
            self.confirm(0, false);
        }
        let disk = self.b.disk();
        (disk.mode, disk.once, disk.node) = (Mode::Good, None, true);
        if self.rng.one_in(3) {
            // A confirmation starts the keeper, so the record comes at once.
            let (time, at) = (date(self.b.world.truth), self.b.now());
            self.b.vouched = 0;
            if self.b.confirm(time, at, false).is_ok() {
                (self.since, self.back, self.sound) = (at, false, true);
            }
        }
        for _ in 0..LAST_DELAY / S + 2 {
            if self.late {
                break;
            }
            self.pass(S);
        }
        // The clock's next reading, right after the record or later.
        self.b.driver = driver;
        if driver.is_some() && self.rng.one_in(2) {
            self.b.read(&mut self.rng);
            self.check();
        }
        self.settle();
    }

    /// The driver says nothing for a while, and the main thread looks less
    /// often, so that the test has less to do.
    fn silent(&mut self, most: u64) {
        let time = self.rng.time(MINUTE, most);
        let driver = self.b.driver.take();
        self.b.every = 2 * MINUTE;
        self.pass(time);
        self.b.every = S;
        self.b.driver = driver;
    }
}

#[test]
fn a_late_record_never_loses_a_higher_floor() {
    let mut seen = Seen::default();
    for seed in 0..runs(1_000) {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(seed, &mut seen)));
        if let Err(e) = run {
            eprintln!("a_late_record_never_loses_a_higher_floor: seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
    println!("{seen:?}");
    // The runs tried everything.
    for n in [
        seen.whole,
        seen.below,
        seen.honest,
        seen.inside,
        seen.grown,
        seen.above,
        seen.above_back,
        seen.second,
        seen.holdover,
        seen.third,
        seen.refused,
        seen.loading,
        seen.only_set,
        seen.unseen,
        seen.durable,
    ] {
        assert!(n >= 20, "{seen:?}");
    }
}

fn run(seed: u64, seen: &mut Seen) {
    let mut rng = Rng::seeded(seed);
    let world = World::new(&mut rng);
    let mut disk = Disk::new();
    disk.node = rng.one_in(2);
    disk.object = rng.one_in(2);
    disk.mode = rng.pick(&[Mode::Good, Mode::Good, OFFLINE, Mode::Hangs, DAMAGED]);
    // What an earlier run found, whose floor is chosen when it is read.
    let trust = Trust {
        offset_ms: (-world.off / 1_000_000) as i64,
        error_ms: 1_600,
    };
    let trust = (!rng.one_in(4)).then_some(trust);
    let near = rng.pick(&[
        Near::Earliest,
        Near::Time,
        Near::Latest,
        Near::Said,
        Near::Said,
    ]);
    let far = rng.pick(&[0, 1, 1, 3, 3, 60, 86_400]);
    let later = Some((near, rng.around(far * S), trust));
    let record = rng.below(10);
    if record == 0 {
        disk.holds(&[3; 9]);
    }
    // The bench keeps the disk's own behind what was set.
    let only_set = record > 1 && rng.one_in(3);
    if only_set {
        let floor = common::build().seconds();
        let kept = Record {
            floor,
            trust: None,
            hops: 0,
        }
        .encode()
        .unwrap();
        (disk.object, disk.kept) = (true, Some(kept.octets().to_vec()));
    }
    let mut b = Bench::new(world, disk);
    if record > 1 {
        b.later = later;
    }
    b.driver = (!rng.one_in(4)).then_some(10 * S);
    let mut run = Run {
        rng,
        b,
        sound: true,
        late: false,
        since: 0,
        back: false,
        floor: 0,
        seen,
    };
    if seed.is_multiple_of(2) {
        run.late_record();
    }
    for _ in 0..EVENTS {
        match run.rng.below(100) {
            0..=54 => {
                let time = run.rng.time(1, 2 * MINUTE);
                run.pass(time);
            }
            55..=59 => {
                let time = run.rng.time(S, 3 * HOUR);
                run.pass(time);
            }
            60..=62 => run.silent(10 * DAY),
            63 => run.settle(),
            64..=74 => run.confirm(0, false),
            75..=77 => run.confirm(0, true),
            78..=79 => {
                let wrong = run.rng.around(48) * i128::from(HOUR);
                let back = run.rng.one_in(2);
                run.confirm(wrong, back);
            }
            80..=85 => {
                run.b.disk().node = true;
                run.b.disk().changes += 1;
            }
            86..=89 => run.b.driver = (!run.rng.one_in(4)).then_some(10 * S),
            _ => {
                run.b.disk().mode = run.rng.pick(&[
                    Mode::Good,
                    Mode::Good,
                    OFFLINE,
                    Mode::Hangs,
                    Mode::Slow,
                    DAMAGED,
                ]);
            }
        }
    }
    run.settle();
    run.seen.only_set += u64::from(only_set && run.late);
}
