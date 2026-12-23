// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What public servers agree on beside confirmations, readings, pauses,
//! failing disks and late records, in seeded runs: 1,000 seeds of 200
//! events, `KSCHED_RUNS_SCALE` times as many nightly (ADR 0088, rule 11).
//!
//! People and servers are right, or wrong by up to two years. The bench
//! checks what is written and what `durable` says (common/bench.rs). This
//! file holds each agreement against a second reading of the table in
//! `Clock::agreed`, and checks after each event that the floor didn't fall,
//! that nothing is said in a dispute, and that the record of the moment can
//! be read again.

mod common;

use aspis_interfaces::aspis::time::{
    control::v1::types::{NetworkState, Problem},
    v1::types::State,
};
use aspis_time::{
    clock::{DIFFERS, FAR_AHEAD, NotAgreed, OLDEST_AGREED, PERSON, Taken, WIDEST_AGREED},
    keeper::{Failure, LAST_DELAY, TRY},
    record::{Record, Trust},
};
use common::{
    DAY, HOUR, MINUTE, Rng, S, World,
    bench::{Bench, Disk, Mode, Near},
    date, runs,
};

const EVENTS: u32 = 200;
const OFFLINE: Mode = Mode::Fails(Failure::Unavailable);
const DAMAGED: Mode = Mode::Fails(Failure::Damaged);

/// How often each thing happened, to see that the runs try it.
#[derive(Default, Debug)]
struct Seen {
    loading: u64,
    moved_on: u64,
    first: u64,
    close: u64,
    won: u64,
    /// Refusals: without a date, a little below the floor, outside the
    /// limits and in dispute, a person's word, and one who insists.
    none: u64,
    low: u64,
    outside: u64,
    person: u64,
    insisted: u64,
    /// Disputes that a person ended, that they ended by saying what the
    /// servers did, and that servers ended.
    settled: u64,
    sided: u64,
    ended: u64,
    /// Refused only because of what a person said: it doesn't differ from
    /// the date.
    crept: u64,
    /// Taken although a person had confirmed another time before, and
    /// servers had agreed with it since.
    lasted: u64,
    /// Dates that honest servers put right, by over a minute.
    right: u64,
    /// How often the old trust stood in for an unproven one.
    kept: u64,
    late: u64,
    durable: u64,
    /// Runs that the test couldn't follow to their end.
    lost: u64,
}

/// What somebody said: the earliest and the latest that it could be at a
/// moment.
#[derive(Clone, Copy, Debug)]
struct Said {
    earliest: i128,
    latest: i128,
    at: u64,
}

impl Said {
    /// How much time lies between the two at this moment. The count drifts
    /// by a ten thousandth.
    fn apart(self, other: Said, now: u64) -> i128 {
        let later = |s: Said| {
            let age = now - s.at;
            let (age, drift) = (i128::from(age), i128::from(age.div_ceil(10_000)));
            (s.earliest + age - drift, s.latest + age + drift)
        };
        let (a, b) = (later(self), later(other));
        (a.0 - b.1).max(b.0 - a.1)
    }
}

/// Whether it is over a minute. None if it is too close to call, since the
/// middle of an answer is rounded.
fn differs(apart: i128) -> Option<bool> {
    let over = apart - i128::from(DIFFERS);
    (over.abs() > 4).then_some(over > 0)
}

struct Run<'a> {
    rng: Rng,
    b: Bench,
    /// What a person last said, while it counts.
    person: Option<Said>,
    /// Whether a reading may have contradicted it unseen.
    unsure: bool,
    /// Whether servers have agreed with it since.
    agreed: bool,
    insisted: bool,
    disputed: bool,
    /// What the servers said when they last differed and weren't taken.
    against: Option<Said>,
    by_person: u64,
    floor: i128,
    late: bool,
    /// Whether the machine ever stood still. A pause from before a
    /// confirmation may show after it.
    stood: bool,
    /// Whether the test can't follow it any more, and the run is over: a
    /// comparison was too close to call, or hangs on an unseen reading.
    lost: bool,
    seen: &'a mut Seen,
}

impl Run<'_> {
    fn pass(&mut self, time: u64) {
        self.b.pass(&mut self.rng, time);
        self.follow();
        self.check();
    }

    /// Takes note of what the record and the readings did meanwhile.
    fn follow(&mut self) {
        if let Some(late) = self.b.late.filter(|_| !self.late) {
            self.late = true;
            self.seen.late += 1;
            if late.taken == Taken::Overruled {
                (self.person, self.insisted, self.disputed) = (None, false, false);
            }
        }
        for (_, problem, _) in std::mem::take(&mut self.b.refused) {
            // It may be far from what the person said, or not. In a dispute,
            // that one is what is shown.
            let may = [Problem::JUMPED, Problem::NETWORK_DIFFERS].contains(&problem);
            self.unsure |= may && !self.insisted;
        }
    }

    fn check(&mut self) {
        let now = self.b.now();
        let status = self.b.clock.status(now);
        let shown = self.b.clock.clock(now);
        let floor = status.floor.as_nanos();
        assert!(floor >= self.floor, "the floor fell");
        self.floor = floor;
        let differs = shown.problem == Some(Problem::NETWORK_DIFFERS);
        assert_eq!(differs, self.disputed);
        let record = self.b.clock.record();
        if differs {
            assert_eq!(status.state, State::UNSYNCHRONIZED);
            assert!(self.b.clock.now(now).is_err());
            assert_eq!(record.trust, None);
        }
        assert_eq!(shown.by_person, self.by_person);
        assert!(shown.by_person <= shown.confirmed && shown.durable <= shown.confirmed);
        // The next run can read what this one writes.
        assert_eq!(
            Record::decode(record.encode().unwrap().octets()),
            Ok(record)
        );
    }

    fn confirm(&mut self, wrong: i128, go_back: bool) {
        let error = self.rng.around(PERSON);
        let (time, at) = (self.b.world.truth + wrong + error, self.b.now());
        let took = self.rng.time(1, 2 * MINUTE);
        self.pass(took);
        if self.b.confirm(date(time), at, go_back).is_ok() {
            self.b.vouched = wrong;
            let now = self.b.now();
            // What the date is now is what they said.
            let guess = self.b.clock.status(now).guess.unwrap();
            let (t, u) = (guess.time.as_nanos(), i128::from(guess.uncertainty));
            let said = Said {
                earliest: t - u,
                latest: t + u,
                at: now,
            };
            self.seen.settled += u64::from(self.disputed);
            if self.disputed || self.insisted {
                // Only somebody who says something else has insisted.
                let apart = said.apart(self.against.unwrap(), now);
                let insists = differs(apart).unwrap_or(true);
                self.seen.sided += u64::from(!insists);
                self.insisted = insists;
            }
            (self.person, self.unsure, self.agreed) = (Some(said), false, false);
            self.disputed = false;
            self.by_person = self.b.clock.confirmed();
            if go_back {
                self.floor = 0;
            }
        }
        self.check();
    }

    /// The servers agree on a time that is this far wrong, and it is handed
    /// in later.
    fn agree(&mut self, wrong: i128) {
        let half = self.rng.below(WIDEST_AGREED + 1);
        let error = self.rng.around(half);
        let (time, at) = (self.b.world.truth + wrong + error, self.b.now());
        let took = self.rng.time(1, OLDEST_AGREED);
        self.pass(took);
        let now = self.b.now();
        let before = self.b.clock.status(now);
        let shown = self.b.clock.clock(now);
        let got = self.b.agreed(date(time), half, at);
        match got {
            Err(NotAgreed::Loading) => {
                self.seen.loading += 1;
                return;
            }
            Err(NotAgreed::ClockMoved) => {
                self.seen.moved_on += 1;
                assert_eq!(self.b.clock.status(now), before);
                return;
            }
            _ => {}
        }
        // What both allow now, in whole nanoseconds: the count drifts by a
        // ten thousandth.
        let age = now - at;
        let half = i128::from(half + age.div_ceil(10_000));
        let middle = time + i128::from(age);
        let (earliest, latest) = (middle - half, middle + half);
        let floor = before.floor.as_nanos();
        let low = latest < floor;
        let high = latest > floor + i128::from(FAR_AHEAD);
        let apart = before.guess.map(|g| {
            let (t, u) = (g.time.as_nanos(), i128::from(g.uncertainty));
            // The middle is rounded down, by one at most.
            (earliest - (t + u)).max(t - u - latest)
        });
        let said = Said {
            earliest,
            latest,
            at: now,
        };
        // From the date, and from what a person said.
        let from_date = apart.map(|a| differs(a).ok_or(()));
        let from_person = self.person.map(|p| differs(said.apart(p, now)).ok_or(()));
        let both = (from_date.transpose(), from_person.transpose());
        let (from_date, from_person) = match both {
            (Ok(date), Ok(person)) => (date, person == Some(true)),
            _ => {
                self.lost = true;
                return;
            }
        };
        if self.unsure && from_person && from_date == Some(false) {
            // It depends on what nobody can see from here.
            self.lost = true;
            return;
        }
        let seen = &mut *self.seen;
        let want = match from_date.map(|d| d || from_person) {
            None if low || high => {
                seen.none += 1;
                false
            }
            None => {
                seen.first += 1;
                true
            }
            Some(false) => {
                *(if low { &mut seen.low } else { &mut seen.close }) += 1;
                !low
            }
            Some(true) if !low && !high && !from_person => {
                seen.won += 1;
                seen.lasted += u64::from(self.person.is_some() && self.agreed);
                true
            }
            Some(true) if !low && !high && self.unsure && got.is_ok() => {
                assert!(self.stood, "a person's word is gone");
                self.person = None;
                seen.won += 1;
                true
            }
            Some(true) if self.insisted => {
                seen.insisted += 1;
                self.against = Some(said);
                assert_eq!(got, Err(NotAgreed::PersonDiffers));
                false
            }
            Some(true) if low || high => {
                seen.outside += 1;
                (self.disputed, self.against) = (true, Some(said));
                false
            }
            Some(true) => {
                self.unsure = false;
                seen.person += 1;
                seen.crept += u64::from(from_date == Some(false));
                (self.disputed, self.against) = (true, Some(said));
                assert_eq!(got, Err(NotAgreed::PersonDiffers));
                false
            }
        };
        assert_eq!(got.is_ok(), want, "{got:?}, {before:?}");
        let network = self.b.clock.clock(now).network;
        if let Ok(agreed) = got {
            assert_eq!(network, NetworkState::AGREED);
            assert_eq!(agreed.number, shown.confirmed + 1);
            assert_eq!(agreed.moved.is_some(), from_date == Some(true));
            seen.ended += u64::from(self.disputed);
            (self.agreed, self.disputed) = (true, false);
            self.b.vouched = wrong;
            let trust = self.b.clock.record().trust;
            seen.kept += u64::from(trust.is_some());
            assert!(trust.is_none() || from_date != Some(true));
        } else {
            assert_eq!(network, NetworkState::REFUSED);
            // Nothing but the dispute.
            let after = self.b.clock.status(now);
            assert_eq!((after.guess, after.floor), (before.guess, before.floor));
        }
        // Honest servers leave no badly wrong date, but for one who insists.
        if wrong == 0
            && !self.insisted
            && let Ok(answer) = self.b.clock.now(now)
        {
            let off = (answer.time.as_nanos() - self.b.world.truth).unsigned_abs();
            // A pause since the servers were asked is as unseen as any.
            assert!(
                off <= u128::from(answer.uncertainty + 62 * S),
                "{off} off, {got:?}"
            );
            seen.right += u64::from(got.is_ok_and(|a| a.moved.is_some()));
        }
        self.check();
    }

    /// Servers that walk away from the date, each time by less than a minute.
    fn creep(&mut self) {
        let step = self.rng.around(55 * S);
        for n in 1..=4 {
            if self.lost {
                return;
            }
            self.agree(step * n);
        }
    }

    /// The machine stands still, and the hardware clock is read, if it is.
    fn pause(&mut self) {
        let most = self.rng.pick(&[5 * S, 2 * MINUTE, 40 * DAY]);
        let time = self.rng.time(S, most);
        self.b.world.pause(time);
        self.stood = true;
        self.b.vouched -= i128::from(time);
        self.check();
    }

    fn wrong(&mut self) -> i128 {
        let most = self.rng.pick(&[MINUTE, 2 * MINUTE, DAY, 730 * DAY]);
        // Never before 1970, and never so far that the drift counts.
        self.rng.around(most)
    }

    fn settle(&mut self) {
        let disk = self.b.disk();
        (disk.mode, disk.once, disk.node) = (Mode::Good, None, true);
        disk.changes += 1;
        self.pass(LAST_DELAY + TRY);
        let last = self.b.clock.confirmed();
        if last > self.b.overruled {
            assert_eq!(self.b.durable(), last);
            self.seen.durable += 1;
        }
    }
}

#[test]
fn an_agreement_goes_by_the_table() {
    let mut seen = Seen::default();
    for seed in 0..runs(1_000) {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(seed, &mut seen)));
        if let Err(e) = run {
            eprintln!("an_agreement_goes_by_the_table: seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
    println!("{seen:?}");
    assert!(seen.lost < runs(1_000) / 8, "{seen:?}");
    for n in [
        seen.loading,
        seen.moved_on,
        seen.first,
        seen.close,
        seen.won,
        seen.none,
        seen.low,
        seen.outside,
        seen.person,
        seen.insisted,
        seen.settled,
        seen.sided,
        seen.ended,
        seen.crept,
        seen.lasted,
        seen.right,
        seen.kept,
        seen.late,
        seen.durable,
    ] {
        assert!(n >= 20, "{seen:?}");
    }
}

fn run(seed: u64, seen: &mut Seen) {
    let mut rng = Rng::seeded(seed);
    let world = World::new(&mut rng);
    let mut disk = Disk::new();
    disk.node = !rng.one_in(4);
    disk.mode = rng.pick(&[Mode::Good, Mode::Good, OFFLINE, Mode::Hangs, DAMAGED]);
    let trust = Trust {
        offset_ms: (-world.off / 1_000_000) as i64,
        error_ms: 1_600,
    };
    let trust = (!rng.one_in(4)).then_some(trust);
    let near = rng.pick(&[Near::Time, Near::Latest, Near::Said]);
    let far = rng.pick(&[0, 3, 86_400, 100 * 86_400]);
    let later = Some((near, rng.around(far * S), trust));
    let record = rng.below(4);
    if record == 0 {
        disk.holds(&[3; 9]);
    }
    let mut b = Bench::new(world, disk);
    if record > 1 {
        b.later = later;
    }
    b.driver = (!rng.one_in(3)).then_some(10 * S);
    let mut run = Run {
        rng,
        b,
        person: None,
        unsure: false,
        agreed: false,
        insisted: false,
        disputed: false,
        against: None,
        lost: false,
        by_person: 0,
        floor: 0,
        late: false,
        stood: false,
        seen,
    };
    for _ in 0..EVENTS {
        if run.lost {
            run.seen.lost += 1;
            return;
        }
        match run.rng.below(100) {
            0..=39 => {
                let time = run.rng.time(1, 2 * MINUTE);
                run.pass(time);
            }
            40..=44 => {
                let time = run.rng.time(S, 3 * HOUR);
                run.pass(time);
            }
            45..=66 => run.agree(0),
            67..=70 => {
                let wrong = run.wrong();
                run.agree(wrong);
            }
            71 => run.creep(),
            72..=77 => run.confirm(0, false),
            78..=79 => run.confirm(0, true),
            80..=81 => {
                let wrong = run.wrong();
                let back = run.rng.one_in(2);
                run.confirm(wrong, back);
            }
            82..=84 => run.pause(),
            85..=87 => run.b.driver = (!run.rng.one_in(3)).then_some(10 * S),
            88..=89 => {
                run.b.disk().node = true;
                run.b.disk().changes += 1;
            }
            90 => run.settle(),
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
    if run.lost {
        run.seen.lost += 1;
    } else {
        run.settle();
    }
}
