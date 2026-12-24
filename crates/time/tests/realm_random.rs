// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node that asks its realm, in seeded runs: 1,000 seeds of 200 events,
//! `KSCHED_RUNS_SCALE` times as many nightly (ADR 0088, rules 3 to 5).
//!
//! The realm is right, or wrong by up to two years, and so are people and
//! public servers. The machine stands still, the hardware clock is set, the
//! disk fails, and the node starts again after up to five years, on its own
//! disk or on an older one. Its record comes before or after the realm's
//! first answer. The bench checks what is written (common/bench.rs).
//!
//! What this file checks, after each event:
//!
//! - **`now` refuses or is right,** to within its uncertainty and a minute,
//!   from an honest answer of the realm's on until somebody lies, a pause or
//!   a jump may be unseen, or a disk comes back whose offset is wrong. After
//!   that, a wide answer may agree with a date that is further off, by as
//!   much as the answer is wide. Two things are left alone: a person who
//!   insists, and a date that is above a floor which a lie has moved past the
//!   true time.
//! - **An honest answer that is taken leaves a date,** and the honest readings
//!   after it don't take that away, as long as nothing else happens.
//! - **The realm's true time is refused for a reason:** a person said another
//!   one, or a wrong time has moved the floor. Or it is over 400 days above
//!   it, and the node has a date, or a clock that may still give one.
//! - **A time below the floor changes nothing,** and one that is too far ahead
//!   never takes the trust off the disk.
//! - **The floor stands still** while the date rests on an earlier run's word
//!   of the realm alone.

mod common;

use aspis_interfaces::aspis::time::{control::v1::types::Problem, v1::types::State};
use aspis_time::{
    clock::{
        FAR_AHEAD, FIRST_READING, NotAgreed, OLDEST_AGREED, OLDEST_FROM_REALM, PERSON, Taken,
        USABLE, WIDEST_AGREED, WIDEST_FROM_REALM, WINDOW,
    },
    keeper::{Failure, LAST_DELAY, TRY},
    record::Record,
};
use common::{
    DAY, HOUR, MINUTE, Rng, S, World,
    bench::{Bench, Disk, Mode},
    date, runs,
};

const EVENTS: u32 = 200;
const OFFLINE: Mode = Mode::Fails(Failure::Unavailable);
const DAMAGED: Mode = Mode::Fails(Failure::Damaged);
/// A minute, and what readings and answers are rounded by.
const MARGIN: u64 = 62 * S;

/// How often each thing happened, to see that the runs try it.
#[derive(Default, Debug)]
struct Seen {
    loading: u64,
    moved_on: u64,
    /// Honest answers that were the first date, one of those over 400 days
    /// after the floor.
    first: u64,
    late_first: u64,
    /// That agreed, took the place of another date, and ended a dispute or a
    /// jump without moving it.
    agreed: u64,
    won: u64,
    ended: u64,
    /// That were refused, for each reason.
    person: u64,
    insisted: u64,
    low: u64,
    far: u64,
    /// Of the last, those that came before the clock was read.
    waited: u64,
    /// Dates that were wrong by over a minute before an honest answer.
    right: u64,
    /// Lies that were taken.
    lies: u64,
    /// Starts, those with an older disk, and with an offset that is wrong.
    starts: u64,
    restored: u64,
    old_offset: u64,
    /// Late records after the realm's time, and those that overruled it.
    late: u64,
    overruled: u64,
    /// Hours in which the floor stood still under a date, since nobody had
    /// vouched.
    still: u64,
    /// Checks of a date that had to be right, and of one that had to be
    /// there.
    held: u64,
    steady: u64,
    durable: u64,
}

struct Run<'a> {
    rng: Rng,
    b: Bench,
    /// Whether the date has to be right.
    honest: bool,
    /// How much more it may be wrong by since a lie or an old offset: as far
    /// as a wrong floor was above the true time, since no date is below a
    /// floor, and as wide as the honest answer was that shared a moment with
    /// a wrong date.
    more: i128,
    /// How far what a person last said in this run is from the true time.
    person: Option<i128>,
    /// Whether they may have insisted: they said it in a dispute, or again
    /// after that. The clock asks too whether it was another time.
    insisted: bool,
    /// Whether somebody's time was taken or agreed with in this run.
    vouched: bool,
    late: bool,
    /// How often the clock had been read when it last changed in a way that
    /// no reading has shown: by a pause, a jump, a start or a late record.
    /// More than ever if readings may never show it.
    unread: Option<u64>,
    /// The hardware clock's offset may rest on a lie, or on a disk whose
    /// offset is wrong.
    lied: bool,
    /// An honest answer was taken since, and nothing speaks against it.
    steady: bool,
    /// The floor, and since when nobody has vouched for the date under it.
    floor: i128,
    still: Option<u64>,
    /// What was on the disk at each start.
    disks: Vec<Option<Vec<u8>>>,
    seen: &'a mut Seen,
}

/// Whether the offset in it is right for the hardware clock of now, or it has
/// none.
fn good_offset(world: &World, octets: Option<&[u8]>) -> bool {
    let record = octets.and_then(|o| Record::decode(o).ok());
    record.and_then(|r| r.trust).is_none_or(|trust| {
        let wrong = i128::from(trust.offset_ms) * 1_000_000 + world.off;
        wrong.unsigned_abs() <= u128::from(trust.error_ms) * 1_000_000 + u128::from(S)
    })
}

impl Run<'_> {
    fn pass(&mut self, time: u64) {
        self.b.pass(&mut self.rng, time);
        self.check();
    }

    /// Whether `now` refuses or is right.
    fn right(&self) -> bool {
        self.within(self.more)
    }

    /// Whether it refuses, or is wrong by no more than this beside its
    /// uncertainty and a minute.
    fn within(&self, more: i128) -> bool {
        let now = self.b.now();
        self.b.clock.now(now).is_err() || {
            let answer = self.b.clock.now(now).unwrap();
            let off = (answer.time.as_nanos() - self.b.world.truth).abs();
            off <= i128::from(answer.uncertainty + MARGIN) + more
        }
    }

    fn lead(&self) -> i128 {
        (self.floor() - self.b.world.truth).max(0)
    }

    fn floor(&self) -> i128 {
        self.b.clock.status(self.b.now()).floor.as_nanos()
    }

    fn check(&mut self) {
        let now = self.b.now();
        if let Some(late) = self.b.late.filter(|_| !self.late) {
            self.late = true;
            self.seen.late += u64::from(late.taken != Taken::Whole && self.b.clock.hops() == 1);
            self.seen.overruled += u64::from(late.taken == Taken::Overruled);
            // The bench has checked what it did to the floor.
            self.floor = self.floor();
            let good = late.taken != Taken::Whole || self.good_disk();
            self.honest &= good;
            self.lied |= !good;
            self.hide();
            // As it was then: the date has moved on since, and the floor
            // hasn't.
            self.more = self.more.max(late.floor - late.time);
        }
        if self.honest {
            assert!(self.right(), "{:?}", self.b.clock.status(now));
            self.seen.held += u64::from(self.b.clock.now(now).is_ok());
        }
        self.unread = self.unread.filter(|n| *n >= self.b.reads);
        if self.steady {
            self.has_date();
        }
        let floor = self.floor();
        assert!(floor >= self.floor, "the floor fell");
        let rests = self.b.clock.hops() == 1 && !self.vouched;
        if rests {
            assert_eq!(floor, self.floor, "nobody has vouched yet");
            let since = *self.still.get_or_insert(now);
            if now - since > HOUR && self.b.clock.now(now).is_ok() {
                self.seen.still += 1;
                self.still = Some(now);
            }
        } else {
            self.still = None;
        }
        self.floor = floor;
        let shown = self.b.clock.clock(now);
        assert!(shown.by_person <= shown.confirmed && shown.durable <= shown.confirmed);
        let record = self.b.clock.record();
        assert_eq!(record.hops, shown.hops);
        assert_eq!(
            Record::decode(record.encode().unwrap().octets()),
            Ok(record)
        );
    }

    /// The next reading may show another time than the last.
    fn hide(&mut self) {
        // Two of them may hide each other.
        self.unread = self.unread.max(Some(self.b.reads));
        self.steady = false;
    }

    /// The hardware clock and the count have moved apart by this. Readings
    /// may hide a few seconds for good, and what is less than the window uses
    /// that up, so a later reading may fall out of it (ADR 0088,
    /// Consequences).
    fn apart(&mut self, by: u128) {
        if by < u128::from(2 * WINDOW) || self.unread.is_some() {
            self.unread = Some(u64::MAX);
        }
        self.hide();
    }

    /// There is a date, unless it got too unsure.
    fn has_date(&mut self) {
        let status = self.b.clock.status(self.b.now());
        let sure = status.guess.expect("a date").uncertainty <= USABLE;
        let answers = matches!(status.state, State::SYNCHRONIZED | State::HOLDOVER);
        assert_eq!(answers, sure, "{status:?}");
        self.seen.steady += u64::from(sure);
    }

    fn good_disk(&mut self) -> bool {
        let octets = self.b.disk().written.clone();
        good_offset(&self.b.world, octets.as_deref())
    }

    /// The realm says a time that is this far wrong, and it is handed in
    /// later. The machine doesn't stand still meanwhile.
    fn realm(&mut self, wrong: i128) {
        let most = self.rng.pick(&[S, S, 10 * S, WIDEST_FROM_REALM]);
        let half = self.rng.below(most + 1);
        // As far off as it may be, half of the time.
        let off = match self.rng.below(4) {
            0 => i128::from(half),
            1 => -i128::from(half),
            _ => self.rng.around(half),
        };
        let time = self.b.world.truth + wrong + off;
        let at = self.b.now();
        let most = self.rng.pick(&[10 * S, OLDEST_FROM_REALM]);
        let took = self.rng.time(1, most);
        self.pass(took);
        let now = self.b.now();
        let before = self.b.clock.status(now);
        let shown = self.b.clock.clock(now);
        let was_right = self.right();
        let trust = self.b.clock.record().trust;
        let got = self.b.realm_says(date(time), half, at);
        let (low, far) = (
            matches!(got, Err(NotAgreed::BeforeFloor(_))),
            matches!(got, Err(NotAgreed::FarAhead(_))),
        );
        if low {
            // The hourly write may have been due, and moved the floor up.
            let after = self.b.clock.status(now);
            assert_eq!((after.state, after.guess), (before.state, before.guess));
            assert_eq!(self.b.clock.clock(now), shown);
        }
        if low || far && trust.is_some() {
            assert_eq!(self.b.clock.record().trust, trust);
        }
        match got {
            Err(NotAgreed::Loading) => return self.seen.loading += 1,
            Err(NotAgreed::ClockMoved) => {
                self.seen.moved_on += 1;
                assert_eq!(self.b.clock.status(now), before);
                return;
            }
            _ => {}
        }
        self.vouched |= got.is_ok();
        self.floor = self.floor.max(self.floor());
        if !low {
            // One that is taken in place of a date drops the old offset, and
            // one that only agrees doesn't.
            let honest = wrong == 0 && got.is_ok();
            let taken = got.is_ok_and(|a| a.number > shown.confirmed);
            if honest && taken && (before.guess.is_some() || trust.is_none()) {
                self.lied = false;
            }
            self.lied |= wrong != 0 && got.is_ok();
            self.steady = honest && !self.lied && self.unread.is_none();
        }
        if wrong == 0 && got.is_ok() {
            self.has_date();
        }
        if wrong != 0 {
            if got.is_ok() {
                self.honest = false;
                self.seen.lies += 1;
            }
            return self.check();
        }
        let truth = self.b.world.truth;
        let floor = before.floor.as_nanos();
        // The latest that an honest answer can say.
        let latest = truth + i128::from(2 * half + S);
        let seen = &mut *self.seen;
        match got {
            Ok(a) if a.number == shown.confirmed => seen.agreed += 1,
            Ok(a) => {
                assert_eq!(a.number, shown.confirmed + 1);
                match before.guess {
                    None => {
                        seen.first += 1;
                        seen.late_first += u64::from(truth > floor + i128::from(FAR_AHEAD));
                    }
                    Some(_) if a.moved.is_some() => seen.won += 1,
                    Some(_) => {
                        assert_eq!(before.state, State::UNSYNCHRONIZED);
                        seen.ended += 1;
                    }
                }
            }
            Err(NotAgreed::PersonDiffers) => {
                let person = self.person.expect("nobody has said anything");
                assert!(person.unsigned_abs() > u128::from(59 * S), "{person}");
                seen.person += 1;
                seen.insisted += u64::from(self.b.clock.now(now).is_ok());
            }
            Err(NotAgreed::BeforeFloor(_)) => {
                assert!(floor > truth, "{floor} isn't above {truth}");
                seen.low += 1;
            }
            Err(NotAgreed::FarAhead(_)) => {
                assert!(latest > floor + i128::from(FAR_AHEAD));
                let waits = before.guess.is_none();
                if waits {
                    // It takes any, unless its clock may still be read.
                    assert!(shown.trusted && shown.problem.is_none());
                    let late = self.b.late.expect("a record");
                    assert!(now - late.at < FIRST_READING);
                }
                seen.waited += u64::from(waits);
                seen.far += 1;
            }
            Err(e) => panic!("{e:?}"),
        }
        let refuses = self.b.clock.now(now).is_err();
        if low {
            // Nothing is learned from it.
        } else if got.is_err() && refuses && (before.guess.is_none() || self.insisted) {
            // It isn't in dispute, and a reading can bring a wrong date back.
            // Without a date nothing was compared, and the next answer finds
            // out. A person who has insisted is left alone.
        } else if got.is_ok() || refuses {
            let width = latest - truth;
            // The old date, or an offset that no reading spoke for yet, only
            // has to fit the answer.
            let agreed = got.is_ok_and(|a| a.number == shown.confirmed);
            let fits = agreed || got.is_ok() && self.b.clock.record().trust.is_some();
            self.more = match (fits, self.honest) {
                (true, true) => self.more.min(width),
                (true, false) => width,
                _ => 0,
            };
            self.more = self.more.max(self.lead());
            self.honest = true;
            self.seen.right += u64::from(!was_right);
        } else if !self.right() {
            // A person has insisted. Or a lie has moved the floor, and the
            // two don't differ.
            let person = got == Err(NotAgreed::PersonDiffers);
            assert!(
                self.insisted || !person && self.within(latest - truth),
                "{got:?}"
            );
            assert!(!self.honest);
        }
        self.check();
    }

    fn confirm(&mut self, wrong: i128, go_back: bool) {
        let time = self.b.world.truth + wrong + self.rng.around(PERSON);
        let at = self.b.now();
        let took = self.rng.time(1, 2 * MINUTE);
        self.pass(took);
        let problem = self.b.clock.clock(self.b.now()).problem;
        if self.b.confirm(date(time), at, go_back).is_ok() {
            self.person = Some(wrong);
            let differs = [Problem::REALM_DIFFERS, Problem::NETWORK_DIFFERS];
            self.insisted |= problem.is_some_and(|p| differs.contains(&p));
            self.vouches(wrong);
            if go_back {
                self.floor = self.floor();
            }
        }
        self.check();
    }

    fn servers(&mut self, wrong: i128) {
        let half = self.rng.below(WIDEST_AGREED + 1);
        let time = self.b.world.truth + wrong + self.rng.around(half);
        let at = self.b.now();
        let took = self.rng.time(1, OLDEST_AGREED);
        self.pass(took);
        if self.b.agreed(date(time), half, at).is_ok() {
            self.vouches(wrong);
        } else {
            self.steady = false;
        }
        self.check();
    }

    /// Their time was taken in place of any other.
    fn vouches(&mut self, wrong: i128) {
        self.vouched = true;
        (self.honest, self.more) = (wrong == 0, self.lead());
        self.seen.lies += u64::from(wrong != 0);
        self.steady &= wrong == 0;
        self.lied |= wrong != 0;
        assert_eq!(self.b.clock.hops(), 0);
    }

    /// The machine stands still, and nobody has seen it yet.
    fn pause(&mut self) {
        let most = self.rng.pick(&[5 * S, 2 * MINUTE, 40 * DAY, 800 * DAY]);
        let time = self.rng.time(S, most);
        self.b.world.pause(time);
        self.person = self.person.map(|p| p - i128::from(time));
        self.honest = false;
        self.apart(time.into());
        self.check();
    }

    fn jump(&mut self) {
        let most = self.rng.pick(&[MINUTE, DAY, 300 * DAY]);
        let by = self.rng.around(most);
        self.b.world.jump(by);
        self.honest = false;
        self.apart(by.unsigned_abs());
    }

    /// The node was off, and starts on its disk or on one from before.
    fn start(&mut self) {
        self.disks.push(self.b.disk().kept.clone());
        let old = self.rng.one_in(3);
        let which = if old {
            self.rng.below(self.disks.len() as u64) as usize
        } else {
            self.disks.len() - 1
        };
        let most = self.rng.pick(&[MINUTE, 10 * DAY, 500 * DAY, 1_825 * DAY]);
        let away = self.rng.time(S, most);
        let kept = self.disks[which].clone();
        let mut disk = Disk::new();
        if let Some(octets) = &kept {
            disk.holds(octets);
        }
        self.disk(&mut disk);
        let world = World {
            count: self.rng.below(HOUR),
            truth: self.b.world.truth + i128::from(away),
            ..self.b.world
        };
        let good = good_offset(&world, kept.as_deref());
        self.seen.starts += 1;
        self.seen.restored += u64::from(old);
        self.seen.old_offset += u64::from(!good);
        self.b = Bench::new(world, disk);
        self.b.driver = (!self.rng.one_in(3)).then_some(10 * S);
        // Without a record it has no date.
        (self.honest, self.more) = (true, 0);
        (self.person, self.vouched, self.insisted) = (None, false, false);
        (self.late, self.still) = (false, None);
        (self.unread, self.steady, self.lied) = (Some(0), false, false);
        self.floor = self.floor();
    }

    /// It starts while the realm is silent, for a few hours.
    fn alone(&mut self) {
        self.start();
        let disk = self.b.disk();
        (disk.mode, disk.node) = (Mode::Good, true);
        self.b.driver = Some(10 * S);
        let hours = 1 + self.rng.below(4);
        for _ in 0..hours {
            self.pass(HOUR + MINUTE);
        }
    }

    fn disk(&mut self, disk: &mut Disk) {
        disk.node = !self.rng.one_in(6);
        disk.mode = self.rng.pick(&[
            Mode::Good,
            Mode::Good,
            Mode::Good,
            OFFLINE,
            Mode::Hangs,
            DAMAGED,
        ]);
    }

    fn wrong(&mut self) -> i128 {
        let most = self.rng.pick(&[MINUTE, 2 * MINUTE, DAY, 730 * DAY]);
        let wrong = self.rng.around(most);
        if wrong == 0 { 1 } else { wrong }
    }

    fn settle(&mut self) {
        let disk = self.b.disk();
        (disk.mode, disk.once, disk.node) = (Mode::Good, None, true);
        disk.changes += 1;
        self.pass(LAST_DELAY + TRY);
        let last = self.b.clock.confirmed();
        if last > self.b.overruled {
            assert_eq!(self.b.durable(), last);
            let hops = self.b.clock.hops();
            assert_eq!(self.b.disk().record().unwrap().hops, hops);
            self.seen.durable += 1;
        }
    }

    fn event(&mut self) {
        match self.rng.below(100) {
            0..=29 => {
                let time = self.rng.time(1, 2 * MINUTE);
                self.pass(time);
            }
            30..=39 => {
                let time = self.rng.time(S, 3 * HOUR);
                self.pass(time);
            }
            40..=64 => self.realm(0),
            65..=67 => {
                let wrong = self.wrong();
                self.realm(wrong);
            }
            68..=69 => self.servers(0),
            70 => {
                let wrong = self.wrong();
                self.servers(wrong);
            }
            71..=73 => {
                let back = self.rng.one_in(3);
                self.confirm(0, back);
            }
            74..=75 => {
                let wrong = self.wrong();
                let back = self.rng.one_in(2);
                self.confirm(wrong, back);
            }
            76..=78 => self.pause(),
            79..=80 => self.jump(),
            81..=84 => self.start(),
            85 => self.alone(),
            86..=88 => self.b.driver = (!self.rng.one_in(3)).then_some(10 * S),
            89..=90 => {
                self.b.disk().node = true;
                self.b.disk().changes += 1;
            }
            91 => self.settle(),
            _ => {
                self.b.disk().mode = self.rng.pick(&[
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
}

#[test]
fn an_honest_realm_keeps_the_date_right() {
    let mut seen = Seen::default();
    for seed in 0..runs(1_000) {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(seed, &mut seen)));
        if let Err(e) = run {
            eprintln!("an_honest_realm_keeps_the_date_right: seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
    println!("{seen:?}");
    for n in [
        seen.loading,
        seen.moved_on,
        seen.first,
        seen.late_first,
        seen.agreed,
        seen.won,
        seen.ended,
        seen.person,
        seen.insisted,
        seen.low,
        seen.far,
        seen.waited,
        seen.right,
        seen.lies,
        seen.starts,
        seen.restored,
        seen.old_offset,
        seen.late,
        seen.overruled,
        seen.still,
        seen.held,
        seen.steady,
        seen.durable,
    ] {
        assert!(n >= 20, "{seen:?}");
    }
}

fn run(seed: u64, seen: &mut Seen) {
    let mut rng = Rng::seeded(seed);
    let world = World::new(&mut rng);
    let mut run = Run {
        rng,
        b: Bench::new(world, Disk::new()),
        honest: true,
        more: 0,
        person: None,
        insisted: false,
        vouched: false,
        late: false,
        unread: None,
        lied: false,
        steady: false,
        floor: 0,
        still: None,
        disks: Vec::new(),
        seen,
    };
    let mut disk = Disk::new();
    run.disk(&mut disk);
    *run.b.disk() = disk;
    run.b.driver = (!run.rng.one_in(3)).then_some(10 * S);
    for _ in 0..EVENTS {
        run.event();
    }
    run.settle();
}
