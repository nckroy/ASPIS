// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A machine that stands still, and a clock that is set or lies, around a
//! confirmation and across a restart. The seeded runs are world.rs's.
//!
//! What must never happen: a date that is far wrong and called sure, in this
//! run or in the next one with what was stored.

mod common;

use aspis_interfaces::aspis::time::{control::v1::types::Problem, v1::types::State};
use aspis_time::{
    clock::{Clock, Refused, Shown},
    keeper::Desk,
    record::Record,
};
use common::{DAY, HOUR, MINUTE, Rng, S, World, date, ready};

/// The time service's main thread, with a disk that keeps every job at once.
struct Node {
    rng: Rng,
    world: World,
    clock: Clock,
    desk: Desk,
    disk: Option<Record>,
}

impl Node {
    fn new() -> Node {
        let mut rng = Rng::seeded(3);
        let world = World::new(&mut rng);
        let (clock, desk) = ready();
        Node {
            rng,
            world,
            clock,
            desk,
            disk: None,
        }
    }

    fn now(&self) -> u64 {
        self.world.count
    }

    /// What the main thread does after each turn.
    fn turn(&mut self) {
        let now = self.now();
        self.desk.look(&mut self.clock, now);
        if let Some(job) = self.desk.job() {
            self.disk = Some(job.record);
        }
    }

    /// The driver reads the clock and hands it in.
    fn read(&mut self) {
        self.world.submit(&mut self.rng, &mut self.clock);
        self.turn();
    }

    /// The driver's rounds for this long.
    fn drive(&mut self, time: u64) {
        for _ in 0..time / (10 * S) {
            self.world.pass(10 * S);
            self.read();
        }
    }

    /// The driver says that the clock is this far off, once.
    fn lie(&mut self, off: i128) {
        let honest = self.world.off;
        self.world.off += off;
        self.read();
        self.world.off = honest;
    }

    /// "Yes, that's right", to what was shown.
    fn yes(&mut self, shown: Shown) -> bool {
        let now = self.now();
        let time = shown.time.unwrap();
        let got = self
            .desk
            .confirm(&mut self.clock, time, shown.at, false, now);
        self.turn();
        got.is_ok()
    }

    /// "It is …", with the right time.
    fn right(&mut self) {
        let (now, time) = (self.now(), date(self.world.truth));
        self.desk
            .confirm(&mut self.clock, time, now, false, now)
            .unwrap();
        self.turn();
    }

    fn restart(&mut self) {
        (self.clock, self.desk) = ready();
        if let Some(record) = &self.disk {
            self.clock.take_in(record, self.world.count);
        }
    }

    /// How wrong `now` is beyond what it says, if it answers.
    fn wrong(&self) -> Option<i128> {
        let answer = self.clock.now(self.now()).ok()?;
        let error = (answer.time.as_nanos() - self.world.truth).abs();
        Some((error - i128::from(answer.uncertainty)).max(0))
    }

    /// Whether `now` refuses, or is right.
    #[track_caller]
    fn never_wrong(&self) {
        assert_eq!(self.wrong().unwrap_or(0), 0);
    }

    fn problem(&self) -> Option<Problem> {
        self.clock.clock(self.now()).problem
    }
}

#[test]
fn a_sleep_at_the_prompt_is_noticed() {
    for pause in [10 * S, MINUTE, DAY, 400 * DAY] {
        let mut n = Node::new();
        n.world.off = 0;
        n.read();
        let shown = n.clock.clock(n.now());
        n.world.pause(pause);
        n.world.pass(10 * S);
        n.read();
        n.world.pass(5 * S);
        assert!(!n.yes(shown), "the count missed {pause} ns since then");
        assert!(n.clock.now(n.now()).is_err());
        // Asked again, they are right.
        let shown = n.clock.clock(n.now());
        n.drive(MINUTE);
        assert!(n.yes(shown));
        n.drive(HOUR);
        let near = |n: &Node| {
            let guess = n.clock.now(n.now()).unwrap();
            (guess.time.as_nanos() - n.world.truth).unsigned_abs() < 4 * u128::from(S)
        };
        assert!(near(&n));
        n.restart();
        n.drive(MINUTE);
        assert!(near(&n));
    }
}

#[test]
fn a_time_from_before_the_first_reading_is_refused() {
    // The driver is late. The count may have stood still before it came.
    for pause in [0, DAY] {
        let mut n = Node::new();
        let (at, time) = (n.now(), date(n.world.truth));
        n.world.pass(S);
        n.world.pause(pause);
        n.world.pass(S);
        n.read();
        let now = n.now();
        let got = n.desk.confirm(&mut n.clock, time, at, false, now);
        assert_eq!(got, Err(Refused::ClockMoved), "{pause}");
        n.right();
        n.drive(MINUTE);
        assert_eq!(n.clock.state(n.now()), State::SYNCHRONIZED);
        n.never_wrong();
    }
}

#[test]
fn a_pause_right_before_the_answer_is_not_kept() {
    for pause in [10 * S, 50 * S, HOUR, DAY] {
        let mut n = Node::new();
        n.read();
        n.world.pause(pause);
        n.world.pass(5 * S);
        n.right();
        n.never_wrong();
        n.world.pass(5 * S);
        // The first reading since shows it.
        n.read();
        n.never_wrong();
        assert_eq!(n.problem(), Some(Problem::JUMPED), "{pause}");
        n.drive(2 * HOUR);
        n.never_wrong();
        let floor = n.disk.unwrap().floor;
        assert!(i128::from(floor) * i128::from(S) <= n.world.truth);
        n.restart();
        n.drive(HOUR);
        n.never_wrong();
        assert_eq!(n.clock.state(n.now()), State::UNSET);
        // And they are asked again.
        n.right();
        n.drive(MINUTE);
        assert_eq!(n.clock.state(n.now()), State::SYNCHRONIZED);
        n.never_wrong();
        n.restart();
        n.drive(MINUTE);
        assert_eq!(n.clock.state(n.now()), State::SYNCHRONIZED);
        n.never_wrong();
    }
}

#[test]
fn one_lie_beside_the_answer_is_not_kept() {
    for days in [-300, 300] {
        let off = i128::from(DAY) * days;
        // They said yes to an honest clock.
        let mut n = Node::new();
        n.world.off = 0;
        n.read();
        let shown = n.clock.clock(n.now());
        n.world.pass(10 * S);
        n.lie(off);
        n.world.pass(S);
        assert!(!n.yes(shown), "{days}");
        // They gave the time themselves.
        n.right();
        n.never_wrong();
        n.drive(HOUR);
        n.never_wrong();
        assert_eq!(n.problem(), Some(Problem::JUMPED));
        n.restart();
        n.drive(2 * HOUR);
        n.never_wrong();
        let floor = n.disk.unwrap().floor;
        assert!(i128::from(floor) * i128::from(S) <= n.world.truth);
    }
}

#[test]
fn a_clock_set_back_is_a_jump_however_far() {
    for back in [90 * S, HOUR, 2 * HOUR, 30 * DAY, 4_000 * DAY] {
        let mut n = Node::new();
        n.right();
        n.read();
        n.right();
        n.drive(2 * HOUR);
        assert_eq!(n.clock.state(n.now()), State::SYNCHRONIZED);
        let at = n.world.off;
        n.world.off -= i128::from(back);
        // Until long after it has passed the floor again.
        for _ in 0..6 * HOUR / (10 * S) {
            n.world.pass(10 * S);
            n.read();
            assert_eq!(n.problem(), Some(Problem::JUMPED), "{back}");
            assert_eq!(n.clock.state(n.now()), State::UNSYNCHRONIZED);
        }
        // Back where it was, it is right again.
        n.world.off = at;
        n.world.pass(10 * S);
        n.read();
        assert_eq!(n.problem(), None);
        assert_eq!(n.clock.state(n.now()), State::SYNCHRONIZED);
        n.never_wrong();
    }
}

#[test]
fn a_clock_a_little_below_the_floor_is_passed_over() {
    // A reading inside the window, and below the floor: no jump, and no
    // answer below the floor.
    let mut n = Node::new();
    n.read();
    n.right();
    n.drive(2 * HOUR);
    n.right();
    n.read();
    n.world.off -= i128::from(20 * S);
    n.read();
    assert_eq!(n.problem(), Some(Problem::BEFORE_FLOOR));
    n.never_wrong();
    n.world.pass(MINUTE);
    assert_eq!(n.clock.state(n.now()), State::HOLDOVER);
    n.never_wrong();
}

#[test]
fn a_loop_that_sleeps_until_it_is_due_rests() {
    // Without a date, with one, and with a clock that has jumped.
    for kind in 0..3 {
        let mut n = Node::new();
        if kind > 0 {
            n.read();
            n.right();
            n.read();
        }
        if kind == 2 {
            n.world.off += i128::from(HOUR);
            n.read();
            assert!(n.clock.now(n.now()).is_err());
        }
        let end = n.now() + 5 * HOUR + MINUTE;
        let mut passes = 0;
        // Each pass takes a microsecond.
        while let Some(due) = n.desk.due(&n.clock, n.now()).filter(|due| *due < end) {
            passes += 1;
            assert!(passes < 100, "it doesn't rest: {kind}");
            n.world.pass(due.saturating_sub(n.now()) + 1_000);
            n.turn();
        }
        // The hour's end, and a write each hour if there is a date.
        assert_eq!(passes, if kind == 1 { 5 } else { 1 }, "{kind}");
        if kind == 0 {
            // The hourly write comes with the date.
            n.world.pass(HOUR);
            assert_eq!(n.desk.due(&n.clock, n.now()), None);
        }
    }
}

#[test]
fn the_trust_is_written_when_it_is_proven() {
    let mut n = Node::new();
    n.read();
    n.world.pass(S);
    n.right();
    let first = n.disk.unwrap();
    assert_eq!(first.trust, None);
    assert!(first.floor > 0);
    assert!(n.desk.due(&n.clock, n.now()).unwrap() > n.now());
    // The reading makes it due at once.
    n.world.pass(S);
    n.world.submit(&mut n.rng, &mut n.clock);
    assert_eq!(n.desk.due(&n.clock, n.now()), Some(n.now()));
    n.turn();
    assert!(n.disk.unwrap().trust.is_some());
    assert!(n.desk.due(&n.clock, n.now()).unwrap() > n.now());
    n.restart();
    n.read();
    assert_eq!(n.clock.state(n.now()), State::SYNCHRONIZED);
    n.never_wrong();
}
