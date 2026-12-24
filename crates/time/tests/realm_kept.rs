// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's time and the disk (ADR 0088, rules 4 and 5): what is written
//! and how often, a disk that was restored with a wrong offset, and a node
//! that was off for years. The bench checks each step (common/bench.rs), and
//! the clock's own rules are realm.rs's.

mod common;

use aspis_interfaces::aspis::time::{
    control::v1::types::{Problem, StoreState},
    v1::types::State,
};
use aspis_time::{
    clock::{Agreed, NotAgreed, Voucher},
    keeper::Failure,
    record::{Record, Trust},
};
use common::{
    BUILD, DAY, HOUR, MINUTE, MS, Rng, S, World,
    bench::{Bench, Disk, Mode, Op},
    date,
};

/// How often a node asks its realm.
const EVERY: u64 = 15 * MINUTE;
/// The most often that the service may wake in an hour in which nobody asks
/// it anything.
const IDLE: u64 = 10;

fn bench(disk: Disk) -> (Bench, Rng) {
    let mut rng = Rng::seeded(11);
    let mut world = World::new(&mut rng);
    (world.off, world.ppm) = (0, 0);
    (Bench::new(world, disk), rng)
}

/// A bench whose disk has the record that this makes of the true second.
fn holding(record: impl Fn(i64) -> Record) -> (Bench, Rng) {
    let (mut b, rng) = bench(Disk::new());
    let record = record((b.world.truth / i128::from(S)) as i64);
    b.disk().holds(record.encode().unwrap().octets());
    (b, rng)
}

/// The hardware clock is ahead of the true time by this much, says a record
/// whose floor is a day old.
fn trusting(ahead_ms: i64, hops: u8) -> impl Fn(i64) -> Record {
    move |second| Record {
        floor: second - 86_400,
        trust: Some(Trust {
            offset_ms: ahead_ms,
            error_ms: 1_600,
        }),
        hops,
    }
}

/// The realm says the true time, or one this far from it.
fn says(b: &mut Bench, off: i128, uncertainty: u64) -> Result<Agreed, NotAgreed> {
    let (time, at) = (date(b.world.truth + off), b.now());
    b.realm_says(time, uncertainty, at)
}

fn floor(b: &Bench) -> i128 {
    b.clock.status(b.now()).floor.as_nanos()
}

/// How far the date is from the true one.
fn off(b: &Bench) -> i128 {
    let answer = b.clock.now(b.now()).expect("a date");
    answer.time.as_nanos() - b.world.truth
}

fn commits(b: &mut Bench) -> usize {
    b.ops().iter().filter(|op| **op == Op::Commit).count()
}

/// Whether it is within these nanoseconds.
fn near(off: i128, most: u64) -> bool {
    off.unsigned_abs() <= most.into()
}

/// An old disk came back, or the hardware clock was changed while the node
/// was off. So the old offset gives a date 300 days ahead, and the first hour
/// must not put the floor there.
#[test]
fn a_restored_disk_doesnt_lock_the_node_out() {
    const AHEAD: i64 = 300 * 86_400 * 1_000;
    for silent in [1, 2, 50] {
        let (mut b, mut rng) = holding(trusting(AHEAD, 1));
        b.driver = Some(10 * S);
        b.pass(&mut rng, 11 * S);
        let before = (floor(&b), b.disk().kept.clone());
        assert!(near(off(&b) - i128::from(300 * DAY), 2 * S));
        assert_eq!(b.clock.hops(), 1);
        for hour in 1..=silent + 1 {
            let looks = b.looks;
            b.pass(&mut rng, HOUR);
            let woken = b.looks - looks;
            assert!(woken <= IDLE, "{woken} times in hour {hour}");
            assert_eq!(floor(&b), before.0, "in hour {hour}");
        }
        assert_eq!((b.disk().kept.clone(), commits(&mut b)), (before.1, 0));
        // It is wrong, and it says how sure it is by the old record: nothing
        // here can know better before the realm answers.
        assert_eq!(b.clock.clock(b.now()).voucher, None);

        let got = says(&mut b, 0, 200 * MS).unwrap();
        assert_eq!(got.number, 1);
        assert!(near(got.moved.unwrap() + i128::from(300 * DAY), 11 * S));
        assert!(near(off(&b), 0));
        b.pass(&mut rng, 11 * S);
        assert!(near(off(&b), S));
        // The next run has the right date and a new offset.
        let kept = b.disk().record().unwrap();
        let trust = kept.trust.expect("the realm was sure enough");
        assert!(trust.offset_ms.abs() <= 1_000 && kept.hops == 1);
        assert_eq!(b.durable(), 1);
        // Now the hours raise the floor.
        let looks = b.looks;
        b.pass(&mut rng, HOUR + MINUTE);
        assert!(b.looks - looks <= IDLE);
        assert!(near(b.world.truth - floor(&b), HOUR));
        assert!(b.disk().record().unwrap().floor > kept.floor);
    }
}

/// The same with a date from an earlier run that is right: its floor stands
/// still until the realm has answered once, if only to agree.
#[test]
fn the_floor_rises_once_the_realm_has_agreed() {
    let (mut b, mut rng) = holding(trusting(0, 1));
    b.driver = Some(10 * S);
    b.pass(&mut rng, 5 * HOUR);
    let still = floor(&b);
    assert_eq!((b.world.truth - still) / i128::from(DAY), 1);
    let looks = b.looks;
    let agreed = Agreed {
        number: 0,
        moved: None,
    };
    assert_eq!(says(&mut b, 0, 10 * S), Ok(agreed));
    // What was overdue is done at once, and written once.
    assert!(near(b.world.truth - floor(&b), 5 * S));
    b.pass(&mut rng, 10 * S);
    assert_eq!(commits(&mut b), 1);
    assert_eq!(b.clock.clock(b.now()).voucher, Some(Voucher::RealmAgreed));
    b.pass(&mut rng, 3 * HOUR);
    assert_eq!(commits(&mut b), 4);
    assert!(b.looks - looks <= 4 * IDLE);
}

/// A record of a person's or of servers' keeps its rule: the first hour
/// raises the floor.
#[test]
fn another_record_raises_the_floor_by_itself() {
    let (mut b, mut rng) = holding(trusting(0, 0));
    b.driver = Some(10 * S);
    b.pass(&mut rng, HOUR + MINUTE);
    assert!(near(b.world.truth - floor(&b), HOUR));
    assert_eq!((commits(&mut b), b.disk().record().unwrap().hops), (1, 0));
}

/// One write for each time that is taken and one an hour, and an answer that
/// only agrees adds none, but the first.
#[test]
fn an_answer_that_agrees_isnt_written_again() {
    // With a trust from a person's time: the first answer changes `hops`.
    let (mut b, mut rng) = holding(trusting(0, 0));
    b.driver = Some(10 * S);
    b.pass(&mut rng, 11 * S);
    for n in 0..12 {
        assert_eq!(says(&mut b, 0, 300 * MS).unwrap().number, 0);
        // Often within the first hour, so no hourly write is among them.
        b.pass(&mut rng, 4 * MINUTE);
        assert_eq!(commits(&mut b), 1, "after answer {n}");
        assert_eq!(b.disk().record().unwrap().hops, 1);
    }
    for hours in 1..=10 {
        for _ in 0..4 {
            says(&mut b, 0, 300 * MS).unwrap();
            b.pass(&mut rng, EVERY);
        }
        assert!(commits(&mut b) <= 1 + hours, "in hour {hours}");
    }
    assert!(commits(&mut b) >= 10);

    // Without a clock: the first time is taken, and the rest agree.
    let (mut b, mut rng) = bench(Disk::new());
    b.pass(&mut rng, S);
    for n in 0..12 {
        assert_eq!(says(&mut b, 0, 300 * MS).unwrap().number, 1, "{n}");
        b.pass(&mut rng, 4 * MINUTE);
        assert_eq!((commits(&mut b), b.durable()), (1, 1));
    }

    // One that made the hardware clock trusted is written once that is
    // proven.
    let (mut b, mut rng) = bench(Disk::new());
    b.driver = Some(10 * S);
    b.pass(&mut rng, 11 * S);
    says(&mut b, 0, 10 * S).unwrap();
    b.pass(&mut rng, MINUTE);
    assert_eq!(
        (commits(&mut b), b.disk().record().unwrap().trust),
        (1, None)
    );
    for _ in 0..5 {
        assert_eq!(says(&mut b, 0, 300 * MS).unwrap().number, 1);
        b.pass(&mut rng, MINUTE);
        assert_eq!(commits(&mut b), 2);
        assert!(b.disk().record().unwrap().trust.is_some());
    }
}

/// A source that is wrong each time, or refused each time.
#[test]
fn a_wrong_source_writes_once_for_each_time() {
    let (mut b, mut rng) = bench(Disk::new());
    b.pass(&mut rng, S);
    for n in 1..=20 {
        // Two minutes further each time.
        let wrong = i128::from(n * 2 * MINUTE);
        let got = says(&mut b, wrong, S).unwrap();
        assert_eq!((got.number, got.moved.is_some()), (n, n > 1));
        b.pass(&mut rng, MINUTE);
        assert_eq!((commits(&mut b) as u64, b.durable()), (n, n));
    }
    // Refused, below the floor and far above it: nothing is written, and only
    // the second is a dispute.
    let (mut b, mut rng) = holding(trusting(0, 0));
    b.driver = Some(10 * S);
    b.pass(&mut rng, 11 * S);
    let kept = b.disk().record();
    for (days, state) in [(-30, State::SYNCHRONIZED), (401, State::UNSYNCHRONIZED)] {
        for _ in 0..20 {
            let got = says(&mut b, days * i128::from(DAY), S);
            match got {
                Err(NotAgreed::BeforeFloor(_)) => assert!(days < 0),
                Err(NotAgreed::FarAhead(_)) => assert!(days > 0),
                _ => panic!("{got:?}"),
            }
            b.pass(&mut rng, MINUTE);
            assert_eq!(b.clock.state(b.now()), state);
            assert_eq!((commits(&mut b), b.disk().record()), (0, kept));
        }
    }
    // The hour that is over doesn't wake it, as long as it says no date.
    let looks = b.looks;
    b.pass(&mut rng, 3 * HOUR);
    assert!(b.looks - looks <= 3 * IDLE);
    says(&mut b, 0, S).unwrap();
    b.pass(&mut rng, 11 * S);
    let kept = b.disk().record().unwrap();
    assert!(kept.trust.is_some() && kept.hops == 1);
    // Against a person, and within the limits: nobody can tell who is right,
    // and the dispute takes the trust away on the disk, once.
    let (time, at) = (date(b.world.truth), b.now());
    b.confirm(time, at, false).unwrap();
    b.pass(&mut rng, 11 * S);
    assert!(b.disk().record().unwrap().trust.is_some());
    let before = commits(&mut b);
    for _ in 0..20 {
        let got = says(&mut b, i128::from(30 * DAY), S);
        assert_eq!(got, Err(NotAgreed::PersonDiffers));
        b.pass(&mut rng, MINUTE);
        assert_eq!(b.clock.state(b.now()), State::UNSYNCHRONIZED);
        assert_eq!(commits(&mut b), before + 1);
        let kept = b.disk().record().unwrap();
        assert_eq!((kept.trust, kept.hops), (None, 0));
    }
}

/// It was off for years, and nobody is there. The next run has its date
/// without anybody.
#[test]
fn a_node_that_was_off_for_years_comes_back() {
    for away in [401 * DAY, 5 * 365 * DAY] {
        let (mut b, mut rng) = holding(|_| Record {
            floor: BUILD,
            trust: Some(Trust {
                offset_ms: 0,
                error_ms: 1_600,
            }),
            hops: 1,
        });
        b.world.pause(away);
        b.driver = Some(10 * S);
        b.pass(&mut rng, 2 * HOUR);
        assert_eq!(b.clock.state(b.now()), State::UNSET);
        let shown = b.clock.clock(b.now());
        assert_eq!(shown.problem, Some(Problem::FAR_AHEAD));
        assert_eq!(says(&mut b, 0, 200 * MS).unwrap().moved, None);
        b.pass(&mut rng, 11 * S);
        assert!(near(off(&b), S));
        let kept = b.disk().record().unwrap();
        assert!(near(
            b.world.truth - i128::from(kept.floor) * 1_000_000_000,
            15 * S
        ));

        let world = World {
            count: 5 * S,
            truth: b.world.truth + i128::from(DAY),
            ..b.world
        };
        let mut disk = Disk::new();
        disk.holds(kept.encode().unwrap().octets());
        let mut next = Bench::new(world, disk);
        next.driver = Some(10 * S);
        next.pass(&mut rng, 11 * S);
        assert!(near(off(&next), 3 * S));
        assert_eq!(next.clock.hops(), 1);
    }
}

/// Only somebody's word may replace a record that is none, and the realm's
/// is one.
#[test]
fn the_realm_s_time_replaces_an_unreadable_record() {
    let (mut b, mut rng) = bench(Disk::new());
    b.disk().holds(&[3; 9]);
    b.pass(&mut rng, MINUTE);
    assert_eq!((b.store(), commits(&mut b)), (StoreState::FAILING, 0));
    says(&mut b, 0, S).unwrap();
    b.pass(&mut rng, MINUTE);
    assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));
    assert_eq!(b.disk().record().unwrap().hops, 1);

    // And while the disk is away, the first time is taken all the same.
    let (mut b, mut rng) = bench(Disk::new());
    b.disk().mode = Mode::Fails(Failure::Unavailable);
    b.pass(&mut rng, HOUR);
    says(&mut b, 0, S).unwrap();
    assert_eq!((b.durable(), b.clock.hops()), (0, 1));
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, 6 * MINUTE);
    assert_eq!(b.durable(), 1);
}

/// The founding node's date is years ahead, and the node starts again while
/// it says so, as people do with a node that has no date. Nothing of it gets
/// on the disk.
#[test]
fn a_date_years_ahead_never_gets_on_the_disk() {
    let ahead = 3 * 365 * i128::from(DAY);
    let (mut b, mut rng) = holding(trusting(0, 1));
    b.driver = Some(10 * S);
    b.pass(&mut rng, 11 * S);
    let kept = b.disk().record().unwrap();
    for start in 0..3 {
        let got = says(&mut b, ahead, S);
        assert!(matches!(got, Err(NotAgreed::FarAhead(_))), "{start}");
        b.pass(&mut rng, 2 * HOUR);
        assert_eq!(b.clock.state(b.now()), State::UNSYNCHRONIZED);
        assert_eq!((b.disk().record(), commits(&mut b)), (Some(kept), 0));
        let world = World {
            count: 5 * S,
            ..b.world
        };
        let mut disk = Disk::new();
        disk.holds(kept.encode().unwrap().octets());
        b = Bench::new(world, disk);
        b.driver = Some(10 * S);
        // The record is there, and the clock wasn't read yet.
        b.pass(&mut rng, S);
        let got = says(&mut b, ahead, S);
        assert!(got.is_err(), "{got:?}");
        b.pass(&mut rng, 11 * S);
        assert!(near(off(&b), 3 * S));
    }
    // The founding node was put right.
    says(&mut b, ahead, S).unwrap_err();
    assert_eq!(says(&mut b, 0, S).unwrap().number, 1);
    assert!(near(off(&b), S));
}
