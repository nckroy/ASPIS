// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The keeper and the desk, one case at a time: what each finding of the
//! read leads to, a failure at each call, the delays, and the two cases in
//! which a confirmation replaces a record that nobody could read. The bench
//! checks each step (common/bench.rs), and the seeded runs are
//! keeper_random.rs's.

mod common;

use aspis_interfaces::aspis::time::control::v1::types::StoreState;
use aspis_time::{
    clock::{Refused, Taken},
    keeper::{
        ASK_AGAIN, CALL, FIRST_DELAY, Failure, LAST_DELAY, Report, TRY, Trouble, WRITE_EVERY,
    },
    record::{BadRecord, Record, Trust},
};
use common::{
    DAY, HOUR, MINUTE, MS, Rng, S, World,
    bench::{Bench, Disk, Mode, Op},
    date,
};

const FAILS: Mode = Mode::Fails(Failure::Unavailable);
const DAMAGED: Mode = Mode::Fails(Failure::Damaged);

fn bench(disk: Disk) -> (Bench, Rng) {
    let mut rng = Rng::seeded(7);
    let mut world = World::new(&mut rng);
    // The hardware clock is right, and the count too.
    (world.off, world.ppm) = (0, 0);
    (Bench::new(world, disk), rng)
}

/// The time that a person gives now.
fn confirm(b: &mut Bench) -> Result<u64, Refused> {
    let (time, at) = (date(b.world.truth), b.now());
    b.confirm(time, at, false)
}

/// A record whose floor is this far from the true time.
fn floor(b: &Bench, off: i128) -> Record {
    Record {
        floor: ((b.world.truth + off) / i128::from(S)) as i64,
        trust: Some(Trust {
            offset_ms: 0,
            error_ms: 1_500,
        }),
        hops: 0,
    }
}

fn holds(b: &mut Bench, record: Record) {
    b.disk().holds(record.encode().unwrap().octets());
}

fn report(b: &Bench) -> Report {
    b.keeper.report()
}

/// When each try began, as the first call of each, after the run's start.
fn tries(b: &mut Bench, first: Op) -> Vec<u64> {
    let start = b.now() - b.age();
    let calls = &b.disk().calls;
    calls
        .iter()
        .filter(|c| c.1 == first)
        .map(|c| c.0 - start)
        .collect()
}

#[test]
fn the_limits_are_the_plan_s() {
    assert_eq!((TRY, CALL), (120 * S, 60 * S));
    assert_eq!((FIRST_DELAY, LAST_DELAY), (5 * S, 5 * MINUTE));
    assert_eq!((ASK_AGAIN, WRITE_EVERY), (MINUTE, HOUR));
}

#[test]
fn a_good_record_starts_the_clock() {
    let (mut b, mut rng) = bench(Disk::new());
    let record = floor(&b, -i128::from(DAY));
    holds(&mut b, record);
    b.driver = Some(10 * S);
    assert_eq!(confirm(&mut b), Err(Refused::Loading));
    b.pass(&mut rng, 2 * S);
    assert_eq!(b.store(), StoreState::READY);
    assert_eq!(b.late.unwrap().taken, Taken::Whole);
    assert_eq!(b.clock.record(), record);
    assert!(b.clock.now(b.now()).is_err());
    b.pass(&mut rng, 10 * S);
    assert!(b.clock.now(b.now()).is_ok());
    assert_eq!(b.ops(), [Op::Node, Op::Settle, Op::Read]);
    assert!(!b.desk.expects());
    // It is written once an hour, and never read again.
    b.pass(&mut rng, 3 * HOUR);
    let write = [Op::Write, Op::Commit];
    assert_eq!(b.ops()[3..], [write, write, write].concat());
    let stored = b.disk().record().unwrap();
    assert!(b.clock.clock(b.now()).trust_stored);
    assert_eq!(stored, b.clock.record());
    assert!(stored.floor > record.floor + 86_400);
    assert_eq!(b.durable(), 0);
}

#[test]
fn without_a_record_a_confirmation_is_the_first() {
    for object in [false, true] {
        let (mut b, mut rng) = bench(Disk::new());
        b.disk().object = object;
        b.pass(&mut rng, 2 * S);
        assert_eq!(b.store(), StoreState::READY);
        assert!(b.late.is_none());
        assert_eq!(confirm(&mut b), Ok(1));
        assert_eq!(b.durable(), 0, "the disk isn't waited for");
        b.pass(&mut rng, 2 * S);
        assert_eq!(b.durable(), 1);
        let want: &[_] = if object {
            &[Op::Node, Op::Settle, Op::Read, Op::Write, Op::Commit]
        } else {
            &[
                Op::Node,
                Op::Settle,
                Op::Write,
                Op::Create,
                Op::Write,
                Op::Commit,
            ]
        };
        assert_eq!(b.ops(), want);
        assert_eq!(b.disk().record(), Some(b.clock.record()));
        assert!(!b.desk.expects());
    }
}

#[test]
fn a_node_without_a_uuid_waits_for_it() {
    // It comes with `changes`, or without a word.
    for told in [true, false] {
        let (mut b, mut rng) = bench(Disk::new());
        b.disk().node = false;
        b.pass(&mut rng, 2 * S);
        assert_eq!(b.store(), StoreState::NO_IDENTITY);
        assert!(b.desk.expects());
        // The clock works meanwhile.
        assert_eq!(confirm(&mut b), Ok(1));
        assert!(b.clock.now(b.now()).is_ok());
        b.pass(&mut rng, 10 * MINUTE);
        let asked = tries(&mut b, Op::Node).len();
        // The start, the confirmation, and then once a minute, 3 ms late
        // each time.
        assert_eq!(asked, 2 + 9);
        b.disk().node = true;
        b.disk().changes += u64::from(told);
        b.pass(&mut rng, if told { 2 * S } else { ASK_AGAIN + 2 * S });
        assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));
    }
}

#[test]
fn a_failure_at_each_call_is_tried_again() {
    // The calls of a first confirmation, in one try: without an object, and
    // with one that has no record.
    let new = [
        Op::Node,
        Op::Settle,
        Op::Write,
        Op::Create,
        Op::Write,
        Op::Commit,
    ];
    let empty = [Op::Node, Op::Settle, Op::Read, Op::Write, Op::Commit];
    fails_at_each(false, &new);
    fails_at_each(true, &empty);
}

fn fails_at_each(object: bool, calls: &[Op]) {
    for (n, call) in calls.iter().enumerate() {
        for mode in [FAILS, DAMAGED, Mode::Hangs, Mode::Slow] {
            let (mut b, mut rng) = bench(Disk::new());
            // The UUID comes after the confirmation, so the read and the
            // write are in one try.
            (b.disk().node, b.disk().object) = (false, object);
            b.pass(&mut rng, 2 * S);
            confirm(&mut b).unwrap();
            b.pass(&mut rng, 2 * S);
            assert_eq!(b.store(), StoreState::NO_IDENTITY);
            let before = b.ops().len();
            b.disk().node = true;
            b.disk().changes += 1;
            b.disk().once = Some((n, mode));
            // The longest that a call takes.
            b.pass(&mut rng, CALL + S);
            let ops = b.ops().split_off(before);
            if mode == Mode::Slow {
                // It worked, late.
                assert_eq!(ops, calls, "{call:?}");
                assert_eq!(b.durable(), 1);
                continue;
            }
            assert_eq!(ops[..=n], calls[..=n]);
            b.pass(&mut rng, FIRST_DELAY + 2 * S);
            assert_eq!((b.store(), b.durable()), (StoreState::READY, 1), "{call:?}");
            // The second try began 5 s after the failure, and did the rest.
            let calls = b.disk().calls.clone();
            let failed = calls[before + n];
            assert!(failed.2.is_err());
            let took = if mode == Mode::Hangs { CALL } else { 3 * MS };
            assert_eq!(calls[before + n + 1].0, failed.0 + took + FIRST_DELAY);
            assert_eq!(b.ops().last(), Some(&Op::Commit));
        }
    }
}

#[test]
fn the_delay_doubles_to_five_minutes() {
    let (mut b, mut rng) = bench(Disk::new());
    b.disk().mode = FAILS;
    b.pass(&mut rng, 40 * MINUTE);
    assert_eq!(b.store(), StoreState::FAILING);
    let trouble = Some(Trouble::Identity(Failure::Unavailable));
    assert_eq!(report(&b).trouble, trouble);
    let began = tries(&mut b, Op::Node);
    let gaps: Vec<_> = began.windows(2).map(|w| w[1] - w[0] - 3 * MS).collect();
    assert_eq!(gaps[..8], [5, 10, 20, 40, 80, 160, 300, 300].map(|s| s * S));
    // A confirmation begins at once, and with it the delays.
    let now = b.age();
    confirm(&mut b).unwrap();
    b.pass(&mut rng, MINUTE);
    let new = tries(&mut b, Op::Node)[began.len()..].to_vec();
    let since: Vec<_> = new.iter().map(|t| t - now).collect();
    let (d, s) = (3 * MS, S);
    assert_eq!(since, [0, 5 * s + d, 15 * s + 2 * d, 35 * s + 3 * d]);
    // The disk comes back: at most 5 minutes, and one job.
    b.pass(&mut rng, HOUR / 2);
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, LAST_DELAY + 2 * S);
    assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));
}

#[test]
fn the_first_try_ends_after_120_s() {
    let (mut b, mut rng) = bench(Disk::new());
    let record = floor(&b, -i128::from(HOUR));
    holds(&mut b, record);
    // Two slow calls take it all, so there is no time to read.
    b.disk().once = Some((0, Mode::Slow));
    b.disk().mode = Mode::Hangs;
    b.pass(&mut rng, TRY - S);
    assert_eq!(b.store(), StoreState::LOADING);
    assert_eq!(confirm(&mut b), Err(Refused::Loading));
    b.pass(&mut rng, 2 * S);
    assert_eq!(b.store(), StoreState::FAILING);
    assert_eq!(confirm(&mut b), Ok(1));
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, 10 * S);
    // Now it is there, after the confirmation, which stays.
    assert_eq!(b.late.unwrap().taken, Taken::Floor);
    assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));

    // If the UUID and the read take it all, there is no time to write.
    let (mut b, mut rng) = bench(Disk::new());
    b.disk().node = false;
    b.pass(&mut rng, 2 * S);
    confirm(&mut b).unwrap();
    b.pass(&mut rng, 2 * S);
    b.disk().node = true;
    b.disk().mode = Mode::Slow;
    b.pass(&mut rng, ASK_AGAIN + TRY);
    assert_eq!(b.store(), StoreState::FAILING);
    assert_eq!(report(&b).trouble, Some(Trouble::Late));
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, MINUTE);
    assert_eq!(b.durable(), 1);
}

#[test]
fn a_record_that_is_none_waits_for_a_confirmation() {
    for (octets, why) in [
        (&[][..], BadRecord::Malformed),
        (&[9; 23][..], BadRecord::Malformed),
        (
            &[255, 255, 255, 255, 255, 255, 255, 255, 0, 0],
            BadRecord::Floor,
        ),
    ] {
        let (mut b, mut rng) = bench(Disk::new());
        b.disk().holds(octets);
        b.driver = Some(10 * S);
        b.pass(&mut rng, 3 * HOUR);
        assert_eq!(b.store(), StoreState::FAILING);
        assert_eq!(report(&b).trouble, Some(Trouble::Unreadable(why)));
        // It isn't read again, nor written.
        assert_eq!(b.ops(), [Op::Node, Op::Settle, Op::Read]);
        assert!(!b.desk.expects());
        assert_eq!(confirm(&mut b), Ok(1));
        b.pass(&mut rng, 2 * S);
        assert_eq!(b.ops()[3..], [Op::Write, Op::Commit]);
        assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));
        // And hourly writes go on.
        b.pass(&mut rng, HOUR);
        assert_eq!(b.ops()[5..], [Op::Write, Op::Commit]);
    }
    // A confirmation that is waiting is one, and it is written over.
    let (mut b, mut rng) = bench(Disk::new());
    b.disk().holds(&[1]);
    b.disk().mode = FAILS;
    b.pass(&mut rng, 2 * S);
    confirm(&mut b).unwrap();
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, 20 * S);
    assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));
    // One that fails is tried again.
    let (mut b, mut rng) = bench(Disk::new());
    b.disk().holds(&[1]);
    b.pass(&mut rng, 2 * S);
    b.disk().once = Some((1, FAILS));
    confirm(&mut b).unwrap();
    b.pass(&mut rng, 20 * S);
    assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));
}

#[test]
fn a_damaged_record_is_replaced_by_a_confirmation_alone() {
    // The read says `media_error`, and writes work.
    let (mut b, mut rng) = bench(Disk::new());
    let record = floor(&b, 0);
    holds(&mut b, record);
    let damaged = |b: &mut Bench, rng: &mut Rng, reads: usize| {
        for _ in 0..reads {
            // The read alone fails: the call after it is another try's.
            let node = usize::from(b.ops().is_empty());
            b.disk().once = Some((node + 1, DAMAGED));
            let before = tries(b, Op::Read).len();
            for _ in 0..LAST_DELAY / S + 2 {
                b.pass(rng, S);
                if tries(b, Op::Read).len() > before {
                    break;
                }
            }
        }
    };
    damaged(&mut b, &mut rng, 4);
    assert_eq!(b.store(), StoreState::FAILING);
    let reads = [Op::Settle, Op::Read].repeat(4);
    assert_eq!(b.ops(), [&[Op::Node][..], &reads].concat());
    // Once more right before the write, and then over it.
    b.disk().once = Some((1, DAMAGED));
    confirm(&mut b).unwrap();
    b.pass(&mut rng, 2 * S);
    let write = [Op::Settle, Op::Read, Op::Write, Op::Commit];
    assert_eq!(b.ops()[9..], write);
    assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));

    // The commit before the read may be what finds the damage.
    let (mut b, mut rng) = bench(Disk::new());
    holds(&mut b, record);
    b.disk().once = Some((1, DAMAGED));
    b.pass(&mut rng, 2 * S);
    assert_eq!(b.ops(), [Op::Node, Op::Settle]);
    b.disk().once = Some((0, DAMAGED));
    confirm(&mut b).unwrap();
    b.pass(&mut rng, 2 * S);
    assert_eq!(b.ops()[2..], [Op::Settle, Op::Write, Op::Commit]);
    assert_eq!((b.store(), b.durable()), (StoreState::READY, 1));

    // If it can be read this time, it is taken in.
    let (mut b, mut rng) = bench(Disk::new());
    let record = floor(&b, 0);
    holds(&mut b, record);
    damaged(&mut b, &mut rng, 1);
    confirm(&mut b).unwrap();
    b.pass(&mut rng, 2 * S);
    assert_eq!(b.late.unwrap().taken, Taken::Floor);
    assert_eq!(b.durable(), 1);

    // Damaged once is not enough: the first time may be the confirmation's
    // own.
    let (mut b, mut rng) = bench(Disk::new());
    b.disk().object = true;
    b.disk().mode = FAILS;
    b.pass(&mut rng, S);
    b.disk().mode = Mode::Good;
    b.disk().once = Some((2, DAMAGED));
    confirm(&mut b).unwrap();
    b.pass(&mut rng, 2 * S);
    assert_eq!(b.ops(), [Op::Node, Op::Node, Op::Settle, Op::Read]);
    assert_eq!(b.store(), StoreState::FAILING);
    b.pass(&mut rng, 5 * S);
    assert_eq!(b.durable(), 1);
}

#[test]
fn a_confirmation_waits_for_the_write_before_it() {
    let (mut b, mut rng) = bench(Disk::new());
    b.driver = Some(10 * S);
    b.pass(&mut rng, 12 * S);
    confirm(&mut b).unwrap();
    // The driver's next reading proves the clock's offset, which is written
    // too, and the hour begins again.
    b.pass(&mut rng, HOUR + 7 * S);
    assert_eq!(b.durable(), 1);
    assert_eq!(tries(&mut b, Op::Commit).len(), 2);
    // The hourly write takes a minute, and somebody confirms meanwhile,
    // twice.
    b.disk().mode = Mode::Slow;
    b.pass(&mut rng, 10 * S);
    assert!(b.desk.expects());
    assert_eq!(confirm(&mut b), Ok(2));
    b.pass(&mut rng, S);
    assert_eq!(confirm(&mut b), Ok(3));
    let commits = |b: &mut Bench| tries(b, Op::Commit).len();
    let before = commits(&mut b);
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, 45 * S);
    assert_eq!((commits(&mut b), b.durable()), (before, 1));
    b.pass(&mut rng, 10 * S);
    // The hour's end doesn't say that the third is kept. Its own does. The
    // second was in the place between the threads, and the third waited.
    assert_eq!(b.durable(), 3);
    assert_eq!(commits(&mut b), before + 3);
    assert_eq!(b.disk().record(), Some(b.clock.record()));
}

#[test]
fn the_offset_is_written_once_it_is_proven() {
    let (mut b, mut rng) = bench(Disk::new());
    b.driver = Some(10 * S);
    b.pass(&mut rng, 12 * S);
    confirm(&mut b).unwrap();
    b.pass(&mut rng, 2 * S);
    // The confirmation is on the disk, and the offset isn't.
    let stored = |b: &Bench| b.clock.clock(b.now()).trust_stored;
    assert_eq!((b.durable(), stored(&b)), (1, false));
    assert_eq!(b.disk().record().unwrap().trust, None);
    // The write of the offset fails once.
    b.disk().once = Some((0, FAILS));
    b.pass(&mut rng, 8 * S);
    assert_eq!((b.store(), stored(&b)), (StoreState::FAILING, false));
    b.pass(&mut rng, 5 * S);
    assert_eq!((b.durable(), stored(&b)), (1, true));
    assert_eq!(b.disk().record(), Some(b.clock.record()));
    // The next confirmation begins with the floor again.
    b.driver = None;
    confirm(&mut b).unwrap();
    b.pass(&mut rng, 2 * S);
    assert_eq!((b.durable(), stored(&b)), (2, false));
    assert_eq!(b.disk().record().unwrap().trust, None);
    // Without a reading, it stays so, and nothing waits.
    b.pass(&mut rng, 30 * MINUTE);
    assert!(!stored(&b) && !b.desk.expects());
}

#[test]
fn a_late_record_above_the_time_asks_again() {
    let (mut b, mut rng) = bench(Disk::new());
    b.disk().mode = FAILS;
    b.driver = Some(10 * S);
    b.pass(&mut rng, 11 * S);
    // Two confirmations, one of them with `go_back`: the person couldn't
    // know the stored floor.
    confirm(&mut b).unwrap();
    let (time, at) = (date(b.world.truth), b.now());
    b.confirm(time, at, true).unwrap();
    assert!(b.clock.now(b.now()).is_ok());
    let record = floor(&b, i128::from(DAY));
    holds(&mut b, record);
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, 30 * S);
    assert_eq!(b.late.unwrap().taken, Taken::Overruled);
    assert!(b.clock.now(b.now()).is_err());
    assert_eq!(b.store(), StoreState::READY);
    // Neither is ever written, whatever the hour.
    b.pass(&mut rng, 3 * HOUR);
    assert_eq!(b.durable(), 0);
    assert_eq!(b.disk().record(), Some(record));
    // Now they know.
    assert!(matches!(confirm(&mut b), Err(Refused::BeforeFloor(_))));
    let (time, at) = (date(b.world.truth), b.now());
    assert_eq!(b.confirm(time, at, true), Ok(3));
    b.pass(&mut rng, 2 * S);
    assert_eq!(b.durable(), 3);
    assert!(b.disk().record().unwrap().floor < record.floor);
}
