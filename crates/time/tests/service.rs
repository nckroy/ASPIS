// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service behind its server, on the fake kernel: every method of
//! both interfaces, whom it refuses and how, when it tells its waiters, and
//! when it wants another turn.

#[path = "common/real.rs"]
mod real;

use aspis_call::limits::{Tables, Timing, check};
use aspis_interfaces::aspis::time::{
    control::v1::types::{NetworkState, Problem, StoreState, u1::Date as Said},
    v1::types::State,
};
use aspis_session::{Kernel, testing::Op};
use aspis_time::{
    Date, SECOND, Time,
    service::{GRANTS, LIMITS, SERVED, build_date},
};
use real::*;

const ALL: &[&str] = &["source", "confirm", "network", "realm"];

/// A reading of a clock that is so many seconds after the build now.
fn read(w: &World, c: &mut Control, seconds: i64) -> Result<(), No> {
    let now = w.now();
    c.submit(after(seconds), SECOND, now, now)
}

#[test]
fn the_limits_are_sound() {
    let tables = Tables::for_limits(&LIMITS).expect("the limits add up");
    assert_eq!(tables.grants, GRANTS);
    let shared = check(&LIMITS, &Timing::at(62_500_000), &tables, &SERVED).expect("they hold");
    // Each client has two sessions for sure, and there is room for a third
    // and a fourth of a few.
    assert_eq!(shared.slots, 4);
}

#[test]
fn a_build_date_is_whole_seconds() {
    let seconds = |s| Some(Date::new(s, 0).unwrap());
    assert_eq!(build_date("1"), seconds(1));
    assert_eq!(build_date("1798000000"), seconds(1_798_000_000));
    assert_eq!(build_date("0001798000000"), seconds(1_798_000_000));
    assert_eq!(build_date("253402300799"), seconds(253_402_300_799));
    let huge = "9".repeat(400);
    for bad in [
        "",
        "0",
        "000",
        "-1",
        "+1",
        " 1",
        "1 ",
        "1.5",
        "0x10",
        "253402300800",
        &huge,
    ] {
        assert_eq!(build_date(bad), None, "{bad:?}");
    }
}

/// From a start to a time, as an administrator and a clock bring it.
#[test]
fn nobody_has_the_time_before_somebody_confirms_it() {
    let mut w = World::new();
    let c = w.client(CLOCK, &["read"], ALL);
    let (mut control, mut reader) = (Control::new(&c), Read::new(&c));
    // The first try at the record is over before the first call.
    let s = control.clock().unwrap();
    assert_eq!(s.store, StoreState::NO_IDENTITY);
    assert_eq!((s.confirmed, s.durable, s.by_person), (0, 0, 0));
    assert_eq!((s.trusted, s.trust_stored, s.problem), (false, false, None));
    assert_eq!((s.time, s.at), (None, w.now()));
    assert_eq!(s.network, NetworkState::ABSENT);
    assert_eq!(reader.now(), Err(State::UNSET));
    assert_eq!(reader.status(), (State::UNSET, None, 0));

    w.pass(3 * SECOND);
    assert_eq!(read(&w, &mut control, 1_000), Ok(()));
    assert_eq!(reader.now(), Err(State::UNSET), "nobody vouched for it");
    let s = control.clock().unwrap();
    // The middle of the reading, and the count that it was read at.
    let half = Said {
        nanos: 500_000_000,
        ..after(1_000)
    };
    assert_eq!((s.time, s.at), (Some(half), w.now()));

    let at = w.now();
    assert_eq!(control.confirm(after(-10), at, false), Err(BEFORE_BUILD));
    assert_eq!(control.confirm(after(1_500), at, false), Ok(1));
    assert_eq!(reader.now(), Ok((1_500 * i128::from(SECOND), SECOND)));
    let s = control.clock().unwrap();
    assert_eq!((s.trusted, s.confirmed, s.by_person), (true, 1, 1));
    assert_eq!(reader.status().0, State::SYNCHRONIZED);
    assert_eq!(reader.status().2, 1_499 * i128::from(SECOND), "the floor");

    w.pass(10 * SECOND);
    // The next reading agrees. 30 s ahead is then taken, 40 s more is a
    // jump, and back is a cure.
    assert_eq!(read(&w, &mut control, 1_010), Ok(()));
    assert_eq!(read(&w, &mut control, 1_040), Ok(()));
    assert_eq!(reader.status().0, State::SYNCHRONIZED);
    assert_eq!(read(&w, &mut control, 1_080), Ok(()));
    assert_eq!(reader.now(), Err(State::UNSYNCHRONIZED));
    assert_eq!(control.clock().unwrap().problem, Some(Problem::JUMPED));
    assert_eq!(read(&w, &mut control, 1_040), Ok(()));
    assert_eq!(control.clock().unwrap().problem, None);
    assert!(reader.now().is_ok());

    let at = w.now();
    let day = 86_400;
    let before = after(1_500 - day);
    assert_eq!(
        control.confirm(before.clone(), at, false),
        Err(BEFORE_BUILD)
    );
    let long = after(1_000);
    assert_eq!(control.confirm(long.clone(), at, false), Err(BEFORE_FLOOR));
    assert_eq!(control.confirm(long, at, true), Ok(2));
    assert_eq!(reader.now().unwrap().0, 1_000 * i128::from(SECOND));

    // The clock falls silent.
    w.pass(35 * SECOND);
    assert_eq!(reader.status().0, State::SYNCHRONIZED);
    w.pass(SECOND);
    let (state, guess, _) = reader.status();
    assert_eq!(state, State::HOLDOVER);
    w.pass(100 * SECOND);
    assert!(reader.now().unwrap().1 > guess.unwrap().1);
}

/// Each refusal has its own error, and the ones with a date have the right
/// one.
#[test]
fn each_refusal_has_its_name() {
    let mut w = World::new();
    let c = w.client(CLOCK, &["read"], ALL);
    let mut control = Control::new(&c);
    w.pass(4_000 * SECOND);
    let now = w.now();
    let second = w.hz;

    let ok = after(100);
    let nanos = Said {
        nanos: 1_000_000_000,
        ..after(100)
    };
    let year_10000 = Said {
        seconds: 253_402_300_800,
        nanos: 0,
    };
    let negative = Said {
        seconds: -1,
        nanos: 0,
    };
    for (date, width, before, to) in [
        (ok.clone(), SECOND + 1, now, now),
        (ok.clone(), 0, now, now - 1),
        (ok.clone(), 0, now, now + second),
        (ok.clone(), 0, now - second, now),
        (ok.clone(), 0, now - 11 * second, now - 11 * second),
        (ok.clone(), 0, u64::MAX, u64::MAX),
        (nanos.clone(), 0, now, now),
        (year_10000.clone(), 0, now, now),
        (negative.clone(), 0, now, now),
    ] {
        let r = control.submit(date.clone(), width, before, to);
        assert_eq!(r, Err(BAD_READING), "{date:?} {width} {before} {to}");
    }
    for none in [&nanos, &year_10000, &negative] {
        assert_eq!(control.confirm(none.clone(), now, true), Err(MALFORMED));
        assert_eq!(control.agreed(none.clone(), 0, now), Err(MALFORMED));
        let r = control.realm_says(none.clone(), 0, now);
        assert_eq!(r, Err(MALFORMED));
    }
    let future = now + second;
    let hours = now - 3_601 * second;
    assert_eq!(control.confirm(ok.clone(), future, false), Err(BAD_MOMENT));
    assert_eq!(control.confirm(ok.clone(), hours, false), Err(BAD_MOMENT));
    let old = now - 601 * second;
    assert_eq!(control.agreed(ok.clone(), 0, old), Err(BAD_MOMENT));
    assert_eq!(control.agreed(ok.clone(), 0, future), Err(BAD_MOMENT));
    assert_eq!(control.agreed(ok.clone(), SECOND + 1, now), Err(TOO_WIDE));
    assert_eq!(control.agreed(after(-100), 0, now), Err(BEFORE_FLOOR));
    let far = after(401 * 86_400);
    assert_eq!(control.agreed(far, 0, now), Err(FAR_AHEAD));
    // The clock's first reading comes after the moment.
    assert_eq!(control.submit(ok.clone(), 0, now, now), Ok(()));
    let before = now - second;
    assert_eq!(control.confirm(ok.clone(), before, false), Err(CLOCK_MOVED));
    assert_eq!(control.agreed(ok.clone(), 0, before), Err(CLOCK_MOVED));
    // The servers, and a person who differs.
    assert_eq!(control.agreed(ok, SECOND, now), Ok(1));
    assert_eq!(control.clock().unwrap().network, NetworkState::AGREED);
    assert_eq!(control.clock().unwrap().by_person, 0);
    assert_eq!(control.confirm(after(1_000), now, false), Ok(2));
    let r = control.agreed(after(2_000), SECOND, now);
    assert_eq!(r, Err(PERSON_DIFFERS));
    let s = control.clock().unwrap();
    assert_eq!(s.problem, Some(Problem::NETWORK_DIFFERS));
    assert_eq!(s.network, NetworkState::REFUSED);

    for what in [
        NetworkState::OFF,
        NetworkState::TRYING,
        NetworkState::NO_ADDRESS,
        NetworkState::NO_NAME_SERVER,
        NetworkState::NO_ANSWER,
        NetworkState::DISAGREE,
        NetworkState::REALM,
    ] {
        assert_eq!(control.trying(what), Ok(()));
        assert_eq!(control.clock().unwrap().network, what);
    }
    for what in [
        NetworkState::ABSENT,
        NetworkState::AGREED,
        NetworkState::REFUSED,
        NetworkState(0),
        NetworkState(200),
    ] {
        assert_eq!(control.trying(what), Err(BAD_STATE));
    }
}

/// The realm's time, with a refusal of each kind, and what is shown of it.
#[test]
fn the_realm_s_time_comes_with_its_hops() {
    let mut w = World::new();
    let c = w.client(CLOCK, &["read"], ALL);
    let mut control = Control::new(&c);
    let mut reader = Read::new(&c);
    w.pass(4_000 * SECOND);
    let (now, second) = (w.now(), w.hz);
    let minute = 60 * SECOND;
    let old = now - 601 * second;
    let refusals = |control: &mut Control| {
        for (time, uncertainty, at, why) in [
            (after(100), 0, old, BAD_MOMENT),
            (after(100), 0, now + second, BAD_MOMENT),
            (after(100), minute + 1, now, TOO_WIDE),
            (after(-100), minute, now, BEFORE_FLOOR),
        ] {
            assert_eq!(control.realm_says(time, uncertainty, at), Err(why));
        }
    };
    refusals(&mut control);
    assert_eq!(reader.hops(), None);
    assert_eq!(control.clock().unwrap().hops, 0);
    // Five years on, and the first is taken all the same.
    let years = 5 * 365 * 86_400;
    assert_eq!(
        control.realm_says(after(years), 0, now),
        Ok((1, None)),
        "a node without a time"
    );
    assert_eq!((reader.hops(), reader.now().unwrap().1), (Some(1), 0));
    let s = control.clock().unwrap();
    assert_eq!((s.hops, s.confirmed, s.by_person), (1, 1, 0));
    assert_eq!(s.network, NetworkState::ABSENT, "of public servers");
    // It agrees, and it moves the time by so many milliseconds.
    assert_eq!(control.realm_says(after(years), SECOND, now), Ok((1, None)));
    let earlier = Said {
        nanos: 1_500_000,
        ..after(years + 9)
    };
    assert_eq!(control.realm_says(earlier, 0, now), Ok((2, Some(9_001))));
    let far = after(years + 401 * 86_400);
    assert_eq!(control.realm_says(far, 0, now), Err(FAR_AHEAD));
    let s = control.clock().unwrap();
    assert_eq!(s.problem, Some(Problem::REALM_DIFFERS));
    assert_eq!((reader.hops(), s.hops), (None, 1));
    // A person has the time from no other node.
    assert_eq!(control.confirm(after(years + 100), now, false), Ok(3));
    assert_eq!((reader.hops(), control.clock().unwrap().hops), (Some(0), 0));
    // They have insisted, so nothing the realm says stops the time.
    let r = control.realm_says(after(years + 500), 0, now);
    assert_eq!(r, Err(PERSON_DIFFERS));
    assert_eq!(control.clock().unwrap().problem, None);
    let r = control.realm_says(after(years + 101), 2 * SECOND, now);
    assert_eq!((r, reader.hops()), (Ok((3, None)), Some(1)));
    // The clock's first reading comes after the moment.
    assert_eq!(control.submit(after(years + 100), 0, now, now), Ok(()));
    let r = control.realm_says(after(years + 100), 0, now - second);
    assert_eq!(r, Err(CLOCK_MOVED));
}

/// What a caller is follows from its grant's role, and what it may do from
/// the grant's groups.
#[test]
fn a_grant_says_who_is_a_clock_and_who_may_confirm() {
    let mut w = World::new();
    for role in [None, Some(0), Some(2), Some(u32::MAX)] {
        let c = w.client(role, &[], ALL);
        let mut control = Control::new(&c);
        assert_eq!(read(&w, &mut control, 100), Err(NOT_A_CLOCK), "{role:?}");
        // Whatever it sends.
        let r = control.submit(
            Said {
                seconds: -1,
                nanos: u32::MAX,
            },
            u64::MAX,
            9,
            0,
        );
        assert_eq!(r, Err(NOT_A_CLOCK));
        assert_eq!(control.clock().unwrap().time, None);
    }
    let t = after(100);
    for group in ALL {
        let c = w.client(CLOCK, &[], &[group]);
        let all = Control::with(&c, ALL).err();
        assert_eq!(all, Some(Some("no_such_object")), "a bind for more");
        let mut control = Control::new(&c);
        let now = w.now();
        let may = |g: &str| g == *group;
        let is = |r: Result<(), No>, g: &str| {
            assert_eq!(r != Err(NOT_GRANTED), may(g), "{g} with {group}: {r:?}");
        };
        is(read(&w, &mut control, 100), "source");
        is(control.clock().map(drop), "confirm");
        is(control.confirm(t.clone(), now, false).map(drop), "confirm");
        is(control.agreed(t.clone(), 0, now).map(drop), "network");
        is(control.trying(NetworkState::TRYING), "network");
        is(control.realm_says(t.clone(), 0, now).map(drop), "realm");
    }
    // A reader has no session of the other interface at all.
    let c = w.client(CLOCK, &["read"], &[]);
    for group in ALL {
        let r = Control::with(&c, &[group]).err();
        assert_eq!(r, Some(Some("no_such_object")));
    }
}

/// A count that the service gives is the one that it got, at the counters
/// that there are.
#[test]
fn a_count_comes_back_as_it_was() {
    for hz in [24_000_000, 54_000_000, 62_500_000, 1_000_000_000] {
        let mut w = World::at(hz);
        let c = w.client(CLOCK, &["read"], ALL);
        let mut control = Control::new(&c);
        w.pass(SECOND);
        for step in [1, 2, 7, 13, 1_001, 999_983] {
            w.pass(step);
            let now = w.now();
            control.submit(after(5), 0, now, now).unwrap();
            let s = control.clock().unwrap();
            assert_eq!(s.at, now, "{hz} Hz");
            // "Yes, the clock is right."
            control.confirm(s.time.unwrap(), s.at, true).unwrap();
        }
    }
}

/// The realm's time is a change when it is taken, and not when it only
/// agrees, although `hops` was another before.
#[test]
fn changed_says_nothing_of_a_realm_that_agrees() {
    let mut w = World::new();
    let c = w.client(None, &["read"], ALL);
    let (mut control, mut reader) = (Control::new(&c), Read::new(&c));
    let (start, now) = (w.changes(), w.now());
    let ask = |control: &mut Control| control.realm_says(after(100), 0, now);
    assert_eq!(ask(&mut control), Ok((1, None)));
    assert_eq!((reader.hops(), w.changes()), (Some(1), start + 1));
    control.confirm(after(100), now, false).unwrap();
    assert_eq!((reader.hops(), w.changes()), (Some(0), start + 2));
    for _ in 0..3 {
        assert_eq!(ask(&mut control), Ok((2, None)));
        assert_eq!((reader.hops(), w.changes()), (Some(1), start + 2));
    }
}

/// `changed` advances once for each thing that the interface names, and for
/// nothing else. Somebody who waits needs few calls.
#[test]
fn changed_tells_of_changes_and_of_nothing_else() {
    let mut w = World::new();
    let c = w.client(CLOCK, &["read"], ALL);
    let (mut control, mut reader) = (Control::new(&c), Read::new(&c));
    let r = w.client(None, &["read"], &[]);
    let start = w.changes();
    // Neither a reading that nobody trusts, nor a refusal, nor a question.
    w.pass(SECOND);
    read(&w, &mut control, 10).unwrap();
    control.confirm(after(-99), w.now(), false).unwrap_err();
    control.trying(NetworkState::TRYING).unwrap();
    let _ = (reader.now(), reader.status(), control.clock());
    w.pass(200 * SECOND);
    assert_eq!(w.changes(), start);

    control.confirm(after(210), w.now(), false).unwrap();
    assert_eq!(w.changes(), start + 1, "a confirmation");
    control.confirm(after(211), w.now(), false).unwrap();
    assert_eq!(w.changes(), start + 2, "another, in the same state");
    // It is in holdover, with no reading in the last 35 s.
    assert_eq!(reader.status().0, State::HOLDOVER);
    read(&w, &mut control, 11).unwrap();
    assert_eq!(w.changes(), start + 2, "the clock isn't trusted");
    control.confirm(after(211), w.now(), false).unwrap();
    assert_eq!(w.changes(), start + 3, "now it is");
    // The state changes by itself when the clock falls silent, and again
    // when its uncertainty is too much.
    w.pass(36 * SECOND);
    assert_eq!(reader.status().0, State::HOLDOVER);
    assert_eq!(w.changes(), start + 4);
    w.pass(8 * 86_400 * SECOND);
    assert_eq!(reader.now(), Err(State::UNSYNCHRONIZED));
    assert_eq!(w.changes(), start + 5);
    // The client library wakes at a confirmation that comes while it waits.
    r.k.take_ops();
    let mut t = Time::new(&r.of, r.grant);
    let (at, late) = (w.now() + 5 * w.hz, w.now() + 60 * w.hz);
    w.node.at(at, move || {
        control.confirm(after(700_000), at, false).unwrap();
    });
    let n = t.wait(late).expect("a date");
    assert_eq!(n.time.seconds(), BUILD + 700_000);
    assert!((at..at + w.hz).contains(&r.k.now()));
    let calls = |op: &Op| matches!(op, Op::Call(_));
    // The bind, `wait_points`, and `now` twice.
    assert_eq!(r.k.take_ops().iter().filter(|op| calls(op)).count(), 4);
}

/// Without a store the service wants a turn once a minute, and none at once
/// after another ([`World::pass`] checks that).
#[test]
fn it_rests_between_its_turns() {
    let mut w = World::new();
    let c = w.client(CLOCK, &["read"], ALL);
    let mut control = Control::new(&c);
    w.pass(SECOND);
    read(&w, &mut control, 10).unwrap();
    control.confirm(after(10), w.now(), false).unwrap();
    let floor = |w: &World| w.inside.borrow().service.shown().0.floor.seconds() - BUILD;
    assert_eq!(floor(&w), 9);
    for minute in 1..=130 {
        w.pass(60 * SECOND);
        if minute % 2 == 0 {
            read(&w, &mut control, 10 + 60 * minute).unwrap();
        }
        let due = w.inside.borrow().due.expect("a turn");
        assert!(due <= w.now() + 60 * w.hz + 1);
    }
    // Two hourly floors, though nothing keeps them.
    assert!((7_200..7_400).contains(&floor(&w)), "{}", floor(&w));
}
