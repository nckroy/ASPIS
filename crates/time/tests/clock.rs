// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clock's rules one by one, on both sides of each limit. The seeded
//! runs are world.rs's.

mod common;

use aspis_interfaces::aspis::time::{
    control::v1::types::{Problem, StoreState},
    v1::types::State,
};
use aspis_time::{
    Date,
    clock::{
        BadReading, Clock, FAR_AHEAD, LARGEST_OFFSET_ERROR, LARGEST_READING, LONGEST_ANSWER,
        OLDEST_READING, PERSON, Reading, Refused, SILENCE, SURE, Source, Taken, USABLE, WINDOW,
    },
    record::{Record, Trust},
};
use common::{BUILD, DAY, HOUR, MINUTE, MS, S, build, date, ready};

const CLOCK: Source = Source::HARDWARE_CLOCK;
/// The moment at which most tests begin.
const START: u64 = 1_000 * S;

/// The build date and this many nanoseconds.
fn after_build(nanos: u64) -> Date {
    date(i128::from(BUILD) * i128::from(S) + i128::from(nanos))
}

/// A reading without width, taken in no time.
fn exact(time: Date, at: u64) -> Reading {
    Reading {
        earliest: time,
        width: 0,
        before: at,
        after: at,
    }
}

/// A clock with a record that trusts the hardware clock as it is, and has
/// this floor.
fn trusting(floor: i64) -> Clock {
    let (mut clock, _) = ready();
    let record = Record {
        floor,
        trust: Some(Trust {
            offset_ms: 0,
            error_ms: 0,
        }),
        hops: 0,
    };
    assert_eq!(clock.take_in(&record, 0), Taken::Whole);
    clock
}

/// A clock that a person set at `START` to a day after the build date, with
/// a hardware clock beside it that says the same, and says it again.
fn set() -> Clock {
    let mut clock = unproven();
    clock
        .reading(CLOCK, &exact(after_build(DAY), START), START)
        .unwrap();
    assert!(clock.record().trust.is_some());
    clock
}

/// The same before the hardware clock said it again.
fn unproven() -> Clock {
    let (mut clock, _) = ready();
    clock
        .reading(CLOCK, &exact(after_build(DAY), START), START)
        .unwrap();
    assert_eq!(clock.confirm(after_build(DAY), START, false, START), Ok(1));
    clock
}

/// What an honest hardware clock says at this moment, for [`set`]'s clock.
fn honest(at: u64) -> Date {
    after_build(DAY + (at - START))
}

fn problem(clock: &Clock) -> Option<Problem> {
    clock.clock(0).problem
}

#[test]
fn the_limits_are_the_plan_s() {
    assert_eq!((SURE, USABLE, SILENCE), (5 * S, 60 * S, 35 * S));
    assert_eq!((PERSON, LONGEST_ANSWER, WINDOW), (S, HOUR, MINUTE));
    assert_eq!((OLDEST_READING, FAR_AHEAD), (10 * S, 400 * DAY));
    assert_eq!((LARGEST_OFFSET_ERROR, LARGEST_READING), (2_200 * MS, 3 * S));
    assert_eq!(aspis_time::LONGEST_READ, 500 * MS);
    assert_eq!(aspis_time::WIDEST_READING, S);
}

#[test]
fn a_new_clock_has_no_time() {
    let clock = Clock::new(build());
    assert_eq!(clock.now(5), Err(State::UNSET));
    let status = clock.status(5);
    assert_eq!((status.state, status.guess), (State::UNSET, None));
    assert_eq!(status.floor, build());
    assert_eq!(clock.next_change(5), None);
    let shown = clock.clock(5);
    assert_eq!((shown.time, shown.at, shown.trusted), (None, 5, false));
    assert_eq!((shown.confirmed, shown.durable), (0, 0));
    assert_eq!((shown.problem, shown.store), (None, StoreState::LOADING));
}

#[test]
fn nobody_confirms_while_the_record_is_loading() {
    let mut clock = Clock::new(build());
    let got = clock.confirm(after_build(DAY), 5, false, 5);
    assert_eq!(got, Err(Refused::Loading));
    assert_eq!(clock.state(5), State::UNSET);
}

#[test]
fn a_reading_is_checked() {
    let time = after_build(DAY);
    let at = START;
    let read = |width, before, after| Reading {
        earliest: time,
        width,
        before,
        after,
    };
    for (what, reading, now, good) in [
        ("a width of 1 s", read(S, at, at), at, true),
        ("a wider one", read(S + 1, at, at), at, false),
        ("a year's", read(u64::MAX, at, at), at, false),
        ("a read of 500 ms", read(S, at - 500 * MS, at), at, true),
        ("of 501 ms", read(S, at - 501 * MS, at), at, false),
        ("a bit more", read(S, at - 500 * MS - 1, at), at, false),
        ("counts out of order", read(S, at, at - 1), at, false),
        ("the future", read(S, at, at + 1), at, false),
        ("10 s old", read(S, at, at), at + 10 * S, true),
        ("older", read(S, at, at), at + 10 * S + 1, false),
        ("the count's end", read(S, 0, u64::MAX), u64::MAX, false),
    ] {
        let (mut clock, _) = ready();
        let got = clock.reading(CLOCK, &reading, now);
        let want = if good { Ok(()) } else { Err(BadReading::Bad) };
        assert_eq!(got, want, "{what}");
        assert_eq!(clock.clock(now).time.is_some(), good, "{what}");
    }
    // The kind of the source is its grant's role.
    let (mut clock, _) = ready();
    for kind in [0, 2, u32::MAX] {
        let got = clock.reading(Source(kind), &exact(time, at), at);
        assert_eq!(got, Err(BadReading::NotAClock));
        assert_eq!(clock.clock(at).time, None);
    }
}

#[test]
fn an_untrusted_clock_is_only_shown() {
    let (mut clock, _) = ready();
    let reading = Reading {
        earliest: after_build(DAY),
        width: S,
        before: START - 200 * MS,
        after: START,
    };
    clock.reading(CLOCK, &reading, START + S).unwrap();
    assert_eq!(clock.state(START + S), State::UNSET);
    let shown = clock.clock(START + S);
    // The middle of its second and of the read. The 20 us are the drift.
    assert_eq!(shown.time, Some(after_build(DAY + 600 * MS + 10_000)));
    assert_eq!((shown.at, shown.trusted), (START, false));
    // "Yes, that's right" passes on what was shown.
    let got = clock.confirm(shown.time.unwrap(), shown.at, false, START + 20 * S);
    assert_eq!(got, Ok(1));
    // It is stored once a later reading agrees.
    assert_eq!(clock.record().trust, None);
    assert!(clock.clock(START + 20 * S).trusted);
    let again = Reading {
        earliest: after_build(DAY + 20 * S),
        before: START + 20 * S,
        after: START + 20 * S,
        ..reading
    };
    clock.reading(CLOCK, &again, START + 20 * S).unwrap();
    let trust = clock.record().trust.unwrap();
    // Half of 1.2 s and the person's second, and 20 s of drift for each.
    assert_eq!((trust.offset_ms, trust.error_ms), (0, 1_605));
}

#[test]
fn a_trusted_clock_starts_the_clock() {
    let mut clock = trusting(BUILD + 86_400);
    assert_eq!(clock.state(START), State::UNSET);
    assert!(clock.clock(START).trusted);
    let floor = clock.status(START).floor;
    assert_eq!(floor, after_build(DAY));
    for (what, time, want) in [
        (
            "a second before the floor",
            DAY - S,
            Some(Problem::BEFORE_FLOOR),
        ),
        ("a bit before it", DAY - 1, Some(Problem::BEFORE_FLOOR)),
        ("the floor", DAY, None),
        ("400 days above it", 401 * DAY, None),
        ("a bit more", 401 * DAY + 1, Some(Problem::FAR_AHEAD)),
    ] {
        let mut clock = clock.clone();
        let reading = exact(after_build(time), START);
        clock.reading(CLOCK, &reading, START).unwrap();
        assert_eq!(problem(&clock), want, "{what}");
        let state = if want.is_none() {
            State::SYNCHRONIZED
        } else {
            State::UNSET
        };
        assert_eq!(clock.state(START), state, "{what}");
    }
    // A dead battery: 1970. And 2106 and 9999 are too far ahead.
    for (time, want) in [
        (Date::MIN, Problem::BEFORE_FLOOR),
        (Date::from_seconds(u32::MAX), Problem::FAR_AHEAD),
        (Date::MAX, Problem::FAR_AHEAD),
    ] {
        let mut clock = clock.clone();
        clock.reading(CLOCK, &exact(time, START), START).unwrap();
        assert_eq!(problem(&clock), Some(want));
        assert_eq!(clock.now(START), Err(State::UNSET));
    }
    // An offset that leads out of every date harms nothing.
    for (offset_ms, want) in [
        (i64::MIN, Problem::BEFORE_FLOOR),
        (i64::MAX, Problem::FAR_AHEAD),
    ] {
        let trust = Some(Trust {
            offset_ms,
            error_ms: 0,
        });
        clock.take_in(
            &Record {
                floor: 0,
                trust,
                hops: 0,
            },
            START,
        );
        clock
            .reading(CLOCK, &exact(after_build(2 * DAY), START), START)
            .unwrap();
        assert_eq!(problem(&clock), Some(want));
        assert_eq!(clock.clock(START).time, None);
    }
}

#[test]
fn the_states_change_at_their_limits() {
    // A clock that agreed at `START`: 35 s, then `holdover`.
    let clock = set();
    assert_eq!(clock.state(START), State::SYNCHRONIZED);
    assert_eq!(clock.state(START + 35 * S), State::SYNCHRONIZED);
    assert_eq!(clock.state(START + 35 * S + 1), State::HOLDOVER);
    assert_eq!(clock.next_change(START), Some(START + 35 * S + 1));
    // `now` answers until the uncertainty of 1 s has grown to 60 s, 59 s
    // of drift later: 6.8 days.
    let end = START + 59 * S * 10_000;
    assert_eq!(end - START, 590_000 * S);
    assert_eq!(clock.next_change(START + DAY), Some(end + 1));
    assert_eq!(clock.now(end).unwrap().uncertainty, USABLE);
    assert_eq!(clock.state(end), State::HOLDOVER);
    assert_eq!(clock.now(end + 1), Err(State::UNSYNCHRONIZED));
    assert_eq!(clock.next_change(end + 1), None);
    // The best guess is still there.
    let guess = clock.status(end + 1).guess.unwrap();
    assert_eq!(guess.uncertainty, USABLE + 1);

    // Without a clock beside the confirmation, it starts in `holdover`.
    let (mut clock, _) = ready();
    clock
        .confirm(after_build(DAY), START, false, START)
        .unwrap();
    assert_eq!(clock.state(START), State::HOLDOVER);
    assert!(!clock.clock(START).trusted);
    assert_eq!(clock.now(START).unwrap().uncertainty, S);
}

#[test]
fn the_uncertainty_grows_by_100_ppm() {
    let clock = set();
    for (time, more) in [(0, 0), (1, 1), (10_000, 1), (10_001, 2), (DAY, 8_640 * MS)] {
        let answer = clock.now(START + time).unwrap();
        assert_eq!(answer.uncertainty, S + more, "after {time}");
        assert_eq!(answer.time, honest(START + time), "after {time}");
    }
}

#[test]
fn a_reading_narrows_the_estimate_or_replaces_it() {
    // The person's second, and the offset's error of 1 s: they agree.
    let mut clock = set();
    let at = START + 10 * S;
    let mut late = exact(honest(at + 500 * MS), at);
    clock.reading(CLOCK, &late, at).unwrap();
    let answer = clock.now(at).unwrap();
    // The overlap is from half a second before to a second after, and 1 ms
    // for the drift.
    assert_eq!(answer.time, honest(at + 250 * MS + MS / 2));
    assert_eq!(answer.uncertainty, 750 * MS + MS / 2);
    // 20 s ahead it misses the estimate, inside the window: it is taken.
    late = exact(honest(at + 20 * S), at);
    clock.reading(CLOCK, &late, at).unwrap();
    assert_eq!(problem(&clock), None);
    let answer = clock.now(at).unwrap();
    assert_eq!(answer.time, honest(at + 20 * S));
    assert_eq!(answer.uncertainty, S);
}

#[test]
fn the_window_is_around_the_anchor() {
    // The offset's error of 1 s is on each side of a reading, so 59 s is
    // the last that is wholly inside. A day later the drift adds 8.64 s.
    for (later, reach) in [(0, 59 * S), (DAY, 59 * S + 8_640 * MS)] {
        let at = START + later;
        for ahead in [true, false] {
            for (off, inside) in [(reach, true), (reach + 1, false)] {
                // A floor right below the time would refuse it first.
                let mut clock = low();
                let now = i128::from(BUILD) * i128::from(S) + i128::from(DAY + later);
                let off = i128::from(off);
                let time = date(if ahead { now + off } else { now - off });
                clock.reading(CLOCK, &exact(time, at), at).unwrap();
                let want = (!inside).then_some(Problem::JUMPED);
                assert_eq!(problem(&clock), want, "{off} {ahead} after {later}");
                assert_eq!(clock.now(at).is_ok(), inside);
            }
        }
    }
}

/// [`set`]'s clock, a run later, with the build date as its floor.
fn low() -> Clock {
    let (mut clock, _) = ready();
    let record = Record {
        floor: BUILD,
        ..set().record()
    };
    clock.take_in(&record, START);
    clock
        .reading(CLOCK, &exact(after_build(DAY), START), START)
        .unwrap();
    clock
}

#[test]
fn a_clock_that_stays_away_stays_refused() {
    let mut clock = set();
    // A jump of 100 s, and 30 days of readings.
    let end = START + 30 * DAY;
    let mut at = START;
    while at < end {
        at += 10 * MINUTE;
        clock
            .reading(CLOCK, &exact(honest(at + 100 * S), at), at)
            .unwrap();
        assert_eq!(problem(&clock), Some(Problem::JUMPED));
        assert_eq!(clock.now(at), Err(State::UNSYNCHRONIZED));
        assert!(!clock.raise_floor(at));
    }
    assert_eq!(clock.status(at).floor, after_build(DAY - S));
    // By now a full window would hold it. The one at the jump doesn't.
    let reach = 59 * S + 600 * S / 10_000;
    let just = exact(honest(at + reach + 1), at);
    clock.reading(CLOCK, &just, at).unwrap();
    assert_eq!(problem(&clock), Some(Problem::JUMPED));
    let back = exact(honest(at + reach), at);
    clock.reading(CLOCK, &back, at).unwrap();
    assert_eq!(problem(&clock), None);
    assert_eq!(clock.state(at), State::SYNCHRONIZED);
    // And then the window has its full width again.
    let wide = 59 * S + 30 * DAY / 10_000;
    for (off, inside) in [(wide, true), (wide + 1, false)] {
        clock
            .reading(CLOCK, &exact(honest(at + off), at), at)
            .unwrap();
        assert_eq!(problem(&clock).is_none(), inside);
    }
}

#[test]
fn two_steps_are_one_jump() {
    let mut clock = set();
    let mut at = START + S;
    clock
        .reading(CLOCK, &exact(honest(at + 30 * S), at), at)
        .unwrap();
    assert_eq!(problem(&clock), None);
    // 40 s more. The window didn't move with the first step.
    for _ in 0..360 {
        at += 10 * S;
        clock
            .reading(CLOCK, &exact(honest(at + 70 * S), at), at)
            .unwrap();
        assert_eq!(problem(&clock), Some(Problem::JUMPED));
        assert_eq!(clock.now(at), Err(State::UNSYNCHRONIZED));
    }
    let jumped = clock.clone();
    clock
        .reading(CLOCK, &exact(honest(at + 30 * S), at), at)
        .unwrap();
    assert_eq!(clock.state(at), State::SYNCHRONIZED);

    // A person ends it as well, and then the clock is right where it is.
    let mut clock = jumped.clone();
    clock.confirm(honest(at + 70 * S), at, false, at).unwrap();
    assert_eq!(problem(&clock), None);
    assert_eq!(clock.state(at), State::SYNCHRONIZED);
    assert_eq!(clock.now(at).unwrap().time, honest(at + 70 * S));
    // So does a new run, with the record.
    let (mut clock, _) = ready();
    clock.take_in(&jumped.record(), at);
    clock
        .reading(CLOCK, &exact(honest(at + 70 * S), at), at)
        .unwrap();
    assert_eq!(clock.state(at), State::SYNCHRONIZED);
    assert_eq!(clock.now(at).unwrap().time, honest(at + 70 * S));
}

#[test]
fn a_reading_below_the_floor_is_refused() {
    let mut clock = set();
    // An hour later, with the floor of then.
    let at = START + HOUR;
    clock.reading(CLOCK, &exact(honest(at), at), at).unwrap();
    assert!(clock.raise_floor(at));
    let floor = clock.status(at).floor;
    assert_eq!(floor, honest(at - S));
    // With the offset's error of 1 s, its latest end is a second later.
    for (below, want) in [(2 * S, None), (2 * S + 1, Some(Problem::BEFORE_FLOOR))] {
        let mut clock = clock.clone();
        clock
            .reading(CLOCK, &exact(honest(at - below), at), at)
            .unwrap();
        assert_eq!(problem(&clock), want);
        // The estimate is as it was, or the floor alone.
        assert_eq!(clock.state(at), State::SYNCHRONIZED);
        assert!(clock.now(at).unwrap().time >= floor);
    }
}

#[test]
fn a_confirmation_is_checked() {
    let (mut clock, _) = ready();
    let time = after_build(DAY);
    // Its moment.
    let now = 2 * HOUR;
    for (at, want) in [
        (now, Ok(1)),
        (now + 1, Err(Refused::BadMoment)),
        (now - 59 * MINUTE, Ok(1)),
        (now - HOUR, Ok(1)),
        (now - HOUR - 1, Err(Refused::BadMoment)),
        (now - 61 * MINUTE, Err(Refused::BadMoment)),
        (u64::MAX, Err(Refused::BadMoment)),
    ] {
        let mut clock = clock.clone();
        assert_eq!(clock.confirm(time, at, false, now), want, "{at}");
        if want.is_ok() {
            // The time that the answer took is added to it.
            let answer = clock.now(now).unwrap();
            assert_eq!(answer.time, time.plus(now - at).unwrap());
            assert_eq!(answer.uncertainty, S + (now - at) / 10_000);
        }
    }
    // The build date, which `go_back` doesn't lift.
    for go_back in [false, true] {
        for (time, want) in [
            (-1, Ok(1)),
            (-2, Err(Refused::BeforeBuild(build()))),
            (i64::from(i32::MIN), Err(Refused::BeforeBuild(build()))),
        ] {
            let mut clock = clock.clone();
            let time = Date::new((BUILD + time).max(0), 0).unwrap();
            assert_eq!(clock.confirm(time, now, go_back, now), want);
        }
    }
    // The floor, which it does.
    clock.confirm(time, now, false, now).unwrap();
    let floor = clock.status(now).floor;
    assert_eq!(floor, after_build(DAY - S));
    for (below, want) in [
        (2 * S, Ok(2)),
        (2 * S + 1, Err(Refused::BeforeFloor(floor))),
        (3 * S, Err(Refused::BeforeFloor(floor))),
    ] {
        let mut without = clock.clone();
        let time = after_build(DAY - below);
        assert_eq!(without.confirm(time, now, false, now), want);
        assert_eq!(without.status(now).floor, floor);
        let mut with = clock.clone();
        assert_eq!(with.confirm(time, now, true, now), Ok(2));
        assert!(with.status(now).floor < floor);
        assert_eq!(with.now(now).unwrap().time, time);
    }
}

#[test]
fn a_time_near_the_last_one_does_no_harm() {
    let (mut clock, _) = ready();
    clock
        .reading(CLOCK, &exact(Date::MAX, START), START)
        .unwrap();
    clock.confirm(Date::MAX, START, false, START).unwrap();
    let floor = clock.status(START).floor.seconds();
    assert_eq!(floor, Date::MAX.seconds() - 1);
    let later = START + DAY;
    assert_eq!(clock.now(later).unwrap().time, Date::MAX);
    assert!(clock.raise_floor(later));
    // What is stored is still a record.
    let stored = clock.record().encode().unwrap();
    assert_eq!(Record::decode(stored.octets()), Ok(clock.record()));
    // And a person can still take it back.
    let time = after_build(DAY);
    assert!(clock.confirm(time, later, false, later).is_err());
    assert_eq!(clock.confirm(time, later, true, later), Ok(2));
    assert_eq!(clock.now(later).unwrap().time, time);
    // 2062, confirmed by mistake: the same.
    clock
        .confirm(after_build(36 * 365 * DAY), later, false, later)
        .unwrap();
    assert!(clock.confirm(time, later, false, later).is_err());
    assert_eq!(clock.confirm(time, later, true, later), Ok(4));
    assert_eq!(clock.status(later).floor, after_build(DAY - S));
}

#[test]
fn two_confirmations_never_lower_the_floor() {
    for apart in [0, S, 2 * S] {
        let (mut clock, _) = ready();
        clock
            .confirm(after_build(DAY), START, false, START)
            .unwrap();
        let floor = clock.status(START).floor;
        let second = after_build(DAY - apart);
        assert_eq!(clock.confirm(second, START, false, START), Ok(2));
        assert_eq!(clock.status(START).floor, floor);
        let answer = clock.now(START).unwrap();
        // What the floor leaves of the second.
        assert_eq!(answer.uncertainty, S - apart / 2);
        assert!(answer.time >= floor);
    }
}

#[test]
fn an_honest_answer_passes_a_floor_that_rose_meanwhile() {
    let mut clock = set();
    let at = START + 1_800 * S;
    clock.reading(CLOCK, &exact(honest(at), at), at).unwrap();
    let shown = clock.clock(at);
    // The person takes an hour, and the hourly write is in between.
    let now = at + HOUR;
    clock
        .reading(CLOCK, &exact(honest(now - S), now - S), now - S)
        .unwrap();
    assert!(clock.raise_floor(now - S));
    assert!(clock.status(now).floor > shown.time.unwrap());
    let got = clock.confirm(shown.time.unwrap(), shown.at, false, now);
    assert_eq!(got, Ok(2));
    assert_eq!(clock.state(now), State::SYNCHRONIZED);
}

#[test]
fn a_clock_is_trusted_if_it_was_read_lately() {
    // The hardware clock is 7 hours and 1.6 ms ahead.
    let ahead = 7 * HOUR + 1_600_000;
    for (age, trusted) in [(0, true), (35 * S, true), (35 * S + 1, false)] {
        let (mut clock, _) = ready();
        let read = exact(after_build(DAY + ahead), START);
        clock.reading(CLOCK, &read, START).unwrap();
        let now = START + age;
        clock
            .confirm(after_build(DAY + age), now, false, now)
            .unwrap();
        assert_eq!(clock.clock(now).trusted, trusted, "{age}");
        let state = if trusted {
            State::SYNCHRONIZED
        } else {
            State::HOLDOVER
        };
        assert_eq!(clock.state(now), state, "{age}");
        assert_eq!(clock.record().trust, None, "nothing has proven it");
        let again = exact(after_build(DAY + ahead + age), now);
        clock.reading(CLOCK, &again, now).unwrap();
        assert_eq!(clock.record().trust.is_some(), trusted, "{age}");
        if let Some(trust) = clock.record().trust {
            // The nearest millisecond, and an error of a second, what the
            // rounding took, and 35 s of drift.
            assert_eq!(trust.offset_ms, -(7 * 3_600_000 + 2));
            assert_eq!(trust.error_ms, if age == 0 { 1_001 } else { 1_004 });
            // From then on it says the right time.
            let at = now + 10 * S;
            let read = exact(after_build(DAY + ahead + (at - START)), at);
            clock.reading(CLOCK, &read, at).unwrap();
            assert_eq!(problem(&clock), None);
            let answer = clock.now(at).unwrap();
            let error = answer.time.as_nanos() - after_build(DAY + (at - START)).as_nanos();
            assert!(error.unsigned_abs() <= answer.uncertainty.into());
        }
    }
}

#[test]
fn a_later_reading_proves_the_offset_or_ends_it() {
    // Taken at the moment of the confirmation or after it, and in line with
    // the one before.
    for (before, off, proven, trusted) in [
        (START, 0, true, true),
        (START + 10 * S, 0, true, true),
        // Taken before, and handed in after.
        (START - 1, 0, false, true),
        // 1 s of the drift, and no more: the readings have no width.
        (START + 10_000 * S, S, true, true),
        (START + 10_000 * S, S + 1, false, false),
        (START + 10 * S, S, false, false),
        (START + 10 * S, 30 * S, false, false),
        (START + 10 * S, 300 * DAY, false, false),
        (START - 1, 30 * S, false, false),
    ] {
        let what = format!("{before}, {off} ahead");
        let mut clock = unproven();
        let time = date(
            i128::from(BUILD + 86_400) * i128::from(S) + i128::from(before) - i128::from(START)
                + i128::from(off),
        );
        clock
            .reading(CLOCK, &exact(time, before), before.max(START))
            .unwrap();
        let now = before.max(START);
        assert_eq!(clock.record().trust.is_some(), proven, "{what}");
        assert_eq!(clock.clock(now).trusted, trusted, "{what}");
        assert_eq!(clock.now(now).is_ok(), trusted, "{what}");
        let want = (!trusted).then_some(Problem::JUMPED);
        assert_eq!(problem(&clock), want, "{what}");
        if trusted {
            continue;
        }
        // Neither time nor honest readings bring the date back. A person
        // does.
        assert_eq!(clock.state(now), State::UNSYNCHRONIZED);
        assert_eq!(clock.next_change(now), None);
        let at = now + 10 * S;
        clock.reading(CLOCK, &exact(honest(at), at), at).unwrap();
        assert_eq!(clock.state(at), State::UNSYNCHRONIZED);
        assert!(!clock.raise_floor(at));
        clock.confirm(honest(at), at, false, at).unwrap();
        assert_eq!(clock.state(at), State::SYNCHRONIZED);
        assert_eq!(problem(&clock), None);
    }
}

#[test]
fn an_answer_from_before_a_tear_is_refused() {
    let day = |at: u64| after_build(DAY + at - START);
    // The clock is untrusted, trusted, or trusted and jumped.
    for clock in [ready().0, set(), unproven()] {
        let mut clock = clock;
        for at in [START, START + 10 * S] {
            clock.reading(CLOCK, &exact(day(at), at), at).unwrap();
        }
        // An hour is missing from the count between 10 and 20 s.
        let tear = START + 20 * S;
        let read = exact(day(tear + HOUR), tear);
        clock.reading(CLOCK, &read, tear).unwrap();
        let now = tear + S;
        for (at, good) in [
            (START, false),
            (START + 10 * S, false),
            (tear - 1, false),
            (tear, true),
            (now, true),
        ] {
            let mut clock = clock.clone();
            let before = clock.status(now);
            let got = clock.confirm(day(at + HOUR), at, true, now);
            if good {
                assert_eq!(got, Ok(clock.confirmed()), "{at}");
                continue;
            }
            assert_eq!(got, Err(Refused::ClockMoved), "{at}");
            assert_eq!(clock.status(now), before, "nothing changed");
        }
    }
    // Small steps in one direction add up: half a second each.
    let (mut clock, _) = ready();
    let mut tore = None;
    for n in 0..20 {
        let at = START + n * 10 * S;
        let read = Reading {
            width: S,
            ..exact(day(at + n * S / 2), at)
        };
        clock.reading(CLOCK, &read, at).unwrap();
        if tore.is_none() && clock.clone().confirm(day(at), START, false, at).is_err() {
            tore = Some(n);
        }
    }
    assert_eq!(tore, Some(3));
}

#[test]
fn the_window_comes_before_the_floor() {
    // The floor is a second below the time, and the window a minute.
    let at = START + 10 * S;
    for (back, want) in [
        (2 * S, None),
        (3 * S, Some(Problem::BEFORE_FLOOR)),
        (59 * S, Some(Problem::BEFORE_FLOOR)),
        (62 * S, Some(Problem::JUMPED)),
        (HOUR, Some(Problem::JUMPED)),
        (DAY, Some(Problem::JUMPED)),
    ] {
        let mut clock = set();
        clock.reading(CLOCK, &exact(honest(at), at), at).unwrap();
        assert!(clock.raise_floor(at));
        let off = date(honest(at).as_nanos() - i128::from(back));
        clock.reading(CLOCK, &exact(off, at), at).unwrap();
        assert_eq!(problem(&clock), want, "{back}");
        assert_eq!(clock.now(at).is_err(), want == Some(Problem::JUMPED));
    }
    // 1970, which is what a clock without a battery says.
    let mut clock = set();
    clock.reading(CLOCK, &exact(Date::MIN, at), at).unwrap();
    assert_eq!(problem(&clock), Some(Problem::JUMPED));
    assert_eq!(clock.now(at), Err(State::UNSYNCHRONIZED));
}

#[test]
fn the_worst_honest_offset_fits_in_its_limit() {
    let (mut clock, _) = ready();
    // The widest and slowest reading, 35 s old, and an answer that took an
    // hour.
    let read = Reading {
        earliest: after_build(DAY),
        width: S,
        before: 2 * HOUR,
        after: 2 * HOUR + 500 * MS,
    };
    let now = read.after + 35 * S;
    // The clock was there when the question was asked.
    let first = Reading {
        earliest: after_build(DAY - HOUR + 34 * S),
        before: now - HOUR - S,
        after: now - HOUR - 500 * MS,
        ..read
    };
    clock.reading(CLOCK, &first, first.after).unwrap();
    clock.reading(CLOCK, &read, read.after).unwrap();
    clock
        .confirm(after_build(DAY - HOUR), now - HOUR, false, now)
        .unwrap();
    // The same reading again, 10 s old.
    let read = Reading {
        earliest: after_build(DAY + 30 * S),
        before: read.before + 30 * S,
        after: read.after + 30 * S,
        ..read
    };
    let now = read.after + 10 * S;
    let mut next = clock.clone();
    next.reading(CLOCK, &read, now).unwrap();
    assert_eq!(next.state(now), State::SYNCHRONIZED);
    assert!(next.now(now).unwrap().uncertainty <= LARGEST_READING);
    // It was taken before the confirmation, so the one after it proves the
    // offset.
    assert_eq!(next.record().trust, None);
    let later = Reading {
        earliest: after_build(DAY + 40 * S),
        before: read.before + 10 * S,
        after: read.after + 10 * S,
        ..read
    };
    next.reading(CLOCK, &later, later.after).unwrap();
    let record = next.record();
    let error = u64::from(record.trust.unwrap().error_ms) * MS;
    assert!((2_100 * MS..=LARGEST_OFFSET_ERROR).contains(&error));
    // As the first of a run it is alone.
    let (mut next, _) = ready();
    next.take_in(&record, now);
    next.reading(CLOCK, &read, now).unwrap();
    let most = next.now(now).unwrap().uncertainty;
    assert!((2_800 * MS..=LARGEST_READING).contains(&most), "{most}");
}

#[test]
fn a_record_before_a_confirmation_is_taken_whole() {
    let (mut clock, _) = ready();
    // A floor before the build date raises nothing.
    let record = Record {
        floor: BUILD - 1,
        trust: None,
        hops: 0,
    };
    assert_eq!(clock.take_in(&record, 5), Taken::Whole);
    assert_eq!(clock.status(5).floor, build());
    let clock = trusting(BUILD + 5);
    assert_eq!(clock.status(5).floor.seconds(), BUILD + 5);
    assert_eq!(clock.state(5), State::UNSET);
    assert!(clock.clock(5).trusted);
}

#[test]
fn a_record_after_a_confirmation_brings_its_floor() {
    // The time is within a second of a day after the build date.
    let day = BUILD + 86_400;
    let trust = Some(Trust {
        offset_ms: 9,
        error_ms: 9,
    });
    for (floor, want) in [
        (day - 86_400, day - 1),
        (day - 1, day - 1),
        (day, day),
        (day + 1, day + 1),
    ] {
        let mut clock = set();
        let ours = clock.record().trust;
        let taken = clock.take_in(
            &Record {
                floor,
                trust,
                hops: 0,
            },
            START,
        );
        assert_eq!(taken, Taken::Floor, "{floor}");
        assert_eq!(clock.status(START).floor.seconds(), want);
        assert_eq!(clock.record().trust, ours, "the record's trust is dropped");
        let answer = clock.now(START).unwrap();
        assert!(answer.time >= clock.status(START).floor);
        assert_eq!(problem(&clock), None);
        assert_eq!(clock.confirmed(), 1);
    }
    let mut clock = set();
    let record = Record {
        floor: day + 2,
        trust,
        hops: 0,
    };
    assert_eq!(clock.take_in(&record, START), Taken::Overruled);
    assert_eq!(clock.state(START), State::UNSET);
    assert_eq!(problem(&clock), Some(Problem::BEFORE_FLOOR));
    assert!(!clock.clock(START).trusted);
    assert_eq!(
        clock.record(),
        Record {
            floor: day + 2,
            trust: None,
            hops: 0,
        }
    );
    // Readings change nothing, and the person is asked again.
    clock
        .reading(CLOCK, &exact(after_build(DAY), START), START)
        .unwrap();
    assert_eq!(clock.state(START), State::UNSET);
    assert_eq!(problem(&clock), Some(Problem::BEFORE_FLOOR));
    let again = clock.confirm(after_build(DAY), START, false, START);
    assert!(matches!(again, Err(Refused::BeforeFloor(_))));
    assert_eq!(clock.confirm(after_build(DAY), START, true, START), Ok(2));
    assert_eq!(clock.state(START), State::SYNCHRONIZED);
    assert_eq!(clock.status(START).floor.seconds(), day - 1);
}

#[test]
fn a_late_floor_is_held_against_the_time_that_was_confirmed() {
    // The confirmation said a second more or less than a day after the
    // build date. The record comes later, up to 40 days: by then the
    // estimate is minutes wide.
    let said = BUILD + 86_400 + 1;
    let trust = None;
    for later in [0, S, MINUTE, 5 * DAY, 40 * DAY] {
        let at = START + later;
        let ago = (later / S) as i64;
        let wide = clock_width(&set(), at) / 2;
        for (floor, taken) in [
            (BUILD, Taken::Floor),
            (said - 1, Taken::Floor),
            (said, Taken::Floor),
            // Later than anything the person said, and still inside what
            // the estimate has grown to.
            (said + 1, Taken::Overruled),
            (said + ago - wide, Taken::Overruled),
            (said + ago, Taken::Overruled),
            (said + ago + wide, Taken::Overruled),
        ] {
            if floor <= said && taken == Taken::Overruled {
                continue;
            }
            let mut clock = set();
            let before = clock.status(at).guess.unwrap();
            assert_eq!(
                clock.take_in(
                    &Record {
                        floor,
                        trust,
                        hops: 0,
                    },
                    at
                ),
                taken
            );
            if taken == Taken::Overruled {
                assert_eq!(clock.now(at), Err(State::UNSET), "{floor}, {later}");
                assert_eq!(problem(&clock), Some(Problem::BEFORE_FLOOR));
                continue;
            }
            // After a few seconds it is below the estimate, and narrows
            // nothing.
            let after = clock.status(at).guess.unwrap();
            assert_eq!(after == before, later > S || floor < said - 1);
            // The clock's next honest reading is taken at once.
            clock.reading(CLOCK, &exact(honest(at), at), at).unwrap();
            assert_eq!(problem(&clock), None, "{floor}, {later}");
            assert_eq!(clock.state(at), State::SYNCHRONIZED);
        }
    }
}

/// The width of the estimate, in seconds.
fn clock_width(clock: &Clock, at: u64) -> i64 {
    (2 * clock.status(at).guess.unwrap().uncertainty / S) as i64
}
