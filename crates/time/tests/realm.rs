// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time that a realm gives its nodes, one case at a time (ADR 0088, rules
//! 3 to 5): each row of `Clock::realm_says`'s table on both sides of each
//! limit, what becomes of the trust in the hardware clock, a source that
//! walks away from a person's word, and a node that was off for years. What
//! is on the disk is realm_kept.rs's, and the seeded runs are
//! realm_random.rs's.

mod common;

use aspis_interfaces::aspis::time::{
    control::v1::types::{NetworkState, Problem},
    v1::types::State,
};
use aspis_time::{
    Date,
    clock::{
        Agreed, Answer, Clock, DIFFERS, FAR_AHEAD, FIRST_READING, LARGEST_OFFSET_ERROR,
        LARGEST_TAKEN, NotAgreed, OLDEST_FROM_REALM, Reading, Shown, Source, Status, Taken,
        Voucher, WIDEST_FROM_REALM,
    },
    record::{Record, Trust},
};
use common::{BUILD, DAY, HOUR, MINUTE, MS, S, build, date, ready};

/// The moment at which most tests begin.
const START: u64 = 1_000 * S;
/// The true time then, from the build date.
const TRUE: i128 = 100 * DAY as i128;
const YEAR: i128 = 365 * DAY as i128;

fn ns(n: u64) -> i128 {
    n.into()
}

/// The build date and this many nanoseconds.
fn after_build(nanos: i128) -> Date {
    date(ns(BUILD as u64 * S) + nanos)
}

/// The true time at this moment.
fn truth(at: u64) -> Date {
    after_build(TRUE + ns(at) - ns(START))
}

/// The true time and this much more.
fn off(at: u64, by: i128) -> Date {
    date(truth(at).as_nanos() + by)
}

/// A reading without width, taken in no time.
fn read(clock: &mut Clock, time: Date, at: u64) {
    let reading = Reading {
        earliest: time,
        width: 0,
        before: at,
        after: at,
    };
    clock.reading(Source::HARDWARE_CLOCK, &reading, at).unwrap();
}

/// The realm says so now.
fn says(clock: &mut Clock, time: Date, uncertainty: u64, at: u64) -> Result<Agreed, NotAgreed> {
    clock.realm_says(time, uncertainty, at, at)
}

fn problem(clock: &Clock) -> Option<Problem> {
    clock.clock(START).problem
}

fn guess(clock: &Clock, at: u64) -> Answer {
    clock.status(at).guess.unwrap()
}

const TRUST: Trust = Trust {
    offset_ms: 0,
    error_ms: 1_000,
};

/// The clock of a run that found this record.
fn found(floor: i64, trust: Option<Trust>, hops: u8) -> Clock {
    let (mut clock, _) = ready();
    let record = Record { floor, trust, hops };
    assert_eq!(clock.take_in(&record, START), Taken::Whole);
    clock
}

/// A clock that has the true time, by the word of each of those who can give
/// one. Its floor is a second or two below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    Person,
    /// A person who confirmed it again in a dispute.
    Insisting,
    /// A record that trusts the hardware clock, by the realm's word.
    Record,
    Servers,
    Realm,
}

const ALL: [By; 5] = [
    By::Person,
    By::Insisting,
    By::Record,
    By::Servers,
    By::Realm,
];

fn dated(by: By) -> Clock {
    let (mut clock, _) = ready();
    let true_time = truth(START);
    match by {
        By::Person | By::Insisting => {
            clock.confirm(true_time, START, true, START).unwrap();
            if by == By::Insisting {
                let far = off(START, ns(DAY));
                let got = says(&mut clock, far, 0, START);
                assert_eq!(got, Err(NotAgreed::PersonDiffers));
                clock.confirm(true_time, START, true, START).unwrap();
            }
        }
        By::Record => {
            clock = found(true_time.seconds() - 1, Some(TRUST), 1);
            read(&mut clock, true_time, START);
        }
        By::Servers => {
            clock.agreed(true_time, S, START, START).unwrap();
        }
        By::Realm => {
            says(&mut clock, true_time, S, START).unwrap();
        }
    }
    let answer = clock.now(START).unwrap();
    assert_eq!((answer.time, answer.uncertainty), (true_time, S), "{by:?}");
    clock
}

/// All that a refusal without a dispute leaves alone.
fn all(clock: &Clock, at: u64) -> (Status, Shown, Record) {
    (clock.status(at), clock.clock(at), clock.record())
}

#[test]
fn the_limits_are_the_plan_s() {
    assert_eq!(
        (WIDEST_FROM_REALM, OLDEST_FROM_REALM),
        (MINUTE, 10 * MINUTE)
    );
    assert_eq!((DIFFERS, FAR_AHEAD), (MINUTE, 400 * DAY));
    assert_eq!(LARGEST_TAKEN, 1_360 * MS);
}

#[test]
fn an_answer_is_checked() {
    let ask =
        |clock: &mut Clock, uncertainty, at, now| clock.realm_says(truth(at), uncertainty, at, now);
    let mut clock = Clock::new(build());
    assert_eq!(ask(&mut clock, 0, 5, 5), Err(NotAgreed::Loading));
    let now = START + HOUR;
    for (uncertainty, ago, want) in [
        (0, 0, None),
        (60 * S, 0, None),
        (60 * S + 1, 0, Some(NotAgreed::TooWide)),
        (u64::MAX, 0, Some(NotAgreed::TooWide)),
        (59 * S, 600 * S, None),
        (59 * S, 600 * S + 1, Some(NotAgreed::BadMoment)),
    ] {
        let (mut clock, _) = ready();
        let got = ask(&mut clock, uncertainty, now - ago, now);
        assert_eq!(got.err(), want, "{uncertainty}, {ago} ago");
        assert_eq!(clock.now(now).is_ok(), want.is_none());
        assert_eq!(clock.hops(), u8::from(want.is_none()));
        // It says nothing of public servers.
        assert_eq!(clock.clock(now).network, NetworkState::ABSENT);
    }
    let (mut clock, _) = ready();
    assert_eq!(ask(&mut clock, 0, now + 1, now), Err(NotAgreed::BadMoment));
    // The machine stood still for an hour since the realm was asked.
    let (mut clock, _) = ready();
    read(&mut clock, truth(START), START);
    let tear = START + 10 * S;
    read(&mut clock, off(tear, ns(HOUR)), tear);
    let before = all(&clock, tear);
    assert_eq!(
        ask(&mut clock, 0, tear - 1, tear),
        Err(NotAgreed::ClockMoved)
    );
    assert_eq!(all(&clock, tear), before);
    assert!(ask(&mut clock, 0, tear, tear).is_ok());
}

/// Rows 3 and 1. There is a floor and nothing else.
#[test]
fn a_node_without_a_date_takes_any_above_the_floor() {
    let floor = build();
    for (time, uncertainty, good) in [
        (0, 0, true),
        (-1, 0, false),
        (-ns(S), S, true),
        (-ns(S) - 1, S, false),
        (-ns(MINUTE), MINUTE, true),
        (-ns(MINUTE) - 1, MINUTE, false),
        (-YEAR, S, false),
        (ns(FAR_AHEAD), S, true),
        (ns(FAR_AHEAD) + 1, S, true),
        (5 * YEAR, S, true),
        (3_000 * YEAR, MINUTE, true),
    ] {
        let (mut clock, _) = ready();
        let got = says(&mut clock, after_build(time), uncertainty, START);
        if good {
            let want = Agreed {
                number: 1,
                moved: None,
            };
            assert_eq!(got, Ok(want), "{time}");
            let answer = clock.now(START).unwrap();
            assert!(answer.time >= clock.status(START).floor);
            assert!(answer.uncertainty <= uncertainty);
            assert_eq!(clock.clock(START).voucher, Some(Voucher::Realm));
            assert_eq!((clock.hops(), clock.clock(START).by_person), (1, 0));
        } else {
            assert_eq!(got, Err(NotAgreed::BeforeFloor(floor)), "{time}");
            assert_eq!(clock.state(START), State::UNSET);
            assert_eq!((problem(&clock), clock.confirmed()), (None, 0));
            assert_eq!((clock.hops(), clock.clock(START).voucher), (0, None));
        }
    }
}

/// Row 4. What counts is what the person said, wherever the estimate is, and
/// whatever the limits are.
#[test]
fn a_person_s_word_comes_first() {
    for (away, half) in [(0, 0), (61 * S, 0), (62 * S, S), (120 * S, 59 * S)] {
        for by in [By::Person, By::Insisting] {
            // A minute and both uncertainties, and a nanosecond more.
            let mut clock = dated(by);
            let (differs, up) = (ns(away) + 1, ns(away));
            let got = says(&mut clock, off(START, up), half, START);
            assert!(got.is_ok(), "{by:?}, {away}: {got:?}");
            assert!(clock.now(START).is_ok());
            if away == 0 {
                continue;
            }
            // Below the floor nobody is asked who is right.
            for wrong in [-differs, -YEAR] {
                let mut clock = dated(by);
                let before = all(&clock, START);
                let got = says(&mut clock, off(START, wrong), half, START);
                assert!(matches!(got, Err(NotAgreed::BeforeFloor(_))), "{got:?}");
                assert_eq!(all(&clock, START), before);
            }
            for wrong in [differs, ns(DAY), 3 * YEAR] {
                let mut clock = dated(by);
                let before = all(&clock, START);
                let got = says(&mut clock, off(START, wrong), half, START);
                assert_eq!(got, Err(NotAgreed::PersonDiffers), "{by:?}, {wrong}");
                if by == By::Insisting {
                    assert_eq!(all(&clock, START), before);
                    continue;
                }
                assert_eq!(clock.now(START), Err(State::UNSYNCHRONIZED));
                assert_eq!(problem(&clock), Some(Problem::REALM_DIFFERS));
                assert_eq!((clock.hops(), clock.confirmed()), (0, 1));
                assert_eq!(clock.next_change(START), None);
            }
        }
    }
}

/// Row 4 on the other side: half an hour on, what is a minute before the
/// person's word isn't below the floor.
#[test]
fn a_person_s_word_comes_first_against_an_earlier_time_too() {
    let at = START + 30 * MINUTE;
    // The person's second, and the drift since.
    let shares = ns(MINUTE + S + 180 * MS);
    for by in [By::Person, By::Insisting] {
        let mut clock = dated(by);
        assert!(says(&mut clock, off(at, -shares), 0, at).is_ok());
        let mut clock = dated(by);
        let got = says(&mut clock, off(at, -shares - 1), 0, at);
        assert_eq!(got, Err(NotAgreed::PersonDiffers), "{by:?}");
        assert_eq!(clock.now(at).is_ok(), by == By::Insisting);
    }
}

/// Row 4 before row 7: a source that walks a little with each answer, for a
/// day, always inside the estimate.
#[test]
fn a_source_cant_walk_away_from_a_person() {
    let (half, every) = (S, 15 * MINUTE);
    let step = 2 * ns(half) - ns(10 * MS);
    for by in [By::Person, By::Insisting] {
        for sign in [1, -1] {
            let mut clock = dated(by);
            let mut stopped = None;
            for n in 1..=96 {
                let at = START + n * every;
                let from = guess(&clock, at).time.as_nanos();
                let got = says(&mut clock, date(from + sign * step), half, at);
                // A person's second and the drift since, on both sides.
                let since = ns((n * every).div_ceil(10_000));
                let most = ns(DIFFERS + S + half) + since;
                let away = (guess(&clock, at).time.as_nanos() - truth(at).as_nanos()).abs();
                assert!(away <= most, "{by:?}: {away} away after {n}");
                match got {
                    Ok(agreed) => assert_eq!(agreed.moved, None, "each step agrees"),
                    Err(NotAgreed::PersonDiffers) => {
                        assert!(away + step > most - ns(half), "too soon: {away}");
                        stopped = Some(n);
                        break;
                    }
                    // Below the floor, that rises only with the hours.
                    Err(e) => panic!("{e:?}"),
                }
            }
            let n = stopped.expect("it walked for a day");
            assert!((25..=35).contains(&n), "{n}");
            assert_eq!(
                clock.now(START + n * every).is_ok(),
                by == By::Insisting,
                "{by:?}"
            );
            assert_eq!(clock.confirmed(), clock.clock(START).by_person);
        }
    }
}

/// How a clock may be astray.
#[derive(Clone, Copy, Debug)]
enum Astray {
    Jumped,
    /// It jumped far from what a person said, so that this counts no more.
    PersonJumped,
    Network,
    Realm,
}

const ASTRAY: [Astray; 4] = [
    Astray::Jumped,
    Astray::PersonJumped,
    Astray::Network,
    Astray::Realm,
];

/// One whose date is the true one, but that says none.
fn astray(how: Astray) -> Clock {
    let below = off(START, -ns(30 * DAY));
    let mut clock = match how {
        Astray::PersonJumped => {
            let (mut clock, _) = ready();
            read(&mut clock, truth(START), START);
            clock.confirm(truth(START), START, true, START).unwrap();
            read(&mut clock, truth(START), START);
            clock
        }
        _ => dated(By::Record),
    };
    let want = match how {
        Astray::Jumped | Astray::PersonJumped => {
            read(&mut clock, off(START, ns(DAY)), START);
            Problem::JUMPED
        }
        Astray::Network => {
            clock.agreed(below, 0, START, START).unwrap_err();
            Problem::NETWORK_DIFFERS
        }
        Astray::Realm => {
            let above = off(START, ns(401 * DAY));
            says(&mut clock, above, 0, START).unwrap_err();
            Problem::REALM_DIFFERS
        }
    };
    assert_eq!(problem(&clock), Some(want), "{how:?}");
    assert_eq!(clock.now(START), Err(State::UNSYNCHRONIZED));
    clock
}

/// Rows 5 and 6. By row 7 a clock that jumped would go on refusing, since
/// the estimate still runs on by the count and agrees.
#[test]
fn an_honest_answer_ends_a_jump_and_a_dispute() {
    for how in ASTRAY {
        let clock = astray(how);
        let floor = clock.status(START).floor.as_nanos();
        for (time, half, good) in [
            (truth(START).as_nanos(), S, true),
            (truth(START).as_nanos() + ns(DAY), S, true),
            (floor, 0, true),
            (floor - 1, 0, false),
            (floor - ns(MINUTE), MINUTE, true),
            (floor - ns(MINUTE) - 1, MINUTE, false),
            (floor - ns(300 * DAY), S, false),
            (floor + ns(FAR_AHEAD), 0, true),
            (floor + ns(FAR_AHEAD) + 1, 0, false),
            (floor + ns(FAR_AHEAD - S), S, true),
            (floor + ns(FAR_AHEAD - S) + 1, S, false),
        ] {
            let mut clock = clock.clone();
            let what = format!("{how:?}, {} from the floor", time - floor);
            let before = all(&clock, START);
            let got = says(&mut clock, date(time), half, START);
            assert_eq!(got.is_ok(), good, "{what}: {got:?}");
            if !good {
                assert_eq!(all(&clock, START), before, "{what}");
                continue;
            }
            assert_eq!(got.unwrap().number, before.1.confirmed + 1);
            assert_eq!(problem(&clock), None);
            assert_eq!(clock.record().trust, None, "the old offset is gone");
            assert_eq!(clock.hops(), 1);
            let answer = clock.now(START).unwrap();
            assert!(answer.time.as_nanos() >= floor);
            // The date moved if the two shared no moment.
            let apart = (time - truth(START).as_nanos()).abs() - ns(half + S);
            assert_eq!(got.unwrap().moved.is_some(), apart > 0, "{what}");
        }
    }
}

/// A day without a date that a person's word stands in the way of.
#[test]
fn a_dispute_with_a_person_ends_with_an_honest_answer() {
    let mut clock = dated(By::Person);
    says(&mut clock, off(START, ns(DAY)), S, START).unwrap_err();
    for n in 1..100 {
        let at = START + n * 15 * MINUTE;
        // Neither time nor a reading ends it, nor a lie.
        read(&mut clock, truth(at), at);
        let lie = says(&mut clock, off(at, ns(DAY)), S, at);
        assert_eq!(lie, Err(NotAgreed::PersonDiffers));
        assert!(clock.now(at).is_err() && !clock.raise_floor(at));
    }
    let at = START + 100 * 15 * MINUTE;
    let got = says(&mut clock, truth(at), S, at).unwrap();
    assert_eq!((got.number, got.moved), (2, None));
    assert_eq!(clock.now(at).unwrap().time, truth(at));
    // The person's word stands for the whole run.
    let lie = says(&mut clock, off(at, ns(DAY)), S, at);
    assert_eq!(lie, Err(NotAgreed::PersonDiffers));
    // Whoever says what the realm said has put a slip right, and whoever
    // says something else insists.
    for (away, insists) in [(0, false), (ns(DAY), true)] {
        let mut clock = clock.clone();
        let person = off(at, ns(DAY) + away);
        clock.confirm(person, at, true, at).unwrap();
        assert_eq!((clock.hops(), clock.now(at).is_ok()), (0, true));
        says(&mut clock, off(at, 9 * ns(DAY)), S, at).unwrap_err();
        assert_eq!(clock.now(at).is_ok(), insists, "{away}");
    }
}

/// Row 7: they share a moment, and the narrower stays.
#[test]
fn an_answer_that_agrees_leaves_the_narrower() {
    for by in ALL {
        for (away, half, narrower) in [
            (0, 0, true),
            (0, S - 1, true),
            (0, S, false),
            (0, S + 1, false),
            (S, 0, true),
            (2 * S - 1, S - 1, true),
            (2 * S, S, false),
            (61 * S, MINUTE, false),
        ] {
            for sign in [1, -1] {
                let mut clock = dated(by);
                let before = (clock.status(START), clock.clock(START), clock.record());
                let time = off(START, sign * ns(away));
                let got = says(&mut clock, time, half, START);
                let what = format!("{by:?}: {away} away, {half}");
                let number = before.1.confirmed;
                let want = Agreed {
                    number,
                    moved: None,
                };
                assert_eq!(got, Ok(want), "{what}");
                let (now, was) = (guess(&clock, START), before.0.guess.unwrap());
                if narrower {
                    let floor = clock.status(START).floor.as_nanos();
                    let earliest = (time.as_nanos() - ns(half)).max(floor);
                    let latest = time.as_nanos() + ns(half);
                    assert_eq!(now.time.as_nanos(), (earliest + latest).div_euclid(2));
                    assert!(now.uncertainty <= half, "{what}");
                } else {
                    assert_eq!(now, was, "{what}");
                }
                // Nothing else, but who vouched.
                assert_eq!(clock.status(START).floor, before.0.floor);
                let shown = clock.clock(START);
                let by_whom = if by == By::Realm {
                    Voucher::Realm
                } else {
                    Voucher::RealmAgreed
                };
                assert_eq!((shown.hops, shown.voucher), (1, Some(by_whom)));
                assert_eq!(shown.by_person, before.1.by_person);
                assert_eq!((shown.trusted, shown.problem), (before.1.trusted, None));
                assert_eq!(clock.record().trust, before.2.trust, "{what}");
            }
        }
    }
}

/// Rows 8 and 9: they share no moment.
#[test]
fn an_answer_that_shares_no_moment_wins_within_the_limits() {
    for by in [By::Record, By::Servers, By::Realm] {
        for half in [0, S, MINUTE] {
            // The first nanosecond that they don't share, and further.
            let next = ns(S + half) + 1;
            for away in [next, next + ns(MINUTE), ns(DAY), -next] {
                let mut clock = dated(by);
                let floor = clock.status(START).floor.as_nanos();
                let number = clock.confirmed() + 1;
                let time = off(START, away);
                let what = format!("{by:?}, {half}: {away}");
                if time.as_nanos() + ns(half) < floor {
                    continue;
                }
                let got = says(&mut clock, time, half, START);
                let moved = Some(guess(&clock, START).time.as_nanos() - truth(START).as_nanos());
                assert_eq!(got, Ok(Agreed { number, moved }), "{what}");
                assert_eq!((clock.hops(), problem(&clock)), (1, None));
                assert_eq!(clock.record().trust, None, "the old offset");
            }
        }
        // Above the limit a dispute, and below the floor none, however far.
        let clock = dated(by);
        let floor = clock.status(START).floor.as_nanos();
        let far = floor + ns(FAR_AHEAD);
        // The estimate begins a second before the true time.
        let earliest = truth(START).as_nanos() - ns(S);
        for (time, want, disputed) in [
            (far, None, false),
            (far + 1, Some(NotAgreed::FarAhead(date(floor))), true),
            (
                floor.min(earliest) - 1,
                Some(NotAgreed::BeforeFloor(date(floor))),
                false,
            ),
            (
                earliest - ns(MINUTE),
                Some(NotAgreed::BeforeFloor(date(floor))),
                false,
            ),
            (
                earliest - ns(MINUTE) - 1,
                Some(NotAgreed::BeforeFloor(date(floor))),
                false,
            ),
        ] {
            let mut clock = clock.clone();
            let before = all(&clock, START);
            let got = says(&mut clock, date(time), 0, START);
            assert_eq!(got.err(), want, "{by:?}: {}", time - floor);
            if disputed {
                assert_eq!(clock.now(START), Err(State::UNSYNCHRONIZED));
                assert_eq!(problem(&clock), Some(Problem::REALM_DIFFERS));
                assert_eq!(clock.record(), before.2, "the disk keeps it");
                assert_eq!(clock.status(START).floor, date(floor));
            } else if want.is_some() {
                assert_eq!(all(&clock, START), before);
            }
        }
    }
}

/// Row 9 on a node whose person insists: what the realm walked to since is
/// held against the limits, and nothing is in dispute.
#[test]
fn one_who_insists_is_never_in_dispute() {
    let mut clock = dated(By::Insisting);
    // Steps up, each of which agrees and is a little narrower.
    for n in 0..28 {
        let half = 900 * MS - n * MS;
        let last = guess(&clock, START);
        let next = last.time.as_nanos() + ns(last.uncertainty + half);
        let got = says(&mut clock, date(next), half, START).unwrap();
        assert_eq!(got.moved, None);
    }
    let up = guess(&clock, START).time.as_nanos() - truth(START).as_nanos();
    assert!((ns(49 * S)..ns(51 * S)).contains(&up), "{up}");
    clock.raise_floor(START);
    // A minute from the person's word, and further from the estimate.
    let down = says(&mut clock, off(START, -ns(50 * S)), 0, START);
    assert!(matches!(down, Err(NotAgreed::BeforeFloor(_))), "{down:?}");
    assert!(clock.now(START).is_ok());
}

/// The hardware clock is trusted by the realm's time only if that is sure to
/// `LARGEST_TAKEN`, moved to now, and never by what the floor cuts off it.
#[test]
fn only_a_sure_answer_vouches_for_the_hardware_clock() {
    // It is ten minutes old, which widens it by 60 ms.
    let (at, drift) = (START - 600 * S, 60 * MS);
    let most = LARGEST_TAKEN - drift;
    for (half, sure) in [(0, true), (most, true), (most + 1, false), (MINUTE, false)] {
        let says = |clock: &mut Clock, by: i128| {
            read(clock, truth(at), at);
            read(clock, truth(START - S), START - S);
            clock.realm_says(off(at, by), half, at, START)
        };
        // Row 3.
        let (mut clock, _) = ready();
        says(&mut clock, 0).unwrap();
        assert_eq!(clock.clock(START).trusted, sure, "{half}");
        // The floor cuts it down to little, and that doesn't count.
        let mut clock = found(truth(START).seconds(), None, 0);
        says(&mut clock, 0).unwrap();
        assert_eq!(clock.clock(START).trusted, sure, "{half}");
        assert_eq!(clock.record().trust, None, "not proven yet");
        // Row 7, without a trust.
        let mut clock = dated(By::Realm);
        let number = clock.confirmed();
        assert_eq!(says(&mut clock, 0).unwrap().number, number);
        assert_eq!(clock.clock(START).trusted, sure, "{half}");
        // Row 8.
        let mut clock = dated(By::Realm);
        assert!(says(&mut clock, ns(DAY)).unwrap().moved.is_some());
        assert_eq!(clock.clock(START).trusted, sure, "{half}");
        // The next reading proves it, and then it is written.
        let mut clock = dated(By::Realm);
        says(&mut clock, 0).unwrap();
        let next = START + 9 * S;
        read(&mut clock, truth(next), next);
        assert_eq!(clock.record().trust.is_some(), sure);
        assert_eq!(problem(&clock), None);
        let state = if sure {
            State::SYNCHRONIZED
        } else {
            State::HOLDOVER
        };
        assert_eq!(clock.state(next), state);
    }
    // Without a reading in the last 35 s there is nothing to trust.
    let (mut clock, _) = ready();
    read(&mut clock, truth(START - 36 * S), START - 36 * S);
    says(&mut clock, truth(START), 0, START).unwrap();
    assert!(!clock.clock(START).trusted);
    // One that a new trust in row 7 doesn't fit has jumped, as after any
    // confirmation, and the next answer ends that.
    let mut clock = dated(By::Realm);
    read(&mut clock, truth(START), START);
    says(&mut clock, truth(START), 0, START).unwrap();
    let next = START + 10 * S;
    read(&mut clock, off(next, ns(DAY)), next);
    assert!(clock.now(next).is_err() && !clock.clock(next).trusted);
    says(&mut clock, truth(next), 0, next).unwrap();
    assert_eq!(clock.now(next).unwrap().time, truth(next));
}

/// Row 3: the old trust stays if there was no reading, and goes if one was
/// refused. Row 7 leaves it alone.
#[test]
fn an_old_trust_that_nothing_speaks_against_stays() {
    let record = |hops| found(BUILD, Some(TRUST), hops);
    let mut clock = record(0);
    says(&mut clock, truth(START), S, START).unwrap();
    assert_eq!(clock.record().trust, Some(TRUST));
    let next = START + 10 * S;
    read(&mut clock, truth(next), next);
    assert_eq!(clock.state(next), State::SYNCHRONIZED);
    // It is far ahead of the floor, and so is the realm's time.
    for half in [S, MINUTE] {
        let mut clock = record(0);
        let late = off(START, ns(401 * DAY));
        read(&mut clock, late, START);
        assert_eq!(problem(&clock), Some(Problem::FAR_AHEAD));
        assert!(clock.now(START).is_err());
        says(&mut clock, late, half, START).unwrap();
        assert_eq!(clock.record().trust, None);
        assert_eq!(clock.clock(START).trusted, half == S, "a new one");
    }
    // An answer every 15 minutes, some wide and some not.
    let mut clock = record(1);
    read(&mut clock, truth(START), START);
    let kept = clock.record();
    for n in 1..=8 {
        let at = START + n * 15 * MINUTE;
        read(&mut clock, truth(at), at);
        says(&mut clock, truth(at), n * 200 * MS, at).unwrap();
        assert_eq!(clock.record(), kept, "nothing to write");
    }
}

/// It was off, its image and its floor are old, and nobody is there to
/// confirm a time.
#[test]
fn a_node_that_was_off_for_years_gets_its_date_from_the_realm() {
    for away in [ns(401 * DAY), 5 * YEAR] {
        for has_clock in [false, true] {
            let mut clock = found(BUILD, Some(TRUST), 1);
            let now = |at: u64| after_build(away + ns(at) - ns(START));
            if has_clock {
                read(&mut clock, now(START), START);
                assert_eq!(problem(&clock), Some(Problem::FAR_AHEAD));
            }
            assert_eq!(clock.state(START), State::UNSET);
            let servers = clock.agreed(now(START), 0, START, START);
            assert_eq!(servers, Err(NotAgreed::FarAhead(build())));
            assert_eq!(clock.state(START), State::UNSET);
            // Its clock could still be read, and then its driver is dead.
            let at = if has_clock {
                START
            } else {
                let got = says(&mut clock, now(START), S, START);
                assert_eq!(got, Err(NotAgreed::FarAhead(build())));
                START + FIRST_READING
            };
            let got = says(&mut clock, now(at), S, at).unwrap();
            assert_eq!((got.number, got.moved), (1, None));
            assert_eq!(clock.now(at).unwrap().time, now(at));
            assert_eq!(clock.status(at).floor, now(at - S));
            if has_clock {
                let next = START + 10 * S;
                read(&mut clock, now(next), next);
                assert_eq!(clock.state(next), State::SYNCHRONIZED);
                assert!(clock.record().trust.is_some());
            }
            // From now on it has a date, and the limit counts.
            let far = after_build(away + ns(FAR_AHEAD + DAY));
            let got = says(&mut clock, far, S, at);
            assert!(matches!(got, Err(NotAgreed::FarAhead(_))));
            assert!(clock.now(at).is_err());
        }
    }
}

/// Who vouched last says what `hops` is.
#[test]
fn a_person_and_servers_take_the_hops_back() {
    let mut clock = dated(By::Realm);
    assert_eq!(clock.record().hops, 1);
    clock.confirm(truth(START), START, false, START).unwrap();
    assert_eq!((clock.hops(), clock.record().hops), (0, 0));
    says(&mut clock, truth(START), S, START).unwrap();
    assert_eq!((clock.hops(), clock.record().hops), (1, 1));
    clock.agreed(truth(START), S, START, START).unwrap();
    assert_eq!((clock.hops(), clock.record().hops), (0, 0));
    // A refusal changes nothing.
    says(&mut clock, off(START, -YEAR / 3), S, START).unwrap_err();
    assert_eq!(clock.hops(), 0);
    says(&mut clock, truth(START), S, START).unwrap();
    clock
        .agreed(off(START, -YEAR), S, START, START)
        .unwrap_err();
    assert_eq!(clock.hops(), 1);
}

/// A trust from the realm raises the floor only once somebody has vouched for
/// a time in this run, and any other does so at once.
#[test]
fn a_stored_trust_from_the_realm_doesnt_raise_the_floor() {
    let begin = |hops| {
        let mut clock = found(BUILD, Some(TRUST), hops);
        read(&mut clock, truth(START), START);
        assert!(clock.now(START).is_ok());
        clock
    };
    let floor = |clock: &Clock| clock.status(START).floor;
    let mut clock = begin(0);
    assert!(clock.may_raise_floor(START) && clock.raise_floor(START));
    assert_eq!(floor(&clock), off(START, -ns(S)));
    let clock = begin(1);
    assert!(!clock.may_raise_floor(START));
    let mut still = clock.clone();
    assert!(!still.raise_floor(START));
    assert_eq!(floor(&still), build());
    // A refusal isn't somebody's word.
    says(&mut still, off(START, -YEAR), S, START).unwrap_err();
    assert!(!still.raise_floor(START));
    type Vouch = fn(&mut Clock);
    let vouch: [Vouch; 4] = [
        // Row 7, and row 8.
        |c| assert!(says(c, truth(START), 2 * S, START).is_ok()),
        |c| assert!(says(c, off(START, ns(DAY)), S, START).is_ok()),
        |c| assert!(c.confirm(truth(START), START, false, START).is_ok()),
        |c| assert!(c.agreed(truth(START), S, START, START).is_ok()),
    ];
    for v in vouch {
        let mut clock = clock.clone();
        v(&mut clock);
        assert!(clock.may_raise_floor(START) && clock.raise_floor(START));
        assert!(floor(&clock) >= off(START, -ns(S)));
    }
    // And without a date nothing does.
    let mut clock = dated(By::Realm);
    assert!(!clock.raise_floor(START + 10 * DAY));
}

/// The disk was late. What the realm said is held against the record as a
/// person's word is.
#[test]
fn a_late_record_after_the_realm_s_time() {
    let floor = |by: i128| off(START, by).seconds();
    let late = |by, hops| Record {
        floor: floor(by),
        trust: Some(TRUST),
        hops,
    };
    let told = || {
        let (mut clock, _) = ready();
        says(&mut clock, truth(START), S, START).unwrap();
        clock
    };
    for hops in [0, 1] {
        for (by, taken) in [
            (-ns(DAY), Taken::Floor),
            (ns(S), Taken::Floor),
            (2 * ns(S), Taken::Overruled),
            (YEAR, Taken::Overruled),
        ] {
            let mut clock = told();
            let at = START + 5 * MINUTE;
            assert_eq!(clock.take_in(&late(by, hops), at), taken, "{by}");
            assert_eq!(clock.record().trust, None, "the record's is dropped");
            assert_eq!(clock.record().hops, 1, "this run's word");
            assert_eq!(clock.now(at).is_ok(), taken == Taken::Floor);
            let got = says(&mut clock, truth(at), S, at);
            if by > ns(5 * MINUTE + S) {
                assert_eq!(got, Err(NotAgreed::BeforeFloor(off(START, by))));
                assert_eq!(clock.state(at), State::UNSET);
            } else {
                // Row 3, or row 7.
                let number = if taken == Taken::Floor { 1 } else { 2 };
                assert_eq!(got.unwrap().number, number, "{by}");
                assert!(clock.now(at).is_ok());
            }
        }
    }
    // The time that the realm made narrower later counts, and not what a
    // person had said long before.
    let (mut clock, _) = ready();
    clock.confirm(truth(START), START, false, START).unwrap();
    let at = START + HOUR;
    says(&mut clock, truth(at), 100 * MS, at).unwrap();
    let hour = late(ns(HOUR), 1);
    assert_eq!(clock.take_in(&hour, at), Taken::Floor);
    let answer = clock.now(at).unwrap();
    assert!(answer.time >= truth(at) && answer.uncertainty <= 100 * MS);
}

#[test]
fn the_widest_sure_answer_leaves_a_record_that_can_be_read() {
    let wide = |at: u64| Reading {
        earliest: truth(at),
        width: S,
        before: at,
        after: at + 500 * MS,
    };
    let (mut clock, _) = ready();
    for at in [START, START + 590 * S] {
        let reading = wide(at);
        clock
            .reading(Source::HARDWARE_CLOCK, &reading, reading.after)
            .unwrap();
    }
    let now = START + 590 * S + 500 * MS + 35 * S;
    let at = now - OLDEST_FROM_REALM;
    let half = LARGEST_TAKEN - 60 * MS;
    clock.realm_says(truth(at), half, at, now).unwrap();
    assert!(clock.clock(now).trusted);
    let reading = wide(now);
    clock
        .reading(Source::HARDWARE_CLOCK, &reading, reading.after)
        .unwrap();
    let record = clock.record();
    let error = u64::from(record.trust.unwrap().error_ms) * MS;
    assert!(
        (2_100 * MS..=LARGEST_OFFSET_ERROR).contains(&error),
        "{error}"
    );
    assert_eq!(
        Record::decode(record.encode().unwrap().octets()),
        Ok(record)
    );
}

/// A node that has a date keeps the limit over its next starts too: the
/// realm's time was too far ahead, and that says nothing against the clock.
#[test]
fn a_restart_doesnt_open_the_limit() {
    let wrong = 3 * YEAR;
    for by in [By::Record, By::Person] {
        let mut clock = dated(by);
        read(&mut clock, truth(START), START);
        clock.confirm(truth(START), START, true, START).unwrap();
        read(&mut clock, truth(START), START);
        if by == By::Record {
            clock = found(truth(START).seconds() - 1, Some(TRUST), 1);
            read(&mut clock, truth(START), START);
        }
        let kept = clock.record();
        assert!(kept.trust.is_some());
        for _ in 0..3 {
            says(&mut clock, off(START, wrong), S, START).unwrap_err();
            assert_eq!(clock.now(START), Err(State::UNSYNCHRONIZED));
            assert_eq!(problem(&clock), Some(Problem::REALM_DIFFERS));
            assert_eq!(clock.record(), kept, "{by:?}");

            let (mut next, _) = ready();
            assert_eq!(next.take_in(&clock.record(), START), Taken::Whole);
            // Before the clock was read, and after.
            let floor = next.status(START).floor;
            let far = Err(NotAgreed::FarAhead(floor));
            assert_eq!(says(&mut next, off(START, wrong), S, START), far);
            assert_eq!((next.state(START), problem(&next)), (State::UNSET, None));
            read(&mut next, truth(START), START);
            assert_eq!(next.now(START).unwrap().time, truth(START));
            assert_eq!(says(&mut next, off(START, wrong), S, START), far);
            assert_eq!(next.status(START).floor, floor);
            // The founding node was put right.
            let mut right = next.clone();
            assert!(says(&mut right, truth(START), S, START).is_ok());
            assert_eq!(right.now(START).unwrap().time, truth(START));
            clock = next;
        }
    }
}

/// Without a date, but with a clock that an earlier run trusted: until that
/// was read, or for `FIRST_READING`, the limit holds.
#[test]
fn a_clock_that_may_still_give_a_date_is_waited_for() {
    let late = ns(401 * DAY);
    let far = Err(NotAgreed::FarAhead(build()));
    let record = |hops| found(BUILD, Some(TRUST), hops);
    let end = START + FIRST_READING;
    for hops in [0, 1] {
        let mut clock = record(hops);
        let before = all(&clock, START);
        for at in [START, end - 1] {
            assert_eq!(says(&mut clock, off(at, late), S, at), far);
        }
        assert_eq!(all(&clock, START), before);
        // Within the limit it is taken at once.
        assert!(says(&mut clock.clone(), truth(START), S, START).is_ok());
        // A clock that is never read doesn't hold the node up for good.
        let mut never = clock.clone();
        assert!(says(&mut never, off(end, late), S, end).is_ok());
        assert_eq!(never.now(end).unwrap().time, off(end, late));
        // One that is refused was off for as long, or lost its time.
        for shown in [off(START, late), after_build(-YEAR)] {
            let mut clock = clock.clone();
            read(&mut clock, shown, START);
            assert!(problem(&clock).is_some());
            assert!(says(&mut clock, off(START, late), S, START).is_ok());
        }
    }
    // Without a trust there is nothing to wait for.
    let mut clock = found(BUILD, None, 1);
    assert!(says(&mut clock, off(START, late), S, START).is_ok());
}

/// An old key of the founding node's, with a time to match its certificate:
/// a good clock goes on, and so does its record.
#[test]
fn a_time_below_the_floor_changes_nothing() {
    for by in ALL {
        for away in [90 * DAY, 2 * MINUTE] {
            let mut clock = dated(by);
            read(&mut clock, truth(START), START);
            let before = all(&clock, START);
            let floor = before.0.floor;
            for half in [0, S, MINUTE] {
                let got = says(&mut clock, off(START, -ns(away)), half, START);
                assert_eq!(got, Err(NotAgreed::BeforeFloor(floor)), "{by:?}");
                assert_eq!(all(&clock, START), before, "{by:?}");
            }
            // The next honest one agrees.
            let got = says(&mut clock, truth(START), S, START).unwrap();
            assert_eq!(got.number, before.1.confirmed);
        }
    }
}

/// The 400 days bound one answer. A series of them goes as far as it likes.
#[test]
fn the_limit_is_for_each_answer() {
    let mut clock = dated(By::Record);
    for n in 1..=3 {
        let got = says(&mut clock, off(START, n * ns(399 * DAY)), S, START);
        assert_eq!(got.unwrap().number, n as u64);
    }
    let honest = says(&mut clock, truth(START), S, START);
    assert!(matches!(honest, Err(NotAgreed::BeforeFloor(_))));
}

/// A wide answer, almost a minute off, and then a sure one that makes the
/// hardware clock trusted: what readings are held against starts there.
#[test]
fn a_trust_from_an_answer_that_agrees_has_an_anchor() {
    for sign in [1, -1] {
        let (mut clock, _) = ready();
        let first = off(START, sign * ns(59_500 * MS));
        says(&mut clock, first, MINUTE, START).unwrap();
        let at = START + MINUTE;
        read(&mut clock, truth(at), at);
        let got = says(&mut clock, truth(at), S, at).unwrap();
        assert_eq!((got.number, got.moved), (1, None), "it agrees");
        assert!(clock.clock(at).trusted);
        let next = at + 10 * S;
        read(&mut clock, truth(next), next);
        assert_eq!(
            (clock.state(next), problem(&clock)),
            (State::SYNCHRONIZED, None)
        );
        assert!(clock.record().trust.is_some());
    }
}

/// The same with a clock that an earlier run trusted, and that wasn't read
/// yet in this one: a surer answer moves the anchor of a wide one. Otherwise a
/// wrong old offset would still win over the sure answer, and a right one
/// would seem to have jumped.
#[test]
fn a_surer_answer_moves_the_anchor_until_the_clock_is_read() {
    for sign in [1, -1] {
        for (first, offset, right) in [(59_500, 0, true), (30_000, 86_000, false)] {
            let trust = Trust {
                offset_ms: sign * offset,
                ..TRUST
            };
            let mut clock = found(BUILD, Some(trust), 1);
            let wide = i128::from(sign * first * MS as i64);
            says(&mut clock, off(START, wide), MINUTE, START).unwrap();
            let at = START + MINUTE;
            let got = says(&mut clock, truth(at), S, at).unwrap();
            assert_eq!((got.number, got.moved), (1, None), "it agrees");
            let next = at + 10 * S;
            read(&mut clock, truth(next), next);
            if right {
                assert_eq!(clock.state(next), State::SYNCHRONIZED);
                // From the first reading on, no answer that agrees moves it.
                let held = guess(&clock, next);
                let further = |by: u64| off(next, i128::from(sign) * ns(by));
                says(&mut clock, further(S), 100 * MS, next).unwrap();
                assert_ne!(guess(&clock, next), held);
                read(&mut clock, further(MINUTE), next);
                assert_eq!(problem(&clock), Some(Problem::JUMPED));
                continue;
            }
            assert_eq!(clock.now(next), Err(State::UNSYNCHRONIZED));
            // The realm's next answer ends that, and the old offset goes.
            says(&mut clock, truth(next), S, next).unwrap();
            assert_eq!(clock.now(next).unwrap().time, truth(next));
        }
    }
}

/// D 36: a reading that came before the record was held against no offset,
/// so it says nothing against the one in the record.
#[test]
fn a_reading_from_before_the_record_leaves_the_old_trust() {
    let (mut clock, _) = ready();
    read(&mut clock, truth(START - S), START - S);
    let record = Record {
        floor: BUILD,
        trust: Some(TRUST),
        hops: 1,
    };
    assert_eq!(clock.take_in(&record, START), Taken::Whole);
    // Not sure enough to vouch for the clock anew.
    says(&mut clock, truth(START), 10 * S, START).unwrap();
    assert_eq!(clock.record().trust, Some(TRUST));
    let next = START + 10 * S;
    read(&mut clock, truth(next), next);
    assert_eq!(clock.state(next), State::SYNCHRONIZED);
}

/// What a person is held against is what the realm said last in a dispute,
/// also if that was outside the limits.
#[test]
fn a_person_is_held_against_the_realm_s_last_word() {
    let (first, last) = (3 * YEAR, 4 * YEAR);
    for (says_too, insists) in [(first, true), (last, false)] {
        let mut clock = dated(By::Record);
        for wrong in [first, last] {
            let got = says(&mut clock, off(START, wrong), S, START);
            assert!(matches!(got, Err(NotAgreed::FarAhead(_))));
        }
        let person = off(START, says_too);
        clock.confirm(person, START, true, START).unwrap();
        // One who only repeated the realm's word can be brought into dispute
        // again.
        let got = says(&mut clock, off(START, 5 * YEAR), S, START);
        assert_eq!(got, Err(NotAgreed::PersonDiffers));
        assert_eq!(clock.now(START).is_ok(), insists, "{says_too}");
    }
}

/// It was off for longer than the limit, and its hardware clock stood still
/// meanwhile or was set back. That gives a date, and the node can't tell its
/// own from a founding node's that is years ahead. **So only a person ends
/// it,** and no restart does (ADR 0088, "Still open").
#[test]
fn a_clock_that_stood_still_for_over_the_limit_needs_a_person() {
    let mut clock = found(BUILD, Some(TRUST), 1);
    read(&mut clock, after_build(ns(HOUR)), START);
    assert_eq!(clock.state(START), State::SYNCHRONIZED);
    let now = |at: u64| after_build(ns(401 * DAY) + ns(at - START));
    let own = |at: u64| after_build(ns(HOUR) + ns(at - START));
    for n in 0..1_000 {
        let at = START + n * 15 * MINUTE;
        if n % 100 == 99 {
            let record = clock.record();
            clock = ready().0;
            clock.take_in(&record, at);
        }
        read(&mut clock, own(at), at);
        let got = says(&mut clock, now(at), S, at);
        assert_eq!(got, Err(NotAgreed::FarAhead(build())), "{n}");
        assert_eq!(clock.now(at), Err(State::UNSYNCHRONIZED));
    }
    let at = START + 1_000 * 15 * MINUTE;
    read(&mut clock, own(at), at);
    clock.confirm(now(at), at, false, at).unwrap();
    assert!(says(&mut clock, now(at), S, at).is_ok());
    assert_eq!(clock.now(at).unwrap().time, now(at));
}
