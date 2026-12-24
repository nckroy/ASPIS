// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time that public servers agree on, one case at a time (ADR 0088, rule
//! 11): each row of `Clock::agreed`'s table on both sides of each limit, a
//! date that is a year wrong, the numbers, and what is on the disk. The
//! seeded runs are agreed_random.rs's.

mod common;

use aspis_interfaces::aspis::time::{
    control::v1::types::{NetworkState, Problem, StoreState},
    v1::types::State,
};
use aspis_time::{
    Date,
    clock::{
        Agreed, BadState, Clock, DIFFERS, FAR_AHEAD, LARGEST_OFFSET_ERROR, NotAgreed,
        OLDEST_AGREED, Reading, Source, Taken, WIDEST_AGREED,
    },
    keeper::{Failure, LAST_DELAY},
    record::{Record, Trust},
};
use common::{
    BUILD, DAY, HOUR, MINUTE, MS, Rng, S, World,
    bench::{Bench, Disk, Mode},
    build, date, ready, ready_from,
};

const CLOCK: Source = Source::HARDWARE_CLOCK;
/// The moment at which most tests begin.
const START: u64 = 1_000 * S;
/// The true time then, from the build date: far enough above the floor for
/// a time below it that differs.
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
    clock.reading(CLOCK, &reading, at).unwrap();
}

/// Five honest servers, which know the time exactly.
fn honest(clock: &mut Clock, at: u64) -> Result<Agreed, NotAgreed> {
    clock.agreed(truth(at), 0, at, at)
}

/// A clock whose date is this far from the true time, by the word of each of
/// those who can give one, with a floor that is right below the date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    Person,
    /// A person who confirmed it again in a dispute.
    Insisting,
    Record,
    Servers,
}

const ALL: [By; 4] = [By::Person, By::Insisting, By::Record, By::Servers];

fn dated(by: By, wrong: i128) -> Clock {
    let (mut clock, _) = ready();
    match by {
        By::Person | By::Insisting => {
            let go_back = true;
            clock
                .confirm(off(START, wrong), START, go_back, START)
                .unwrap();
            if by == By::Insisting {
                let far = off(START, wrong + ns(DAY));
                assert_eq!(
                    clock.agreed(far, 0, START, START),
                    Err(NotAgreed::PersonDiffers)
                );
                clock
                    .confirm(off(START, wrong), START, go_back, START)
                    .unwrap();
            }
        }
        By::Record => {
            let record = Record {
                floor: off(START, wrong).seconds() - 1,
                trust: Some(Trust {
                    offset_ms: 0,
                    error_ms: 1_000,
                }),
                hops: 0,
            };
            assert_eq!(clock.take_in(&record, START), Taken::Whole);
            read(&mut clock, off(START, wrong), START);
        }
        By::Servers => {
            clock
                .agreed(off(START, wrong), WIDEST_AGREED, START, START)
                .unwrap();
        }
    }
    assert!(clock.now(START).is_ok(), "{by:?}");
    clock
}

fn problem(clock: &Clock) -> Option<Problem> {
    clock.clock(START).problem
}

fn network(clock: &Clock) -> NetworkState {
    clock.clock(START).network
}

/// The date is the true one, give or take its own uncertainty.
fn right(clock: &Clock, at: u64) -> bool {
    clock.now(at).is_ok_and(|a| {
        (a.time.as_nanos() - truth(at).as_nanos()).abs() <= ns(a.uncertainty) + ns(MS)
    })
}

#[test]
fn the_limits_are_the_plan_s() {
    assert_eq!((WIDEST_AGREED, OLDEST_AGREED), (S, 10 * MINUTE));
    assert_eq!((DIFFERS, FAR_AHEAD), (MINUTE, 400 * DAY));
}

#[test]
fn an_agreement_is_checked() {
    let ask =
        |clock: &mut Clock, uncertainty, at, now| clock.agreed(truth(at), uncertainty, at, now);
    // The first try at the record isn't over.
    let mut clock = Clock::new(build());
    assert_eq!(ask(&mut clock, 0, 5, 5), Err(NotAgreed::Loading));
    assert_eq!(network(&clock), NetworkState::ABSENT, "it isn't a refusal");
    let now = START + HOUR;
    for (uncertainty, ago, want) in [
        (0, 0, None),
        (S, 0, None),
        (S + 1, 0, Some(NotAgreed::TooWide)),
        (u64::MAX, 0, Some(NotAgreed::TooWide)),
        (S, 600 * S, None),
        (S, 600 * S + 1, Some(NotAgreed::BadMoment)),
    ] {
        let (mut clock, _) = ready();
        let got = ask(&mut clock, uncertainty, now - ago, now);
        assert_eq!(got.err(), want, "{uncertainty}, {ago} ago");
        assert_eq!(clock.now(now).is_ok(), want.is_none());
        let told = if want.is_none() {
            NetworkState::AGREED
        } else {
            NetworkState::ABSENT
        };
        assert_eq!(network(&clock), told);
    }
    let (mut clock, _) = ready();
    assert_eq!(ask(&mut clock, 0, now + 1, now), Err(NotAgreed::BadMoment));
    // The machine stood still for an hour since the servers were asked.
    let (mut clock, _) = ready();
    read(&mut clock, truth(START), START);
    let tear = START + 10 * S;
    read(&mut clock, off(tear, ns(HOUR)), tear);
    assert_eq!(
        ask(&mut clock, 0, tear - 1, tear),
        Err(NotAgreed::ClockMoved)
    );
    assert!(ask(&mut clock, 0, tear, tear).is_ok());
}

/// Row 1 and 2: without a date, from the floor to 400 days above it.
#[test]
fn a_node_without_a_date_takes_one_within_the_limits() {
    let floor = build();
    for (time, uncertainty, want) in [
        (0, 0, Ok(())),
        (-ns(S), S, Ok(())),
        (-1, 0, Err(NotAgreed::BeforeFloor(floor))),
        (-ns(S) - 1, S, Err(NotAgreed::BeforeFloor(floor))),
        (-YEAR, S, Err(NotAgreed::BeforeFloor(floor))),
        (ns(FAR_AHEAD), 0, Ok(())),
        (ns(FAR_AHEAD - S), S, Ok(())),
        (ns(FAR_AHEAD) + 1, 0, Err(NotAgreed::FarAhead(floor))),
        (ns(FAR_AHEAD - S) + 1, S, Err(NotAgreed::FarAhead(floor))),
        (10 * YEAR, S, Err(NotAgreed::FarAhead(floor))),
    ] {
        let (mut clock, _) = ready();
        let got = clock.agreed(after_build(time), uncertainty, START, START);
        assert_eq!(got.map(|_| ()), want, "{time}");
        if let Ok(agreed) = got {
            assert_eq!((agreed.number, agreed.moved), (1, None));
            let answer = clock.now(START).unwrap();
            assert!(answer.time >= clock.status(START).floor);
            assert!(answer.uncertainty <= uncertainty);
            assert_eq!(clock.state(START), State::HOLDOVER);
        } else {
            // Nothing to differ from, so there is no dispute.
            assert_eq!(clock.state(START), State::UNSET);
            assert_eq!(problem(&clock), None);
            assert_eq!(clock.confirmed(), 0);
            assert_eq!(network(&clock), NetworkState::REFUSED);
        }
    }
}

/// Row 3 and 4: what lies between the two is a minute at most.
#[test]
fn a_time_that_does_not_differ_is_taken_unless_it_is_below_the_floor() {
    // Everybody's estimate is a second to each side at most, and the
    // record's just as wide.
    for by in ALL {
        for (away, uncertainty) in [(0, 0), (61 * S, 0), (62 * S, S), (30 * S, S)] {
            let ahead = ns(away);
            let mut clock = dated(by, 0);
            let before = clock.clock(START);
            let got = clock.agreed(off(START, ahead), uncertainty, START, START);
            let number = before.confirmed + 1;
            assert_eq!(
                got,
                Ok(Agreed {
                    number,
                    moved: None
                }),
                "{by:?}, {away} ahead"
            );
            let guess = clock.now(START).unwrap();
            assert_eq!(guess.time, off(START, ahead));
            assert_eq!(clock.clock(START).by_person, before.by_person);
            assert_eq!(network(&clock), NetworkState::AGREED);
            // A person set the floor a second below their time, and the
            // record's is there too. This much below it, nothing changes.
            if away <= 2 * S {
                continue;
            }
            let mut clock = dated(by, 0);
            let before = (clock.status(START), clock.record());
            let floor = before.0.floor;
            let got = clock.agreed(off(START, -ahead), uncertainty, START, START);
            assert_eq!(got, Err(NotAgreed::BeforeFloor(floor)), "{by:?}");
            assert_eq!((clock.status(START), clock.record()), before);
            assert_eq!(problem(&clock), None, "it is no dispute");
            assert_eq!(network(&clock), NetworkState::REFUSED);
        }
    }
}

/// The rows below, a nanosecond past the minute and years past it.
#[test]
fn a_time_that_differs_goes_by_whose_word_it_is() {
    for by in ALL {
        for past in [1, ns(HOUR), YEAR, 3 * YEAR] {
            for up in [true, false] {
                let mut clock = dated(by, 0);
                let floor = clock.status(START).floor;
                let guess = clock.now(START).unwrap();
                let half = ns(guess.uncertainty);
                // Every estimate is even: as far to each side of its middle.
                let away = half + ns(MINUTE) + past;
                let time = date(guess.time.as_nanos() + if up { away } else { -away });
                let what = format!("{by:?}, {past} past, up {up}");
                let before = (clock.status(START), clock.record(), clock.clock(START));
                let got = clock.agreed(time, 0, START, START);
                let limit = if !up {
                    Some(NotAgreed::BeforeFloor(floor))
                } else if time.as_nanos() > floor.as_nanos() + ns(FAR_AHEAD) {
                    Some(NotAgreed::FarAhead(floor))
                } else {
                    None
                };
                if by == By::Insisting {
                    assert_eq!(got, Err(NotAgreed::PersonDiffers), "{what}");
                    assert_eq!(clock.status(START), before.0, "{what}");
                    assert_eq!(clock.record(), before.1);
                    assert_eq!(problem(&clock), None);
                    assert_eq!(network(&clock), NetworkState::REFUSED);
                    continue;
                }
                let want = limit.or((by == By::Person).then_some(NotAgreed::PersonDiffers));
                assert_eq!(got.err(), want, "{what}");
                if want.is_none() {
                    assert_eq!(clock.now(START).unwrap().time, time, "{what}");
                    assert_eq!(got.unwrap().moved, Some(away));
                    continue;
                }
                assert_eq!(clock.now(START), Err(State::UNSYNCHRONIZED), "{what}");
                assert_eq!(problem(&clock), Some(Problem::NETWORK_DIFFERS));
                assert_eq!(network(&clock), NetworkState::REFUSED);
                assert_eq!(clock.next_change(START), None);
                assert_eq!(clock.record().trust, None, "the disk forgets the offset");
                assert_eq!(clock.status(START).floor, floor);
                assert_eq!(clock.confirmed(), before.2.confirmed);
                // Neither readings nor time end it.
                let later = START + 10 * S;
                read(&mut clock, truth(later), later);
                assert!(clock.now(later).is_err());
                assert!(!clock.raise_floor(later));
                assert_eq!(problem(&clock), Some(Problem::NETWORK_DIFFERS));
            }
        }
    }
}

#[test]
fn a_dispute_ends_in_three_ways() {
    let disputed = || {
        let mut clock = dated(By::Person, YEAR);
        assert!(honest(&mut clock, START).is_err());
        assert!(clock.now(START).is_err());
        clock
    };
    // Honest servers never end it by themselves here: the floor is too high.
    let mut clock = disputed();
    for n in 1..100 {
        assert!(honest(&mut clock, START + n * HOUR).is_err());
        assert!(clock.now(START + n * HOUR).is_err());
    }
    // A person who slipped puts it right, and the servers agree with them.
    let mut clock = disputed();
    assert!(clock.confirm(truth(START), START, false, START).is_err());
    assert_eq!(problem(&clock), Some(Problem::NETWORK_DIFFERS));
    clock.confirm(truth(START), START, true, START).unwrap();
    assert_eq!((problem(&clock), right(&clock, START)), (None, true));
    assert_eq!(honest(&mut clock, START).unwrap().moved, None);
    // One who insists is left alone, and their word is a record's after the
    // next start.
    let mut clock = disputed();
    clock
        .confirm(off(START, YEAR), START, false, START)
        .unwrap();
    assert_eq!(honest(&mut clock, START), Err(NotAgreed::PersonDiffers));
    assert!(clock.now(START).is_ok());
    // That holds even once the servers agreed with them.
    assert!(clock.agreed(off(START, YEAR), 0, START, START).is_ok());
    assert_eq!(honest(&mut clock, START), Err(NotAgreed::PersonDiffers));
    assert!(clock.now(START).is_ok());
    // Servers whose time doesn't differ after all.
    let mut clock = disputed();
    assert!(clock.agreed(off(START, YEAR), 0, START, START).is_ok());
    assert_eq!((problem(&clock), clock.now(START).is_ok()), (None, true));
}

/// A date that is a year wrong, and five honest servers: they win, or `now`
/// refuses.
#[test]
fn honest_servers_leave_no_badly_wrong_date() {
    for by in [By::Person, By::Record, By::Servers] {
        for wrong in [YEAR, -YEAR] {
            let what = format!("{by:?}, {wrong} wrong");
            // The build date is far below, so a year behind is above it.
            let mut clock = old(by, wrong);
            let got = honest(&mut clock, START);
            // A date a year ahead took the floor with it, and one a year
            // behind left it below.
            let taken = wrong < 0 && by != By::Person;
            assert_eq!(got.is_ok(), taken, "{what}: {got:?}");
            assert_eq!(right(&clock, START), taken, "{what}");
            assert_eq!(clock.now(START).is_ok(), taken, "{what}");
        }
    }
}

/// As [`dated`], on an image that is two years old.
fn old(by: By, wrong: i128) -> Clock {
    let (mut clock, _) = ready_from(date(truth(START).as_nanos() - 2 * YEAR));
    let time = off(START, wrong);
    match by {
        By::Person | By::Insisting => {
            clock.confirm(time, START, false, START).unwrap();
        }
        By::Record => {
            let record = Record {
                floor: time.seconds() - 1,
                trust: Some(Trust {
                    offset_ms: 0,
                    error_ms: 1_000,
                }),
                hops: 0,
            };
            clock.take_in(&record, START);
            read(&mut clock, time, START);
        }
        By::Servers => {
            // Nobody else's word: a stored floor near it lets it in.
            let record = Record {
                floor: time.seconds() - 1,
                trust: None,
                hops: 0,
            };
            clock.take_in(&record, START);
            clock.agreed(time, 0, START, START).unwrap();
        }
    }
    assert!(clock.now(START).is_ok());
    clock
}

/// Servers that agree with a person once don't take their place: a lie of
/// days is still held against what the person said.
#[test]
fn a_person_s_word_outlives_an_agreement() {
    for days in [1, 300] {
        for rounds in [0, 1, 5] {
            let mut clock = dated(By::Person, 0);
            for n in 1..=rounds {
                let at = START + n * 6 * HOUR;
                assert_eq!(honest(&mut clock, at).unwrap().moved, None);
            }
            let at = START + (rounds + 1) * 6 * HOUR;
            let before = clock.status(at).floor;
            let lie = clock.agreed(off(at, days * ns(DAY)), 0, at, at);
            assert_eq!(lie, Err(NotAgreed::PersonDiffers), "after {rounds}");
            assert_eq!(clock.now(at), Err(State::UNSYNCHRONIZED));
            assert_eq!(clock.clock(at).problem, Some(Problem::NETWORK_DIFFERS));
            assert_eq!(clock.status(at).floor, before);
            // Honest ones settle it.
            honest(&mut clock, at).unwrap();
            assert!(right(&clock, at));
        }
    }
}

/// Servers can't walk away from a person's time in steps that are each too
/// small to differ.
#[test]
fn servers_dont_creep_away_from_a_person() {
    let round = 6 * HOUR;
    for by in [By::Person, By::Insisting] {
        for sign in [1, -1] {
            let mut clock = dated(by, 0);
            let mut refused = 0;
            for n in 1..=120u64 {
                let at = START + n * round;
                // From where they were, and never below the floor's reach.
                let guess = clock.status(at).guess.unwrap().time.as_nanos();
                let next = date(guess + sign * ns(MINUTE));
                let got = clock.agreed(next, 0, at, at);
                refused += u64::from(got == Err(NotAgreed::PersonDiffers));
                // A minute from what the person said, their second, and the
                // drift of the count since.
                let most = ns(MINUTE + S + (n * round).div_ceil(10_000));
                let guess = clock.status(at).guess.unwrap().time.as_nanos();
                let away = (guess - truth(at).as_nanos()).abs();
                assert!(away <= most, "{by:?}: {away} away after {n}");
            }
            assert!(sign < 0 || refused > 0, "{by:?}");
        }
    }
    // Where the last word is the servers' own, each step is taken.
    let mut clock = dated(By::Servers, 0);
    for n in 1..=120 {
        let next = off(START, n * ns(MINUTE));
        assert_eq!(clock.agreed(next, 0, START, START).unwrap().moved, None);
    }
}

/// Servers that move the date by less than a minute make an honest hardware
/// clock look as if it had jumped. That doesn't end the person's word.
#[test]
fn an_honest_clock_doesnt_contradict_a_person() {
    let (mut clock, _) = ready();
    read(&mut clock, truth(START), START);
    clock.confirm(truth(START), START, false, START).unwrap();
    let at = START + S;
    read(&mut clock, truth(at), at);
    assert!(clock.record().trust.is_some());
    // Without a reading at hand, the clock keeps its offset.
    let at = at + HOUR;
    clock.agreed(off(at, ns(61 * S)), 0, at, at).unwrap();
    let at = at + 10 * S;
    read(&mut clock, truth(at), at);
    assert_eq!(problem(&clock), Some(Problem::JUMPED));
    let lie = clock.agreed(off(at, ns(300 * DAY)), 0, at, at);
    assert_eq!(lie, Err(NotAgreed::PersonDiffers));
    assert!(clock.now(at).is_err());
    // One that is far from it does.
    let at = at + 10 * S;
    let paused = off(at, ns(DAY));
    read(&mut clock, paused, at);
    assert_eq!(clock.agreed(paused, 0, at, at).unwrap().number, 3);
}

/// A person who slipped and then says what the servers said hasn't insisted.
/// So a later pause doesn't leave a wrong date in silence.
#[test]
fn a_corrected_slip_is_no_insisting() {
    let later = START + 6 * HOUR;
    let pause = ns(2 * DAY);
    for slip in [YEAR, -YEAR] {
        let (mut clock, _) = ready_from(date(truth(START).as_nanos() - 2 * YEAR));
        clock.confirm(off(START, slip), START, true, START).unwrap();
        assert!(honest(&mut clock, START).is_err());
        // They are asked, and answer a minute later.
        let at = START + MINUTE;
        clock.confirm(truth(at), at, true, at).unwrap();
        assert_eq!(honest(&mut clock, at).unwrap().moved, None);
        // The machine stands still, and no clock shows it.
        let now = off(later, pause);
        assert!(clock.agreed(now, 0, later, later).is_err());
        assert!(clock.now(later).is_err(), "two days behind, and silent");
        assert_eq!(problem(&clock), Some(Problem::NETWORK_DIFFERS));
        clock.confirm(now, later, false, later).unwrap();
        assert!(clock.agreed(now, 0, later, later).is_ok());
    }
    // Who insisted on a wrong time, and then says the servers', no longer
    // insists either.
    let mut clock = dated(By::Person, YEAR);
    assert!(honest(&mut clock, START).is_err());
    clock.confirm(off(START, YEAR), START, true, START).unwrap();
    assert_eq!(honest(&mut clock, START), Err(NotAgreed::PersonDiffers));
    assert!(clock.now(START).is_ok(), "they insist");
    clock.confirm(truth(START), START, true, START).unwrap();
    assert!(honest(&mut clock, START).is_ok());
    assert!(clock.agreed(off(START, YEAR), 0, START, START).is_err());
    assert!(clock.now(START).is_err(), "they don't");
    // The limit is the servers': over a minute from what they said.
    for (away, insists) in [(MINUTE + S, false), (MINUTE + S + 1, true)] {
        let mut clock = dated(By::Person, 0);
        let servers = 10 * DAY;
        let ask = |clock: &mut Clock| clock.agreed(off(START, ns(servers)), 0, START, START);
        assert!(ask(&mut clock).is_err());
        let near = off(START, ns(servers + away));
        clock.confirm(near, START, false, START).unwrap();
        assert!(clock.now(START).is_ok());
        clock
            .agreed(off(START, ns(20 * DAY)), 0, START, START)
            .unwrap_err();
        assert_eq!(clock.now(START).is_ok(), insists, "{away}");
    }
}

/// The machine stands still for 40 days. If its clock is read, that shows,
/// and nobody has to be asked again.
#[test]
fn a_long_pause_ends_with_the_next_round() {
    let pause = ns(40 * DAY);
    let later = START + 10 * S;
    let now = date(truth(later).as_nanos() + pause);
    for by in ALL {
        // Without a clock nobody can tell a pause from a wrong person.
        let mut clock = dated(by, 0);
        let got = clock.agreed(now, 0, later, later);
        let taken = matches!(by, By::Record | By::Servers);
        assert_eq!(got.is_ok(), taken, "{by:?}");
        assert_eq!(clock.now(later).is_ok(), taken || by == By::Insisting);

        // With one, a person's word is a record's once the clock jumped.
        let mut clock = dated(by, 0);
        read(&mut clock, truth(START), START);
        clock.confirm(truth(START), START, false, START).unwrap();
        let before = later - S;
        read(&mut clock, truth(before), before);
        assert!(clock.record().trust.is_some());
        read(&mut clock, now, later);
        assert_eq!(problem(&clock), Some(Problem::JUMPED));
        let got = clock.agreed(now, 0, later, later);
        if by == By::Insisting {
            assert_eq!(got, Err(NotAgreed::PersonDiffers));
            assert!(clock.now(later).is_err(), "it still refuses");
            continue;
        }
        assert_eq!(got.unwrap().moved, Some(pause));
        assert_eq!(clock.now(later).unwrap().time, now);
        assert_eq!(clock.state(later), State::SYNCHRONIZED);
    }
}

/// Trust in the hardware clock without a reading in the last 35 s.
#[test]
fn trust_without_a_reading_stays_unless_the_servers_win() {
    let quiet = START + HOUR;
    let proven = |by| {
        let mut clock = dated(by, 0);
        read(&mut clock, truth(START), START);
        clock.agreed(truth(START), S, START, START).unwrap();
        read(&mut clock, truth(START), START);
        clock
    };
    let mut clock = proven(By::Record);
    let trust = clock.record().trust;
    assert!(trust.is_some());
    honest(&mut clock, quiet).unwrap();
    assert_eq!(clock.record().trust, trust);
    assert_eq!(clock.state(quiet), State::HOLDOVER);
    // A person's confirmation ends it there, as before.
    let mut person = clock.clone();
    person.confirm(truth(quiet), quiet, false, quiet).unwrap();
    assert_eq!(person.record().trust, None);
    assert!(!person.clock(quiet).trusted);
    // The next reading is held against it.
    read(&mut clock, truth(quiet), quiet);
    assert_eq!(clock.state(quiet), State::SYNCHRONIZED);
    // Servers that win end it.
    let mut clock = proven(By::Record);
    let win = clock.agreed(off(quiet, ns(DAY)), 0, quiet, quiet).unwrap();
    assert!(win.moved.is_some());
    assert_eq!(clock.record().trust, None);
    assert!(!clock.clock(quiet).trusted);
    // Before a run's first reading nobody can compare. A wrong old offset
    // shows as a jump, and the next round puts it right.
    let (mut clock, _) = ready();
    let record = Record {
        floor: BUILD,
        trust: Some(Trust {
            offset_ms: 5 * 60_000,
            error_ms: 1_000,
        }),
        hops: 0,
    };
    clock.take_in(&record, START);
    honest(&mut clock, START).unwrap();
    assert_eq!(clock.record().trust, record.trust);
    let next = START + 10 * S;
    read(&mut clock, truth(next), next);
    assert_eq!(problem(&clock), Some(Problem::JUMPED));
    assert!(clock.now(next).is_err());
    honest(&mut clock, next).unwrap();
    assert!(right(&clock, next));
    // The old offset isn't kept until the new one is proven.
    assert_eq!(clock.record().trust, None);
    let last = next + 10 * S;
    read(&mut clock, truth(last), last);
    assert_eq!(clock.record().trust.map(|t| t.offset_ms), Some(0));
}

/// K6 of the plan: an agreement every six hours doesn't take the trust off
/// the disk.
#[test]
fn an_agreement_that_does_not_differ_keeps_the_proven_trust() {
    let mut clock = dated(By::Record, 0);
    let proven = clock.record().trust.unwrap();
    let at = START + 10 * S;
    read(&mut clock, truth(at), at);
    assert_eq!(clock.record().trust, Some(proven));
    // Two in a row, before any reading.
    for n in 1..=2 {
        let got = clock.agreed(off(at, ns(20 * MS)), 100 * MS, at, at);
        assert_eq!(got.unwrap().number, n);
        assert_eq!(clock.record().trust, Some(proven), "the last proven one");
    }
    // The next reading proves the new one.
    let next = at + 10 * S;
    let mut good = clock.clone();
    read(&mut good, truth(next), next);
    let new = good.record().trust.unwrap();
    assert_eq!((new.offset_ms, new.error_ms), (20, 100));
    // Or it doesn't, and then neither is right.
    let mut bad = clock.clone();
    read(&mut bad, off(next, ns(DAY)), next);
    assert_eq!(bad.record().trust, None);
    assert!(bad.now(next).is_err());
    // A person's confirmation takes it off at once, as before.
    let mut person = clock.clone();
    person.confirm(truth(at), at, false, at).unwrap();
    assert_eq!(person.record().trust, None);
    // So do servers that win over a different date.
    let mut won = clock.clone();
    won.agreed(off(at, ns(DAY)), 0, at, at).unwrap();
    assert_eq!(won.record().trust, None);
    assert!(won.clock(at).trusted, "the new one isn't proven yet");
    // And so does a dispute. When it ends without the clock having jumped,
    // the trust is back.
    let mut clock = dated(By::Record, 0);
    let kept = clock.record().trust;
    let below = clock.agreed(off(START, -ns(DAY)), 0, START, START);
    assert!(matches!(below, Err(NotAgreed::BeforeFloor(_))));
    assert_eq!(clock.record().trust, None);
    honest(&mut clock, START).unwrap();
    assert_eq!(clock.record().trust, kept);
}

/// A clock that jumped isn't where anybody vouched for it, so its old
/// offset isn't kept even if the servers don't differ.
#[test]
fn a_jumped_clock_keeps_no_offset() {
    for quiet in [0, MINUTE] {
        let mut clock = dated(By::Record, 0);
        let at = START + 10 * S;
        read(&mut clock, off(at, ns(DAY)), at);
        assert_eq!(problem(&clock), Some(Problem::JUMPED));
        assert!(clock.record().trust.is_some());
        let now = at + quiet;
        honest(&mut clock, now).unwrap();
        assert_eq!(clock.record().trust, None);
        assert_eq!(clock.clock(now).trusted, quiet == 0);
        assert!(right(&clock, now));
    }
}

#[test]
fn the_worst_agreement_leaves_a_record_that_can_be_read() {
    // The widest and slowest reading, 35 s old, and a round whose oldest
    // answer is 10 minutes old and as uncertain as is allowed.
    let (mut clock, _) = ready();
    let wide = |at: u64| Reading {
        earliest: truth(at),
        width: S,
        before: at,
        after: at + 500 * MS,
    };
    let first = wide(START);
    clock.reading(CLOCK, &first, first.after).unwrap();
    let last = wide(START + 590 * S);
    clock.reading(CLOCK, &last, last.after).unwrap();
    let now = last.after + 35 * S;
    let at = now - 600 * S;
    clock.agreed(truth(at), WIDEST_AGREED, at, now).unwrap();
    assert!(clock.clock(now).trusted);
    let later = wide(now);
    clock.reading(CLOCK, &later, later.after).unwrap();
    let record = clock.record();
    let error = u64::from(record.trust.unwrap().error_ms) * MS;
    assert!((1_700 * MS..=1_830 * MS).contains(&error), "{error}");
    assert!(error <= LARGEST_OFFSET_ERROR);
    let octets = record.encode().unwrap();
    assert_eq!(Record::decode(octets.octets()), Ok(record));
}

#[test]
fn only_the_asker_s_states_can_be_said() {
    let (mut clock, _) = ready();
    assert_eq!(network(&clock), NetworkState::ABSENT);
    for (n, good) in [
        (0, false),
        (1, false),
        (2, true),
        (3, true),
        (4, true),
        (5, true),
        (6, true),
        (7, true),
        (8, false),
        (9, false),
        (10, true),
        (11, false),
        (255, false),
    ] {
        let before = network(&clock);
        let got = clock.trying(NetworkState(n));
        assert_eq!(got, if good { Ok(()) } else { Err(BadState) }, "{n}");
        let want = if good { NetworkState(n) } else { before };
        assert_eq!(network(&clock), want);
    }
}

// ---- Numbers, and the disk ----------------------------------------------

fn bench() -> (Bench, Rng) {
    let mut rng = Rng::seeded(7);
    let mut world = World::new(&mut rng);
    // The hardware clock is right, and the count too.
    (world.off, world.ppm) = (0, 0);
    (Bench::new(world, Disk::new()), rng)
}

/// The servers agree on the time, this much off, now.
fn agree(b: &mut Bench, wrong: i128) -> Result<Agreed, NotAgreed> {
    let (time, at) = (date(b.world.truth + wrong), b.now());
    b.agreed(time, 100 * MS, at)
}

fn numbers(b: &Bench) -> (u64, u64, u64) {
    let shown = b.clock.clock(b.now());
    (shown.confirmed, shown.durable, shown.by_person)
}

fn stored(b: &Bench) -> bool {
    b.clock.clock(b.now()).trust_stored
}

#[test]
fn an_agreement_between_a_confirmation_and_its_write() {
    let (mut b, mut rng) = bench();
    b.pass(&mut rng, 2 * S);
    b.disk().mode = Mode::Slow;
    let (time, at) = (date(b.world.truth), b.now());
    assert_eq!(b.confirm(time, at, false), Ok(1));
    b.pass(&mut rng, S);
    assert_eq!(numbers(&b), (1, 0, 1));
    assert_eq!(agree(&mut b, 0).unwrap().number, 2);
    // Who vouched last: the servers, and the person's number stays.
    assert_eq!(numbers(&b), (2, 0, 1));
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, 5 * MINUTE);
    assert_eq!(numbers(&b), (2, 2, 1));
    // The other way round.
    b.disk().mode = Mode::Slow;
    assert_eq!(agree(&mut b, 0).unwrap().number, 3);
    b.pass(&mut rng, S);
    let (time, at) = (date(b.world.truth), b.now());
    assert_eq!(b.confirm(time, at, false), Ok(4));
    assert_eq!(numbers(&b), (4, 2, 4));
    b.disk().mode = Mode::Good;
    b.pass(&mut rng, 5 * MINUTE);
    assert_eq!(numbers(&b), (4, 4, 4));
    assert_eq!(b.disk().record(), Some(b.clock.record()));
}

/// A record that doesn't decode, and one that the store calls damaged, are
/// replaced by an agreement as by a person.
#[test]
fn an_agreement_replaces_a_record_that_nobody_can_read() {
    for (damaged, person) in [(false, false), (false, true), (true, false), (true, true)] {
        let (mut b, mut rng) = bench();
        b.disk().holds(&[3; 9]);
        if damaged {
            b.disk().mode = Mode::Fails(Failure::Damaged);
        }
        b.pass(&mut rng, HOUR);
        assert_eq!(b.store(), StoreState::FAILING);
        assert_eq!(b.disk().kept.as_deref(), Some(&[3; 9][..]), "left alone");
        if person {
            let (time, at) = (date(b.world.truth), b.now());
            b.confirm(time, at, false).unwrap();
        } else {
            agree(&mut b, 0).unwrap();
        }
        if damaged {
            // The read before the write says so once more.
            let reads = b.disk().calls.len();
            b.disk().once = Some((0, Mode::Fails(Failure::Damaged)));
            b.disk().mode = Mode::Good;
            b.pass(&mut rng, LAST_DELAY + 5 * S);
            assert!(b.disk().calls.len() > reads);
        }
        b.pass(&mut rng, 5 * S);
        assert_eq!(numbers(&b).1, 1, "damaged {damaged}, person {person}");
        assert_eq!(b.disk().record(), Some(b.clock.record()));
        assert_eq!(b.store(), StoreState::READY);
    }
}

#[test]
fn a_late_record_is_held_against_an_agreement() {
    for (floor, want) in [(-ns(DAY), Taken::Floor), (ns(DAY), Taken::Overruled)] {
        let (mut b, mut rng) = bench();
        b.disk().mode = Mode::Fails(Failure::Unavailable);
        b.pass(&mut rng, 3 * S);
        agree(&mut b, 0).unwrap();
        let record = Record {
            floor: ((b.world.truth + floor) / ns(S)) as i64,
            trust: None,
            hops: 0,
        };
        b.disk().holds(record.encode().unwrap().octets());
        b.disk().mode = Mode::Good;
        b.pass(&mut rng, MINUTE);
        assert_eq!(b.late.unwrap().taken, want);
        if want == Taken::Floor {
            assert_eq!(numbers(&b), (1, 1, 0));
            assert!(b.clock.now(b.now()).is_ok());
            continue;
        }
        // The servers' next time is below that floor, and there is no date
        // to differ from.
        assert_eq!(numbers(&b), (1, 0, 0));
        assert!(matches!(agree(&mut b, 0), Err(NotAgreed::BeforeFloor(_))));
        assert_eq!(b.clock.state(b.now()), State::UNSET);
        assert_eq!(b.disk().record(), Some(record));
    }
}

/// Four times a day the servers are asked, and the record on the disk trusts
/// the hardware clock all the time, but for a dispute.
#[test]
fn the_trust_stays_on_the_disk() {
    let (mut b, mut rng) = bench();
    b.driver = Some(10 * S);
    b.pass(&mut rng, 5 * S);
    agree(&mut b, 0).unwrap();
    b.pass(&mut rng, S);
    assert!(!stored(&b), "the first one isn't proven yet");
    b.pass(&mut rng, 20 * S);
    assert!(stored(&b));
    for n in 2..12 {
        b.pass(&mut rng, 6 * HOUR);
        assert_eq!(agree(&mut b, 0).unwrap().number, n);
        // Every second until the new one is proven and written.
        for _ in 0..30 {
            b.pass(&mut rng, S);
            assert!(stored(&b), "agreement {n}");
            assert!(b.disk().record().unwrap().trust.is_some());
        }
        assert_eq!(numbers(&b), (n, n, 0));
        assert_eq!(b.disk().record(), Some(b.clock.record()));
    }
    // Servers that name a time below the floor: the trust goes at once.
    assert!(agree(&mut b, -ns(DAY)).is_err());
    assert!(b.clock.now(b.now()).is_err());
    b.pass(&mut rng, 2 * S);
    assert!(!stored(&b));
    assert_eq!(b.disk().record().unwrap().trust, None);
    // They were wrong, and say so.
    assert_eq!(agree(&mut b, 0).unwrap().number, 12);
    b.pass(&mut rng, 2 * S);
    assert!(stored(&b));
    assert!(b.clock.now(b.now()).is_ok());
    // Servers that win take the old one away at once too.
    let win = agree(&mut b, ns(DAY)).unwrap();
    assert!(win.moved.is_some());
    b.pass(&mut rng, S);
    assert!(!stored(&b));
}
