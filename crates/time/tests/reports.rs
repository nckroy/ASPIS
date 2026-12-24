// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root server and the log hear of the clock, and how often.

use aspis_interfaces::aspis::{
    manager::v1::types::{Status, WaitingFor},
    time::{control::v1::types::NetworkState, v1::types::State},
};
use aspis_time::{
    Date, SECOND,
    clock::{Clock, Reading, Source},
    keeper::{Desk, Failure, Found, Identity, Keeper, Store, Wait},
    record::RECORD_MAX,
    reports::{GAP, Reports, Say, Told},
};

const BUILD: i64 = 1_798_000_000;

fn day(seconds: u64) -> Date {
    Date::new(BUILD, 0).unwrap().plus(seconds * SECOND).unwrap()
}

struct Nothing;

impl Identity for Nothing {
    fn changes(&mut self) -> u64 {
        0
    }

    fn node(&mut self, _: u64) -> Result<Option<aspis_object_id::Uuid>, Failure> {
        Ok(None)
    }
}

impl Store for Nothing {
    fn read(
        &mut self,
        _: &aspis_object_id::Uuid,
        _: &mut [u8; RECORD_MAX],
        _: u64,
    ) -> Result<Found, Failure> {
        unreachable!("there is no node")
    }

    fn create(&mut self, _: &aspis_object_id::Uuid, _: u64) -> Result<(), Failure> {
        unreachable!("there is no node")
    }

    fn write(&mut self, _: &aspis_object_id::Uuid, _: &[u8], _: u64) -> Result<(), Failure> {
        unreachable!("there is no node")
    }

    fn commit(&mut self, _: &aspis_object_id::Uuid, _: u64) -> Result<(), Failure> {
        unreachable!("there is no node")
    }
}

/// A clock whose first try at the record is over.
fn clock() -> (Clock, Desk) {
    let (mut clock, mut desk) = (Clock::new(day(0)), Desk::new(0));
    let mut keeper = Keeper::new();
    while keeper.step(0, &mut Nothing, &mut Nothing) == Wait::No {}
    desk.report(&mut clock, &keeper.report(), 0);
    (clock, desk)
}

fn told(clock: &Clock, now: u64) -> Told {
    Told::new(&clock.status(now), &clock.clock(now))
}

fn read(clock: &mut Clock, says: u64, now: u64) {
    let reading = Reading {
        earliest: day(says),
        width: 0,
        before: now,
        after: now,
    };
    clock
        .reading(Source::HARDWARE_CLOCK, &reading, now)
        .unwrap();
}

#[test]
fn each_state_has_its_report_and_its_line() {
    let (mut c, _) = clock();
    let is = told(&c, 0);
    let operator = Some(WaitingFor::OPERATOR);
    assert_eq!(is.report(), (Status::WAITING, 1, operator));
    assert_eq!(
        is.to_string(),
        "the clock is unset, nobody vouched for it in this run; the hardware clock isn't \
         trusted; the record has no place"
    );
    c.confirm(day(5), 0, false, 0).unwrap();
    let is = told(&c, 0);
    assert_eq!(is.report(), (Status::RUNNING, 3, None));
    assert_eq!(
        is.to_string(),
        "the clock is in holdover, a person vouched last (number 1); the hardware clock isn't \
         trusted; the record has no place"
    );
    read(&mut c, 5, 0);
    c.agreed(day(5), 0, 0, 0).unwrap();
    let is = told(&c, 0);
    assert_eq!(is.report(), (Status::RUNNING, 2, None));
    assert_eq!(
        is.to_string(),
        "the clock is synchronized, public time servers vouched last (number 2); the hardware \
         clock is trusted; the record has no place; public time servers: they agreed"
    );
    read(&mut c, 6, SECOND);
    read(&mut c, 500, SECOND);
    let is = told(&c, SECOND);
    assert_eq!(is.report(), (Status::DEGRADED, 4, None));
    assert_eq!(is.state, State::UNSYNCHRONIZED);
    assert!(is.to_string().contains("is trusted, it jumped;"), "{is}");
}

/// The one who vouched last is named, also when it is the realm that only
/// agreed, which has no number of its own.
#[test]
fn the_realm_is_named() {
    let (mut c, _) = clock();
    c.trying(NetworkState::REALM).unwrap();
    let line = |c: &Clock| told(c, 0).to_string();
    let rest = "; the hardware clock isn't trusted; the record has no place; public time \
                servers: not asked, the realm is";
    c.realm_says(day(5), SECOND, 0, 0).unwrap();
    let want = "the clock is in holdover, the realm vouched last (number 1)";
    assert_eq!(line(&c), format!("{want}{rest}"));
    c.confirm(day(5), 0, false, 0).unwrap();
    assert!(line(&c).contains(", a person vouched last (number 2);"));
    let before = told(&c, 0);
    c.realm_says(day(5), 0, 0, 0).unwrap();
    let want = "the clock is in holdover, the realm agreed last";
    assert_eq!(line(&c), format!("{want}{rest}"));
    // It is one line, and no report to the root server. The next answer that
    // agrees is neither.
    let mut reports = Reports::new();
    let say = reports.take(&before, 0).unwrap();
    reports.said(&say, true, 0);
    let is = told(&c, GAP);
    let say = reports.take(&is, GAP).unwrap();
    assert!(!say.report);
    reports.said(&say, false, GAP);
    let later = Date::from_nanos(day(5).as_nanos() + i128::from(GAP)).unwrap();
    assert_eq!(c.realm_says(later, 0, GAP, GAP).unwrap().number, 2);
    assert_eq!(reports.due(&told(&c, GAP)), None);
    // It differs.
    c.realm_says(day(900), 0, GAP, GAP).unwrap_err();
    let is = told(&c, GAP);
    assert_eq!(is.report().0, Status::DEGRADED);
    assert!(is.to_string().contains(", the realm differs;"), "{is}");
}

/// A clock that jumps and comes back with each of its readings is told of
/// every 5 s at most, and in the end as it is.
#[test]
fn a_clock_that_flaps_says_little() {
    let (mut c, _) = clock();
    read(&mut c, 0, 0);
    c.confirm(day(0), 0, false, 0).unwrap();
    let mut reports = Reports::new();
    let mut said: Vec<(u64, State)> = Vec::new();
    for i in 1..=1_000u64 {
        let now = i * SECOND / 10;
        read(&mut c, now / SECOND + 500 * (i % 2), now);
        let is = told(&c, now);
        if let Some(say) = reports.take(&is, now) {
            assert_eq!(say.line, is);
            said.push((now, say.line.state));
            reports.said(&say, true, now);
        }
    }
    // The first is due at once.
    assert_eq!(said[0].0, SECOND / 10);
    assert!(said.len() <= 21, "{}", said.len());
    assert!(said.windows(2).all(|w| w[1].0 - w[0].0 >= GAP));
    let now = 100 * SECOND;
    let last = told(&c, now);
    let due = reports.due(&last);
    assert_eq!(said.last().unwrap().1 == last.state, due.is_none());
}

/// Once everything is said there is nothing due. What changes without the
/// state is a line, and no report.
#[test]
fn only_a_change_of_state_is_a_report() {
    let (mut c, _) = clock();
    let mut reports = Reports::new();
    let is = told(&c, 0);
    let say = reports.take(&is, 0).unwrap();
    assert!(say.report);
    reports.said(&say, true, 0);
    assert_eq!(reports.due(&is), None);
    assert_eq!(reports.take(&is, 100 * GAP), None);

    c.trying(NetworkState::TRYING).unwrap();
    let is = told(&c, 1);
    assert_eq!(reports.due(&is), Some(GAP));
    assert_eq!(reports.take(&is, GAP - 1), None);
    let say = reports.take(&is, GAP);
    assert_eq!(
        say,
        Some(Say {
            line: is,
            report: false
        })
    );
    reports.said(&say.unwrap(), false, GAP);
    assert_eq!(reports.due(&is), None);
}

/// A report that the root server didn't take is made again, and not at once.
#[test]
fn a_report_that_failed_comes_again() {
    let (c, _) = clock();
    let mut reports = Reports::new();
    let is = told(&c, 0);
    let say = reports.take(&is, 7).unwrap();
    reports.said(&say, false, 9);
    assert_eq!(reports.due(&is), Some(9 + GAP));
    let again = reports.take(&is, 9 + GAP).unwrap();
    assert!(again.report);
    reports.said(&again, true, 9 + GAP);
    assert_eq!(reports.due(&is), None);
}
