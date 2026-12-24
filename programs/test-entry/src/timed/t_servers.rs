// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What [`t_date`](super::t_date) does with a `mode` (C34c). It looks at the
//! clock as an administrator sees it, and is the person who slips. Each line
//! of its log is one that a script of `xtask/src/boot_test.rs` waits for:
//!
//! - `refused`: too few servers answer, and then they don't agree. There is no
//!   date until they do.
//! - `late`: there is no network. A person says a date that is a year ahead,
//!   which the servers then dispute, and puts it right.
//! - `again`, over two boots of one disk (`boot`): the first gets its date from
//!   the servers. The second has a hardware clock that is a year ahead, and the
//!   servers win.
//! - `back`: the date goes with the time service's run, and comes back.
//! - `none`: nobody is asked.
//!
//! `days` is how far the servers' time was from the build's date when the
//! machine started.

use aspis_interfaces::aspis::time::{
    control::v1::types::{NetworkState, Problem},
    v1::types::State,
};
use aspis_time::{SECOND, Time};

use super::t_date::SURE;
use super::{BEFORE_FLOOR, Control, DAY, READ, Reader, Truth, now, until};
use crate::{Process, sleep_ms, stay};

const YEAR: i64 = 365 * DAY;
/// How far the servers' time may be from what the machine's count makes of
/// `days`, in seconds: they start a little before it.
const NEAR: i64 = 20;
/// How long nobody is asked, after the node has its address.
const QUIET_MS: u64 = 20_000;

pub fn run(p: &Process<'_, '_>, mode: &str) -> ! {
    match mode {
        "refused" => refused(p),
        "late" => late(p),
        "again" => match p.text("boot") {
            "1" => first(p),
            "2" => second(p),
            other => panic!("no boot {other}"),
        },
        "back" => back(p),
        "none" => none(p),
        other => panic!("no mode {other}"),
    }
    stay()
}

/// Its two sessions, once it is ready. Nobody has vouched for anything.
fn begin<'p>(p: &Process<'p, '_>) -> (Reader<'p>, Control<'p>) {
    let both = (Reader::new(p), Control::new(p, &["confirm"]));
    p.ready();
    both
}

/// What the servers' time is, give or take [`NEAR`]. The node's count began
/// with the machine.
fn truth(p: &Process<'_, '_>, r: &mut Reader<'_>) -> Truth {
    let days: u64 = match p.text("days").parse() {
        Ok(days) => days,
        Err(e) => panic!("no days: {e}"),
    };
    let hz = p.caller.timing.hz;
    match r.status().floor.plus(days * DAY as u64 * SECOND) {
        Ok(date) => Truth { date, at: 0, hz },
        Err(e) => panic!("no date: {e:?}"),
    }
}

/// Whether the date is `ahead` seconds from the truth, give or take [`NEAR`].
fn is_ahead(r: &mut Reader<'_>, truth: &Truth, ahead: i64) -> bool {
    match r.now() {
        Ok((date, _)) => {
            let at = now();
            truth.at(at, ahead - NEAR) <= date && date <= truth.at(at, ahead + NEAR)
        }
        Err(s) => panic!("no date: {s:?}"),
    }
}

/// Waits for an agreement of the servers, the `number`th that anybody gave,
/// and logs the date.
fn agreed(p: &Process<'_, '_>, r: &mut Reader<'_>, c: &mut Control<'_>, number: u64) {
    let s = until(c, "agreed", |s| s.network == NetworkState::AGREED);
    assert!(s.confirmed == number && s.by_person < number, "{s:?}");
    assert_eq!(s.problem, None);
    match r.now() {
        Ok((date, uncertainty)) => {
            say!(p, "it is {} now", date.seconds());
            assert!(uncertainty <= SURE, "{uncertainty}");
        }
        Err(s) => panic!("the servers agree, and there is no date: {s:?}"),
    }
}

fn refused(p: &Process<'_, '_>) {
    let (mut r, mut c) = begin(p);
    for (network, says) in [
        (NetworkState::NO_ANSWER, "too few servers gave a time"),
        (NetworkState::DISAGREE, "the servers don't agree"),
    ] {
        until(&mut c, says, |s| s.network == network);
        assert_eq!(r.now(), Err(State::UNSET));
        let s = c.shown();
        assert_eq!((s.confirmed, s.problem), (0, None), "{s:?}");
        say!(p, "{says}, and there is no date");
    }
    agreed(p, &mut r, &mut c, 1);
}

fn late(p: &Process<'_, '_>) {
    let (mut r, mut c) = begin(p);
    let truth = truth(p, &mut r);
    until(&mut c, "without a network", |s| {
        s.network == NetworkState::NO_ADDRESS
    });
    assert_eq!(r.now(), Err(State::UNSET));
    let at = now();
    assert_eq!(c.confirm(truth.at(at, YEAR), at, false), Ok(1));
    assert!(is_ahead(&mut r, &truth, YEAR));
    say!(p, "a person said a date that is a year ahead");

    let s = until(&mut c, "disputed", |s| s.problem.is_some());
    assert_eq!(s.problem, Some(Problem::NETWORK_DIFFERS));
    assert_eq!((s.confirmed, s.network), (1, NetworkState::REFUSED));
    assert_eq!(r.now(), Err(State::UNSYNCHRONIZED));
    say!(p, "the servers differ, and there is no date");

    let at = now();
    let right = truth.at(at, 0);
    assert_eq!(c.confirm(right, at, false), Err(BEFORE_FLOOR));
    assert_eq!(r.now(), Err(State::UNSYNCHRONIZED));
    assert_eq!(c.confirm(right, at, true), Ok(2));
    assert!(is_ahead(&mut r, &truth, 0));
    assert_eq!(c.shown().problem, None);
    say!(p, "the person puts it right");
    agreed(p, &mut r, &mut c, 3);
}

fn first(p: &Process<'_, '_>) {
    let (mut r, mut c) = begin(p);
    let truth = truth(p, &mut r);
    agreed(p, &mut r, &mut c, 1);
    assert!(is_ahead(&mut r, &truth, 0));
    stored(p, &mut r, &mut c);
}

fn second(p: &Process<'_, '_>) {
    let (mut r, mut c) = begin(p);
    // The floor is the first boot's by now, so the hardware clock alone says
    // that it is a year later.
    let s = until(&mut c, "dated by its record", |s| {
        s.trusted && s.time.is_some()
    });
    assert_eq!((s.confirmed, s.by_person), (0, 0), "somebody helped");
    let floor = r.status().floor;
    let wrong = match r.now() {
        Ok((date, _)) => date,
        Err(s) => panic!("no date from the record: {s:?}"),
    };
    let ahead = (wrong.seconds() - floor.seconds()) / DAY;
    assert_eq!(ahead, 365, "{floor:?}, {wrong:?}");
    say!(
        p,
        "before anybody is asked it is {}, a year ahead",
        wrong.seconds()
    );

    agreed(p, &mut r, &mut c, 1);
    match r.now() {
        Ok((date, _)) => assert!(date.seconds() - floor.seconds() < DAY, "{date:?}"),
        Err(s) => panic!("no date: {s:?}"),
    }
    say!(p, "the servers won over the hardware clock");
    stored(p, &mut r, &mut c);
}

/// Waits until the disk has the agreement, and that the hardware clock is
/// trusted.
fn stored(p: &Process<'_, '_>, r: &mut Reader<'_>, c: &mut Control<'_>) {
    until(c, "stored", |s| s.durable == s.confirmed && s.trust_stored);
    let floor = r.status().floor;
    match r.now() {
        Ok((date, _)) => assert!(floor <= date, "{floor:?} after {date:?}"),
        Err(s) => panic!("no date: {s:?}"),
    }
    say!(p, "the floor is {} now", floor.seconds());
    say!(p, "the disk has what the servers agreed on");
}

fn back(p: &Process<'_, '_>) {
    p.ready();
    let mut t = Time::new(p.caller, p.named(READ));
    let hz = p.caller.timing.hz;
    loop {
        // The service may be on its way back, so any error is one for now. The
        // run has a limit of its own.
        let date = loop {
            match t.wait(now() + 60 * hz) {
                Ok(n) => break n,
                Err(_) => sleep_ms(1_000),
            }
        };
        assert!(date.uncertainty <= SURE, "{date:?}");
        say!(p, "it is {} now", date.time.seconds());
        while t.now(now() + 5 * hz).is_ok() {
            sleep_ms(500);
        }
        say!(p, "the date is gone");
    }
}

fn none(p: &Process<'_, '_>) {
    let (mut r, mut c) = begin(p);
    for ms in [QUIET_MS, 0] {
        until(&mut c, "off", |s| s.network == NetworkState::OFF);
        assert_eq!(r.now(), Err(State::UNSET));
        sleep_ms(ms);
    }
    say!(p, "nobody was asked, and there is no date");
}
