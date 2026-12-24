// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The hardware clock and the administrator, both: from a node without a
//! time to one that has it, through a clock that jumps and a person who
//! confirms the wrong day.
//!
//! With `silence` in the environment, the clock then falls silent, and the
//! service says so by itself, 35 s later.

use aspis_interfaces::aspis::time::{
    control::v1::types::{NetworkState, Problem, StoreState},
    v1::types::State,
};
use aspis_session::Kernel;
use aspis_time::SECOND;

use super::{BEFORE_BUILD, BEFORE_FLOOR, Control, DAY, Reader, Truth, now};
use crate::{Process, sleep_ms, stay};

/// The date of this test, in days after the build.
const DAYS: i64 = 30;

/// How many seconds the service has to say that the clock is silent. It does
/// after 35.
const SILENT_WITHIN: u64 = 60;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut r = Reader::new(p);
    let mut c = Control::new(p, &["source", "confirm", "network"]);

    // Nobody has vouched for anything.
    assert_eq!(r.now(), Err(State::UNSET));
    let s = r.status();
    assert!(s.state == State::UNSET && s.guess.is_none());
    let build = s.floor;
    let s = c.shown();
    assert!(!s.trusted && s.time.is_none() && s.at <= now(), "{s:?}");
    assert_eq!((s.confirmed, s.durable, s.by_person), (0, 0, 0));
    assert_eq!(s.store, StoreState::NO_IDENTITY);
    assert_eq!(s.network, NetworkState::ABSENT);

    let day = build.plus(DAYS as u64 * DAY as u64 * SECOND);
    let truth = match day {
        Ok(day) => Truth::new(p, day),
        Err(e) => panic!("no date: {e:?}"),
    };
    // The clock, so many seconds ahead of where it began.
    let reads = |c: &mut Control<'_>, ahead| {
        let at = now();
        assert_eq!(c.submit(truth.at(at, ahead), at), Ok(()));
        at
    };
    let at = reads(&mut c, 0);
    assert_eq!(r.now(), Err(State::UNSET));
    let s = c.shown();
    assert_eq!((s.time, s.at), (Some(truth.at(at, 0)), at));
    assert!(!s.trusted);
    say!(p, "a clock alone gives no time");

    let at = now();
    let early = truth.at(at, -(DAYS + 1) * DAY);
    assert_eq!(c.confirm(early, at, false), Err(BEFORE_BUILD));
    assert_eq!(c.confirm(early, at, true), Err(BEFORE_BUILD));
    assert_eq!(r.now(), Err(State::UNSET));
    assert_eq!(c.confirm(truth.at(at, 0), at, false), Ok(1));
    let from = now();
    match r.now() {
        Ok(a) => {
            assert!(truth.holds((from, now()), a), "a wrong date: {a:?}");
            assert!(a.1 <= 2 * SECOND, "{a:?}");
        }
        Err(s) => panic!("no time after a confirmation: {s:?}"),
    }
    assert_eq!(r.status().state, State::SYNCHRONIZED);
    let s = c.shown();
    assert!(s.trusted && (s.confirmed, s.by_person) == (1, 1), "{s:?}");
    say!(p, "a confirmation gives the time");

    // A reading that agrees proves the offset. Then the clock goes 30 s
    // ahead, 40 s more, and back.
    reads(&mut c, 0);
    reads(&mut c, 30);
    assert_eq!(r.status().state, State::SYNCHRONIZED);
    assert_eq!(c.shown().problem, None);
    reads(&mut c, 70);
    assert_eq!(r.now(), Err(State::UNSYNCHRONIZED));
    assert_eq!(c.shown().problem, Some(Problem::JUMPED));
    reads(&mut c, 30);
    assert!(r.now().is_ok(), "the clock is back");
    assert_eq!(c.shown().problem, None);
    say!(p, "a clock that jumps stops the time, and heals it");

    let at = now();
    let yesterday = truth.at(at, -DAY);
    assert_eq!(c.confirm(yesterday, at, false), Err(BEFORE_FLOOR));
    assert!(r.now().is_ok(), "a refusal changes nothing");
    assert_eq!(c.confirm(yesterday, at, true), Ok(2));
    match r.now() {
        Ok((time, _)) => assert!(time < truth.at(at, -DAY / 2), "{time:?}"),
        Err(s) => panic!("no time after a confirmation: {s:?}"),
    }
    assert!(r.status().floor < truth.at(at, -DAY));
    let at = now();
    assert_eq!(c.confirm(truth.at(at, 0), at, false), Ok(3));
    say!(p, "only go_back lowers the floor");

    if !p.text("silence").is_empty() {
        silence(p, &mut r, || reads(&mut c, 30));
    }
    p.ready();
    stay()
}

/// The clock agrees once more, and then says nothing. Nobody calls the
/// service until it says by itself that something changed.
fn silence(p: &Process<'_, '_>, r: &mut Reader<'_>, last: impl FnOnce() -> u64) {
    let changed = r.changed();
    last();
    assert_eq!(r.status().state, State::SYNCHRONIZED);
    let k = &p.caller.kernel;
    let Some(seen) = k.count(changed) else {
        panic!("the kernel refuses the eventcount");
    };
    let by = now() + SILENT_WITHIN * p.caller.timing.hz;
    if let Err(e) = k.wait_count(changed, seen + 1, Some(by)) {
        panic!("the clock is silent, and the service says nothing: {e:?}");
    }
    assert_eq!(r.status().state, State::HOLDOVER);
    let sure = |r: &mut Reader<'_>| match r.now() {
        Ok((_, uncertainty)) => uncertainty,
        Err(s) => panic!("no time in holdover: {s:?}"),
    };
    let first = sure(r);
    sleep_ms(5_000);
    assert!(sure(r) > first, "the uncertainty doesn't grow");
    say!(p, "a silent clock leaves a time that is less and less sure");
}
