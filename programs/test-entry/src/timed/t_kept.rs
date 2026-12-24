// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client of the test in which the service keeps its record on the disk.
//! The disk is booted three times, and `boot` in the environment says which
//! this one is:
//!
//! 1. A person confirms what the hardware clock says. The client is ready
//!    once the disk has that, and the trust in the clock.
//! 2. The clock goes on, a day later. The date is there with nobody's help.
//! 3. The clock was set back to a day before the first boot. There is no
//!    date.
//!
//! It logs each boot's floor, and `cargo xtask` compares them.

use aspis_interfaces::aspis::time::{
    control::v1::types::{Problem, StoreState},
    v1::types::State,
};
use aspis_time::{SECOND, Time};

use super::{BEFORE_FLOOR, Control, DAY, READ, Reader, Shown, now};
use crate::{Process, sleep_ms, stay};

/// How often it looks, and for how long at most: the driver reads its clock
/// every 10 s, and a commit has taken 23 s.
const LOOK_MS: u64 = 250;
const LOOKS: u32 = 1_000;
/// How long a call of `now` may take while the disk is written: many times
/// what it takes beside others, and less than such a commit.
const NOW_MS: u64 = 5_000;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut r = Reader::new(p);
    let mut c = Control::new(p, &["confirm"]);
    match p.text("boot") {
        "1" => confirms(p, &mut r, &mut c),
        "2" => goes_on(p, &mut r, &mut c),
        "3" => set_back(p, &mut r, &mut c),
        other => panic!("no boot {other}"),
    }
    say!(p, "the floor is {} now", r.status().floor.seconds());
    p.ready();
    stay()
}

/// Asks until this holds.
fn until(c: &mut Control<'_>, what: &str, holds: impl Fn(&Shown) -> bool) -> Shown {
    for _ in 0..LOOKS {
        let s = c.shown();
        if holds(&s) {
            return s;
        }
        sleep_ms(LOOK_MS);
    }
    panic!("not {what}: {:?}", c.shown());
}

fn confirms(p: &Process<'_, '_>, r: &mut Reader<'_>, c: &mut Control<'_>) {
    let build = r.status().floor;
    let s = until(c, "read", |s| {
        s.store == StoreState::READY && s.time.is_some()
    });
    assert_eq!((s.confirmed, s.durable, s.by_person), (0, 0, 0));
    assert!(
        !s.trusted && !s.trust_stored && s.problem.is_none(),
        "{s:?}"
    );
    assert_eq!(r.now(), Err(State::UNSET));
    let Some(says) = s.time else { return };
    let days = (says.as_nanos() - build.as_nanos()) / i128::from(DAY as u64 * SECOND);
    assert_eq!(days, 30, "{s:?}");

    assert_eq!(c.confirm(says, s.at, false), Ok(1));
    match r.now() {
        Ok((time, _)) => say!(p, "it is {} now", time.seconds()),
        Err(s) => panic!("no time after a confirmation: {s:?}"),
    }
    let (mut calls, mut longest) = (0u32, 0);
    loop {
        let from = now();
        assert!(r.now().is_ok(), "the time went away");
        let took = p.caller.timing.nanoseconds(now() - from);
        longest = longest.max(took / 1_000_000);
        calls += 1;
        let s = c.shown();
        if s.durable == 1 && s.trust_stored {
            break;
        }
        assert!(calls < LOOKS, "the disk doesn't have it: {s:?}");
        sleep_ms(LOOK_MS);
    }
    say!(
        p,
        "{calls} calls of now took {longest} ms at most meanwhile"
    );
    assert!(longest <= NOW_MS, "a call of now waited for the disk");
    say!(p, "the disk has what a person confirmed");
}

fn goes_on(p: &Process<'_, '_>, r: &mut Reader<'_>, c: &mut Control<'_>) {
    let mut t = Time::new(p.caller, p.named(READ));
    let n = match t.wait(now() + 200 * p.caller.timing.hz) {
        Ok(n) => n,
        Err(e) => panic!("no date came: {e:?}"),
    };
    assert_eq!(r.status().state, State::SYNCHRONIZED);
    assert!(n.uncertainty <= 3 * SECOND, "{n:?}");
    let s = c.shown();
    assert_eq!((s.confirmed, s.by_person), (0, 0), "somebody helped");
    assert_eq!((s.store, s.problem), (StoreState::READY, None));
    assert!(s.trusted && s.trust_stored, "{s:?}");
    say!(p, "it is {} now", n.time.seconds());
    say!(p, "the date is there with nobody's help");
}

fn set_back(p: &Process<'_, '_>, r: &mut Reader<'_>, c: &mut Control<'_>) {
    let s = until(c, "before the floor", |s| s.problem.is_some());
    assert_eq!(s.problem, Some(Problem::BEFORE_FLOOR));
    assert_eq!((s.store, s.confirmed), (StoreState::READY, 0));
    assert_eq!(r.now(), Err(State::UNSET));
    assert_eq!(r.status().state, State::UNSET);
    let s = until(c, "read", |s| s.time.is_some());
    let Some(says) = s.time else { return };
    assert!(says < r.status().floor, "{s:?}");
    // Not even a person can say so by mistake.
    assert_eq!(c.confirm(says, s.at, false), Err(BEFORE_FLOOR));
    assert_eq!(r.now(), Err(State::UNSET));
    say!(p, "a clock that was set back gives no time");
}
