// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client of the test with a hardware clock. It logs the date, which
//! `cargo xtask` compares with its own, and then waits for the service's run
//! to end. The next run has no date until the driver has found it, so the
//! next date shows that both work again.
//!
//! With `ahead` in the environment, the clock was set back before the start,
//! to a day before the build. Then this client is the person who says what
//! the date is. The dates that programs get are `ahead` seconds ahead of
//! that, by the service's test hook.

use aspis_interfaces::aspis::time::{control::v1::types::Problem, v1::types::State};
use aspis_rt::slots::CSlot;
use aspis_session::{Kernel, kernel::WaitError};
use aspis_time::client::Error;
use aspis_time::{Now, SECOND, Time};

use super::{Control, DAY, READ, Reader, Truth, now};
use crate::{Process, sleep_ms, stay};

/// How long each wait is at most, in seconds: for a date, and for the end of
/// the service's run. The script's own limit for a step is this long.
const WAITS: u64 = 60;
/// How many times a date is asked for while the service starts again, and how
/// far apart.
const ASKS: u32 = 120;
const ASK_MS: u64 = 500;
/// How far two dates may be apart beside what both say of themselves, in
/// nanoseconds. The host's clock is no better than this.
const LEEWAY: u64 = SECOND;

/// What the person says, in days after the build.
const DAYS: u64 = 30;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    match p.text("ahead") {
        "" => {}
        text => match text.parse() {
            Ok(ahead) => set_back(p, ahead),
            Err(_) => panic!("ahead isn't a number: {text}"),
        },
    }
    let mut t = Time::new(p.caller, p.named(READ));
    let mut ends = watch(p);
    let first = a_date(p, &mut t);
    say!(p, "it is {} now", first.time.seconds());
    p.ready();
    loop {
        wait_for_the_end(p, ends);
        let next = a_date(p, &mut t);
        same_clock(p, first, next);
        ends = watch(p);
        say!(p, "a new run says that it is {} now", next.time.seconds());
    }
}

/// An eventcount of the service's run, which ends with it.
fn watch(p: &Process<'_, '_>) -> CSlot {
    Reader::new(p).changed()
}

/// A date that the hardware clock stands behind.
fn a_date(p: &Process<'_, '_>, t: &mut Time<'_, aspis_session::Rt>) -> Now {
    let hz = p.caller.timing.hz;
    for _ in 0..ASKS {
        match t.wait(now() + WAITS * hz) {
            Ok(n) => {
                let state = Reader::new(p).status().state;
                assert_eq!(state, State::SYNCHRONIZED);
                assert!(n.uncertainty <= 3 * SECOND, "{n:?}");
                return n;
            }
            Err(e @ Error::NoTime(_)) => panic!("no date came: {e:?}"),
            // The service isn't back yet.
            Err(_) => sleep_ms(ASK_MS),
        }
    }
    panic!("the service doesn't come back");
}

fn wait_for_the_end(p: &Process<'_, '_>, ends: CSlot) {
    let k = &p.caller.kernel;
    // Its count can't be read once it is gone.
    while let Some(seen) = k.count(ends) {
        match k.wait_count(ends, seen + 1, None) {
            Ok(_) => {}
            Err(WaitError::Other) => break,
            Err(e) => panic!("the wait for the service's end: {e:?}"),
        }
    }
    p.caller.space.discard(k, ends);
}

/// Whether the second date is the first, moved on by the count.
fn same_clock(p: &Process<'_, '_>, first: Now, next: Now) {
    let passed = p.caller.timing.nanoseconds(next.at - first.at);
    let off = next.time.as_nanos() - first.time.as_nanos() - i128::from(passed);
    let most = first.uncertainty + next.uncertainty + LEEWAY;
    assert!(off.unsigned_abs() <= most.into(), "{first:?}, {next:?}");
}

/// The hardware clock says a day before the build, which nobody believes,
/// though the test's hook vouches for it. A person says the date. From then
/// on the clock is right with what the person added to it.
fn set_back(p: &Process<'_, '_>, ahead: i64) -> ! {
    let mut r = Reader::new(p);
    let mut c = Control::new(p, &["confirm"]);
    // The next reading after this count.
    let reading = |c: &mut Control<'_>, after: u64| {
        for _ in 0..ASKS {
            let s = c.shown();
            if s.time.is_some() && s.at > after {
                return s;
            }
            sleep_ms(ASK_MS);
        }
        panic!("the clock's driver hands in nothing");
    };
    let s = reading(&mut c, 0);
    assert_eq!((s.problem, s.confirmed), (Some(Problem::BEFORE_FLOOR), 0));
    assert_eq!(r.now(), Err(State::UNSET));
    let build = r.status().floor;
    assert!(s.time.is_some_and(|t| t < build), "{s:?}");
    say!(p, "a clock that was set back gives no time");

    let day = match build.plus(DAYS * DAY as u64 * SECOND) {
        Ok(day) => day,
        Err(e) => panic!("no date: {e:?}"),
    };
    let truth = Truth::new(p, day);
    let at = now();
    assert_eq!(c.confirm(truth.at(at, 0), at, false), Ok(1));
    let mut holds = |when: &str| {
        let from = now();
        match r.now() {
            Ok((time, off)) => {
                let to = now();
                // What programs get is ahead of what the person said.
                let low = truth.at(from, ahead).as_nanos() - i128::from(off + LEEWAY);
                let high = truth.at(to, ahead).as_nanos() + i128::from(off + LEEWAY);
                let time = time.as_nanos();
                assert!((low..=high).contains(&time), "{when}: a wrong date: {time}");
            }
            Err(s) => panic!("{when}: no time: {s:?}"),
        }
    };
    holds("at once");
    // The next reading agrees, and so the clock is trusted from now on.
    let s = reading(&mut c, at);
    assert!(s.trusted && s.problem.is_none(), "{s:?}");
    assert_eq!((s.confirmed, s.by_person), (1, 1));
    holds("after the next reading");
    say!(p, "a person puts it right");
    p.ready();
    stay()
}
