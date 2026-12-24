// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service's clients, over `aspis.time/1` and
//! `aspis.time.control/1` (C34a; ADR 0088). [`t_clock`] is the client of the
//! test with a hardware clock, [`t_kept`] of the one with a disk too, and
//! [`t_date`] and [`t_servers`] of the ones whose date comes from time servers.
//! The others' has none: [`t_admin`] plays one, and the person who vouches for
//! it.
//!
//! Each behavior is a module, which panics if what it finds isn't right. The
//! only dates are counted from the service's own build date, which its floor
//! is at the start.

pub mod t_admin;
pub mod t_clock;
pub mod t_date;
pub mod t_flood;
pub mod t_kept;
pub mod t_network;
pub mod t_no_role;
pub mod t_read;
pub mod t_servers;
pub mod t_wait;

use aspis_interfaces::aspis::time::{
    control::v1::{self as control, errors::Error, methods as m, types},
    v1::{self as time, types::State},
};
use aspis_rt::slots::CSlot;
use aspis_rt::time as count;
use aspis_session::{Rt, Session};
use aspis_time::{Date, SECOND};
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::error::CallError;
use idl_rt::view::Unknown;

use crate::randomness::{again, bound};
use crate::{Process, opts, sleep_ms};

/// The grants' names in the boot test's table.
const READ: &str = "time";
const CONTROL: &str = "control";

const DAY: i64 = 86_400;

/// The node's count.
fn now() -> u64 {
    match count::now() {
        Ok(n) => n,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// A date, and how it goes on with the count.
#[derive(Clone, Copy)]
struct Truth {
    date: Date,
    at: u64,
    hz: u64,
}

impl Truth {
    fn new(p: &Process<'_, '_>, date: Date) -> Truth {
        Truth {
            date,
            at: now(),
            hz: p.caller.timing.hz,
        }
    }

    /// The date at a count, on a clock that is `ahead` seconds ahead.
    fn at(&self, count: u64, ahead: i64) -> Date {
        let since = u128::from(count.saturating_sub(self.at)) * u128::from(SECOND);
        let passed = i128::try_from(since / u128::from(self.hz)).unwrap_or(0);
        let ahead = i128::from(ahead) * i128::from(SECOND);
        match Date::from_nanos(self.date.as_nanos() + passed + ahead) {
            Ok(d) => d,
            Err(e) => panic!("no date: {e:?}"),
        }
    }

    /// Whether an answer that was given between two counts holds.
    fn holds(&self, (from, to): (u64, u64), (time, uncertainty): (Date, u64)) -> bool {
        let time = time.as_nanos();
        let off = i128::from(uncertainty);
        self.at(from, 0).as_nanos() - off <= time && time <= self.at(to, 0).as_nanos() + off
    }
}

/// What `status` says.
struct Status {
    state: State,
    guess: Option<(Date, u64)>,
    floor: Date,
}

fn date<D: TryInto<Date>>(d: D) -> Date {
    match d.try_into() {
        Ok(d) => d,
        Err(_) => panic!("the service answered with no date"),
    }
}

/// Speaks `aspis.time/1`.
struct Reader<'p>(time::Client<Session<'p, Rt>>);

impl<'p> Reader<'p> {
    fn new(p: &Process<'p, '_>) -> Reader<'p> {
        let channel = bound(p, READ, &time::META, Some(&["read".into()]));
        Reader(time::Client { channel })
    }

    /// The date and its uncertainty, or the state.
    fn now(&mut self) -> Result<(Date, u64), State> {
        let mut o = opts();
        loop {
            let unknown_ = Unknown::default();
            let request = time::methods::now::Request { unknown_ };
            o = match self.0.now(&o, request) {
                Ok(r) => return Ok((date(r.time), r.uncertainty)),
                Err(e) => match e.app() {
                    Some(time::errors::Error::NoTime(d)) => return Err(d.state),
                    None => again(&e),
                    _ => panic!("now: {e:?}"),
                },
            };
        }
    }

    fn status(&mut self) -> Status {
        let mut o = opts();
        loop {
            let unknown_ = Unknown::default();
            o = match self
                .0
                .status(&o, time::methods::status::Request { unknown_ })
            {
                Ok(r) => {
                    let guess = match (r.time, r.uncertainty) {
                        (Some(t), Some(u)) => Some((date(t), u)),
                        (None, None) => None,
                        _ => panic!("half a guess"),
                    };
                    return Status {
                        state: r.state,
                        guess,
                        floor: date(r.floor),
                    };
                }
                Err(e) => again(&e),
            };
        }
    }
}

impl Reader<'_> {
    /// The eventcount that advances when something changed.
    fn changed(&mut self) -> CSlot {
        let mut o = opts();
        loop {
            let unknown_ = Unknown::default();
            let request = time::methods::wait_points::Request { unknown_ };
            o = match self.0.wait_points(&o, request) {
                Ok(WithCaps { reply, mut caps }) => match caps.take(reply.changed) {
                    Some(s) => return s,
                    None => panic!("the eventcount is missing"),
                },
                Err(e) => again(&e),
            };
        }
    }
}

/// How often [`until`] looks, and how many times at most: the driver reads its
/// clock every 10 s, a commit has taken 23 s, and a round of time servers may
/// take 240 s.
const LOOK_MS: u64 = 250;
const LOOKS: u32 = 1_000;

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

/// How a call of the control interface ended without an answer: the number of
/// the interface's error, or the name of the system's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum No {
    App(u16),
    Rpc(&'static str),
}

const NOT_A_CLOCK: No = No::App(1);
const BEFORE_BUILD: No = No::App(3);
const BEFORE_FLOOR: No = No::App(4);
const PERSON_DIFFERS: No = No::App(10);
const BAD_STATE: No = No::App(11);
const NOT_GRANTED: No = No::Rpc("method_not_granted");

/// The error, or the options to send the request again: it is the same one,
/// and is done once.
fn no(e: &CallError<'_, Error<'_>>) -> Result<CallOptions, No> {
    match (e.app(), e.rpc().and_then(|e| e.name())) {
        (Some(e), _) => Err(No::App(e.code())),
        (None, Some(name)) if name != "indeterminate" => Err(No::Rpc(name)),
        _ => Ok(again(e)),
    }
}

/// What `clock` says, as far as this test looks at it.
#[derive(Clone, Copy, Debug)]
struct Shown {
    time: Option<Date>,
    at: u64,
    trusted: bool,
    trust_stored: bool,
    problem: Option<types::Problem>,
    store: types::StoreState,
    confirmed: u64,
    durable: u64,
    by_person: u64,
    network: types::NetworkState,
}

/// Speaks `aspis.time.control/1`.
struct Control<'p>(control::Client<Session<'p, Rt>>);

impl<'p> Control<'p> {
    fn new(p: &Process<'p, '_>, groups: &[&str]) -> Control<'p> {
        let mut names = [const { idl_rt::view::Str::Borrowed("") }; 3];
        for (to, g) in names.iter_mut().zip(groups) {
            *to = (*g).into();
        }
        let names = names.get(..groups.len());
        let channel = bound(p, CONTROL, &control::META, names);
        Control(control::Client { channel })
    }

    /// Hands in a reading that says this date at this count, and is exact.
    fn submit(&mut self, says: Date, at: u64) -> Result<(), No> {
        let mut o = opts();
        loop {
            let request = m::submit::Request {
                earliest: says.into(),
                width: 0,
                before: at,
                after: at,
                unknown_: Unknown::default(),
            };
            o = match self.0.submit(&o, request) {
                Ok(_) => return Ok(()),
                Err(e) => no(&e)?,
            };
        }
    }

    fn confirm(&mut self, time: Date, at: u64, go_back: bool) -> Result<u64, No> {
        let mut o = opts();
        loop {
            let request = m::confirm::Request {
                time: time.into(),
                at,
                go_back,
                unknown_: Unknown::default(),
            };
            o = match self.0.confirm(&o, request) {
                Ok(r) => return Ok(r.number),
                Err(e) => no(&e)?,
            };
        }
    }

    fn agreed(&mut self, time: Date, at: u64) -> Result<u64, No> {
        let mut o = opts();
        loop {
            let request = m::agreed::Request {
                time: time.into(),
                uncertainty: SECOND / 2,
                at,
                unknown_: Unknown::default(),
            };
            o = match self.0.agreed(&o, request) {
                Ok(r) => return Ok(r.number),
                Err(e) => no(&e)?,
            };
        }
    }

    fn trying(&mut self, what: types::NetworkState) -> Result<(), No> {
        let mut o = opts();
        loop {
            let unknown_ = Unknown::default();
            o = match self.0.trying(&o, m::trying::Request { what, unknown_ }) {
                Ok(_) => return Ok(()),
                Err(e) => no(&e)?,
            };
        }
    }

    fn clock(&mut self) -> Result<Shown, No> {
        let mut o = opts();
        loop {
            let unknown_ = Unknown::default();
            o = match self.0.clock(&o, m::clock::Request { unknown_ }) {
                Ok(r) => {
                    return Ok(Shown {
                        time: r.time.map(date),
                        at: r.at,
                        trusted: r.trusted,
                        trust_stored: r.trust_stored,
                        problem: r.problem,
                        store: r.store,
                        confirmed: r.confirmed,
                        durable: r.durable,
                        by_person: r.by_person,
                        network: r.network,
                    });
                }
                Err(e) => no(&e)?,
            };
        }
    }

    /// The same, for one who may ask.
    fn shown(&mut self) -> Shown {
        match self.clock() {
            Ok(s) => s,
            Err(e) => panic!("clock: {e:?}"),
        }
    }
}
