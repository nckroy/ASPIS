// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the time service tells the root server and the log, and when.
//!
//! **Only what changed, and little at once.** A driver that lies can have the
//! clock jump and come back with each reading. Each report is a call to the
//! root server, which serves every process with a small share, and whoever
//! asks for the date waits meanwhile. So after a report nothing more is said
//! for [`GAP`], and then only how things are by that time. The first one is
//! due at once.
//!
//! A line of the log goes with it. It never holds a date or a number that a
//! caller chose.

use core::fmt;

use aspis_interfaces::aspis::{
    manager::v1::types::{Status as Doing, WaitingFor},
    time::{
        control::v1::types::{NetworkState, Problem, StoreState},
        v1::types::State,
    },
};

use crate::{
    SECOND,
    clock::{Shown, Status, Voucher},
};

/// The least time from the end of one report to the next.
pub const GAP: u64 = 5 * SECOND;
/// How long the root server may take with one.
pub const REPORT: u64 = 2 * SECOND;

/// How the clock is, for people. Its text is the line for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    pub state: State,
    trusted: bool,
    problem: Option<Problem>,
    store: StoreState,
    confirmed: u64,
    voucher: Option<Voucher>,
    network: NetworkState,
}

impl Told {
    pub fn new(status: &Status, clock: &Shown) -> Told {
        Told {
            state: status.state,
            trusted: clock.trusted,
            problem: clock.problem,
            store: clock.store,
            confirmed: clock.confirmed,
            voucher: clock.voucher,
            network: clock.network,
        }
    }

    /// What to report: how the service does, a number of its own, which is
    /// the state's, and whom it waits for.
    pub fn report(&self) -> (Doing, u32, Option<WaitingFor>) {
        let (doing, waits) = match self.state {
            State::SYNCHRONIZED | State::HOLDOVER => (Doing::RUNNING, None),
            State::UNSET => (Doing::WAITING, Some(WaitingFor::OPERATOR)),
            _ => (Doing::DEGRADED, None),
        };
        (doing, self.state.0.into(), waits)
    }
}

fn state(s: State) -> &'static str {
    match s {
        State::UNSET => "unset",
        State::SYNCHRONIZED => "synchronized",
        State::HOLDOVER => "in holdover",
        State::UNSYNCHRONIZED => "unsynchronized",
        _ => "in an unknown state",
    }
}

fn problem(p: Problem) -> &'static str {
    match p {
        Problem::BEFORE_FLOOR => "it is before the floor",
        Problem::FAR_AHEAD => "it is far ahead of the floor",
        Problem::JUMPED => "it jumped",
        Problem::NETWORK_DIFFERS => "public time servers differ",
        Problem::REALM_DIFFERS => "the realm differs",
        _ => "it has an unknown problem",
    }
}

fn store(s: StoreState) -> &'static str {
    match s {
        StoreState::LOADING => "is being read",
        StoreState::NO_IDENTITY => "has no place",
        StoreState::FAILING => "can't be read or written",
        StoreState::READY => "is kept",
        _ => "is in an unknown state",
    }
}

fn network(n: NetworkState) -> Option<&'static str> {
    Some(match n {
        NetworkState::OFF => "nobody is asked",
        NetworkState::TRYING => "asking",
        NetworkState::NO_ADDRESS => "no address",
        NetworkState::NO_NAME_SERVER => "no name server",
        NetworkState::NO_ANSWER => "too few answers",
        NetworkState::DISAGREE => "they disagree",
        NetworkState::AGREED => "they agreed",
        NetworkState::REFUSED => "they agreed, and were refused",
        NetworkState::REALM => "not asked, the realm is",
        _ => return None,
    })
}

impl fmt::Display for Told {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the clock is {}", state(self.state))?;
        let by = match self.voucher {
            None => ", nobody vouched for it in this run",
            Some(Voucher::Person) => ", a person vouched last",
            Some(Voucher::Servers) => ", public time servers vouched last",
            Some(Voucher::Realm) => ", the realm vouched last",
            Some(Voucher::RealmAgreed) => ", the realm agreed last",
        };
        f.write_str(by)?;
        // An agreement of the realm's has no number of its own.
        if !matches!(self.voucher, None | Some(Voucher::RealmAgreed)) {
            write!(f, " (number {})", self.confirmed)?;
        }
        let trust = if self.trusted { "is" } else { "isn't" };
        write!(f, "; the hardware clock {trust} trusted")?;
        if let Some(p) = self.problem {
            write!(f, ", {}", problem(p))?;
        }
        write!(f, "; the record {}", store(self.store))?;
        if let Some(n) = network(self.network) {
            write!(f, "; public time servers: {n}")?;
        }
        Ok(())
    }
}

/// What to say now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Say {
    /// The line for the log.
    pub line: Told,
    /// Whether the root server is to hear of it: the state is another one
    /// than it knows.
    pub report: bool,
}

/// What was said, and when more may be. Moments are nanoseconds of the
/// node's count.
#[derive(Clone, Debug, Default)]
pub struct Reports {
    logged: Option<Told>,
    reported: Option<State>,
    /// Nothing is said before this.
    next: u64,
}

impl Reports {
    /// Nothing was said yet.
    pub fn new() -> Reports {
        Reports::default()
    }

    /// When there is something to say of this. None if it is all known.
    pub fn due(&self, is: &Told) -> Option<u64> {
        let known = self.logged == Some(*is) && self.reported == Some(is.state);
        (!known).then_some(self.next)
    }

    /// What to say of this, if that is due.
    pub fn take(&self, is: &Told, now: u64) -> Option<Say> {
        self.due(is).filter(|at| *at <= now).map(|_| Say {
            line: *is,
            report: self.reported != Some(is.state),
        })
    }

    /// It was said, and that ended at `now`. `taken` is whether the root
    /// server took the report, if there was one. If not, it is due again
    /// after the same time. A line that the log refused isn't written again.
    pub fn said(&mut self, what: &Say, taken: bool, now: u64) {
        self.logged = Some(what.line);
        if what.report && taken {
            self.reported = Some(what.line.state);
        }
        self.next = now.saturating_add(GAP);
    }
}
