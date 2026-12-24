// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Time`], a program's client of the time service (`aspis.time/1`).
//!
//! **An answer grows old on its way.** [`Time::now`] reads the count before
//! and after its call, and the service gave its answer somewhere between. So
//! it adds half of the trip to the time, and half to the uncertainty. An
//! answer whose trip took over [`LONGEST_TRIP`] is thrown away.
//!
//! **One session is kept.** When it is gone, as after a restart of the
//! service, each call makes one new bind, and no more.
//!
//! **Everything ends.** Each call takes a deadline, a value of the node's
//! count, and the deadline of the request that the thread serves bounds it
//! too. [`Time::now`] makes at most [`TRIES`] calls that are answered
//! slowly, and [`Time::wait`] asks in at most [`ROUNDS`] rounds.
//!
//! A date is for dates. It may step back a little from one answer to the
//! next, so whoever measures a duration uses the count.

use aspis_interfaces::aspis::time::v1::{self as time, errors, methods, types::State};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, NotBound, Session, Until, Want, kernel::WaitError};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    error::{CallError, Outcome, RpcError},
    rpc::v1::types::IndeterminateCause,
    view::Unknown,
};

use crate::{Date, SECOND};

/// The longest trip of an answer that is used.
pub const LONGEST_TRIP: u64 = SECOND;
/// How many slow answers [`Time::now`] throws away before it gives up.
pub const TRIES: u32 = 3;
/// How many times [`Time::wait`] asks, at most, before it only sleeps.
pub const ROUNDS: u32 = 64;
/// The least leeway: what [`leeway`] gives for a clock that is sure.
pub const LEAST_LEEWAY: u64 = 5 * SECOND;
/// The most leeway.
pub const MOST_LEEWAY: u64 = 60 * SECOND;

/// The client's name in the service's log.
const LABEL: &str = "aspis-time";

/// An answer of the service, without what this client doesn't know of it.
type Reply = methods::now::Reply<'static>;

/// The date at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    pub time: Date,
    /// How far `time` may be from what the realm's administrator vouched
    /// for, on either side, in nanoseconds. It isn't measured against true
    /// UTC (`aspis.time/1`).
    pub uncertainty: u64,
    /// How far from its source the time is: 0 if somebody vouched for it on
    /// this node, 1 if it is the realm's.
    pub hops: u8,
    /// The node's count that this holds at.
    pub at: u64,
}

/// A call that failed, or a bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub outcome: Outcome,
    /// The system error's name. None for one that this client doesn't know,
    /// and for a session that lacks a right it needs.
    pub error: Option<&'static str>,
}

/// Why there is no date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The service has no time that may be relied on, and says how it is
    /// doing.
    NoTime(State),
    /// Each of [`TRIES`] answers took over [`LONGEST_TRIP`].
    Slow,
    /// The service answered with something that is no date.
    NotADate,
    /// The bind failed.
    Bind(Failure),
    /// The call failed, on a session that is still there or that was new.
    Call(Failure),
    /// The thread was canceled while it waited.
    Canceled,
}

/// How a call on the session ended, if not with an answer.
enum Ended {
    NoTime(State),
    /// The session, or the service's run that had it, is gone.
    Gone(Failure),
    Failed(Failure),
}

impl Ended {
    fn of(e: &CallError<'_, errors::Error<'_>>) -> Ended {
        if let Some(errors::Error::NoTime(d)) = e.app() {
            return Ended::NoTime(d.state);
        }
        let failure = Failure {
            outcome: e.outcome,
            error: e.rpc().and_then(|e| e.name()),
        };
        match e.rpc() {
            Some(RpcError::SessionEnded(_)) => Ended::Gone(failure),
            // The methods change nothing, so asking twice does no harm.
            Some(RpcError::Indeterminate(d)) if d.cause == IndeterminateCause::SERVER_EXITED => {
                Ended::Gone(failure)
            }
            _ => Ended::Failed(failure),
        }
    }
}

impl From<Ended> for Error {
    fn from(e: Ended) -> Error {
        match e {
            Ended::NoTime(state) => Error::NoTime(state),
            Ended::Gone(f) | Ended::Failed(f) => Error::Call(f),
        }
    }
}

/// A client of the time service (module docs).
#[derive(Debug)]
pub struct Time<'a, K: Kernel> {
    caller: Caller<'a, K>,
    grant: CSlot,
    session: Option<time::Client<Session<'a, K>>>,
    /// The session's `changed`, once [`Time::wait`] has asked for it. It is
    /// of the same run of the service as the session.
    changed: Option<CSlot>,
}

impl<'a, K: Kernel> Time<'a, K> {
    /// Over a bind grant on the time service with the group `read`, which
    /// stays the caller's. Nothing is called yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot) -> Self {
        Time {
            caller: caller.clone(),
            grant,
            session: None,
            changed: None,
        }
    }

    /// The date now, asked before the count reaches `deadline`.
    pub fn now(&mut self, deadline: u64) -> Result<Now, Error> {
        let mut bound = self.bind_if_gone(deadline)?;
        let mut slow = 0_u32;
        // Each pass counts a slow answer or uses up the one new bind.
        for _ in 0..=TRIES {
            let before = self.caller.kernel.now();
            let ended = match self.ask(deadline) {
                Ok(reply) => {
                    let at = self.caller.kernel.now();
                    let trip = self.caller.timing.nanoseconds(at.saturating_sub(before));
                    if trip <= LONGEST_TRIP {
                        return arrived(reply, trip, at);
                    }
                    slow = slow.saturating_add(1);
                    if slow >= TRIES {
                        break;
                    }
                    continue;
                }
                Err(e) => e,
            };
            let gone = matches!(ended, Ended::Gone(_));
            if gone {
                self.forget();
            }
            if !gone || bound {
                return Err(ended.into());
            }
            bound = self.bind_if_gone(deadline)?;
        }
        Err(Error::Slow)
    }

    /// The date, as soon as there is one. When there is none before the
    /// count reaches `deadline`, it returns then, with what the service said
    /// last.
    ///
    /// A restart of the service in between doesn't end it. A call or a bind
    /// that fails otherwise does, at once: whether to go on is the caller's
    /// to say.
    pub fn wait(&mut self, deadline: u64) -> Result<Now, Error> {
        let k = self.caller.kernel.clone();
        let limit = k.served_deadline().map_or(deadline, |d| d.min(deadline));
        let mut last = Error::NoTime(State::UNSET);
        for _ in 0..ROUNDS {
            // The count first: a change after it ends the wait below.
            let seen = self.changed(limit)?.map(|ec| (ec, k.count(ec)));
            match self.now(limit) {
                Err(e @ Error::NoTime(_)) => last = e,
                // It took its time, and the next may be faster.
                Err(e @ Error::Slow) => {
                    last = e;
                    continue;
                }
                end => return end,
            }
            let Some((ec, count)) = seen.filter(|(ec, _)| self.changed == Some(*ec)) else {
                // `now` made a new session. The next round asks for its
                // eventcount.
                continue;
            };
            let Some(count) = count else {
                self.forget();
                continue;
            };
            match k.wait_count(ec, count.saturating_add(1), Some(limit)) {
                Ok(_) => {}
                Err(WaitError::TimedOut) => return Err(last),
                Err(WaitError::Canceled) => return Err(Error::Canceled),
                // The service's run has ended, and its eventcount with it.
                Err(WaitError::Other) => self.forget(),
            }
        }
        // A service that changes this often without having a time gets no
        // more calls.
        if k.sleep_until(limit) {
            Err(last)
        } else {
            Err(Error::Canceled)
        }
    }

    /// Makes a session if there is none. True when it did.
    fn bind_if_gone(&mut self, deadline: u64) -> Result<bool, Error> {
        if self.session.is_some() {
            return Ok(false);
        }
        let groups = ["read".into()];
        let want = Want {
            groups: Some(&groups),
            ..Want::all(&time::META, LABEL)
        };
        let mut binder = Binder::new(&self.caller, self.grant);
        let bound = binder.bind(&want, Until::At(deadline));
        let channel = bound.map_err(|e| {
            Error::Bind(match e {
                NotBound::Call(e) => Failure {
                    outcome: e.outcome,
                    error: e.rpc().and_then(|e| e.name()),
                },
                NotBound::Short { .. } => Failure {
                    outcome: Outcome::Refused,
                    error: None,
                },
            })
        })?;
        self.session = Some(time::Client { channel });
        Ok(true)
    }

    /// Lets go of the session, and of what came with it.
    fn forget(&mut self) {
        if let Some(ec) = self.changed.take() {
            self.caller.space.discard(&self.caller.kernel, ec);
        }
        // Its drop closes it.
        self.session = None;
    }

    /// One call of `now`, on the session that is there.
    fn ask(&mut self, deadline: u64) -> Result<Reply, Ended> {
        let req = methods::now::Request {
            unknown_: Unknown::default(),
        };
        let client = self.session.as_mut().ok_or(NO_SESSION)?;
        let r = client.now(&options(deadline), req);
        r.map(|r| Reply {
            unknown_: Unknown::default(),
            ..r
        })
        .map_err(|e| Ended::of(&e))
    }

    /// The eventcount of the session's changes, with a new bind if the
    /// session is gone. None when it is gone once more.
    fn changed(&mut self, deadline: u64) -> Result<Option<CSlot>, Error> {
        if self.changed.is_some() {
            return Ok(self.changed);
        }
        let bound = self.bind_if_gone(deadline)?;
        let req = methods::wait_points::Request {
            unknown_: Unknown::default(),
        };
        let client = self.session.as_mut().ok_or(NO_SESSION)?;
        let got = match client.wait_points(&options(deadline), req) {
            Ok(WithCaps { reply, mut caps }) => Ok(caps.take(reply.changed)),
            Err(e) => Err(Ended::of(&e)),
        };
        match got {
            Ok(ec) => {
                self.changed = ec;
                Ok(ec)
            }
            // The round that follows binds again, unless this was new.
            Err(Ended::Gone(_)) if !bound => {
                self.forget();
                Ok(None)
            }
            Err(e) => {
                // One that only took too long is still good.
                if matches!(e, Ended::Gone(_)) {
                    self.forget();
                }
                Err(e.into())
            }
        }
    }
}

impl<K: Kernel> Drop for Time<'_, K> {
    fn drop(&mut self) {
        self.forget();
    }
}

/// What a call without a session gets. None is made: the session was bound
/// just before.
const NO_SESSION: Ended = Ended::Gone(Failure {
    outcome: Outcome::Refused,
    error: Some("session_ended"),
});

fn options(deadline: u64) -> CallOptions {
    CallOptions::new(Until::At(deadline).deadline())
}

/// An answer that took `trip` nanoseconds, as it stands at the count `at`.
fn arrived(reply: Reply, trip: u64, at: u64) -> Result<Now, Error> {
    let half = trip / 2;
    // The larger half, so that the two reach from no delay to all of it.
    let rest = trip.saturating_sub(half);
    let time = Date::try_from(reply.time).and_then(|t| t.plus(half));
    Ok(Now {
        time: time.map_err(|_| Error::NotADate)?,
        uncertainty: reply.uncertainty.saturating_add(rest),
        hops: reply.hops,
        at,
    })
}

/// How much a token's times may be off, for a clock this unsure: from 5 to
/// 60 seconds. A certificate's validity gets none: it starts early, and is
/// renewed long before it ends.
pub const fn leeway(uncertainty: u64) -> u64 {
    if uncertainty < LEAST_LEEWAY {
        LEAST_LEEWAY
    } else if uncertainty > MOST_LEEWAY {
        MOST_LEEWAY
    } else {
        uncertainty
    }
}
