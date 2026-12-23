// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A session with the entropy service that is bound when it is needed, and
//! bound again when it is gone.
//!
//! A server that runs on its callers' time takes long when a caller has
//! little: the caller's budget ends in the middle, the call comes back
//! without an answer, and the runtime sends it again three times. This sends
//! it again after that too, until the limit.

use core::fmt;

use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, NotBound, Session, Until, Want};
use idl_rt::channel::{CallOptions, Sent};
use idl_rt::error::{CallError, Disposition, ErrorKind, RpcError};
use idl_rt::meta::InterfaceMeta;
use idl_rt::view::Str;

/// How often one request goes to the service at most, and how often
/// [`Random`](crate::Random) asks in one slice. So no fault of the service
/// can have a client ask without end.
pub const ROUNDS: u32 = 64;

/// How long a request waits before it is made anew, when the service was
/// gone or had no room: a fiftieth of a second.
const PAUSES_A_SECOND: u64 = 50;

/// What a refused request waits for (`aspis.entropy`, `waits`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waits {
    /// The generator's first seed.
    Gate,
    /// 256 bits from physical sources alone.
    Physical,
    /// The full reseed after a restore.
    Reseed,
}

/// Why nothing was drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The service refused: it can't answer yet. Ask again once what it
    /// waits for is there.
    NotYet(Waits),
    /// It refused the length: 0, or more than `largest`.
    BadLength { largest: u32 },
    /// No answer came before the limit, or none that is newer than the last
    /// restore. The service may be there still.
    Late,
    /// The service can't be reached, won't have this client, or gives an
    /// answer that is none.
    Gone,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::NotYet(Waits::Gate) => "the entropy service waits for its first seed",
            Error::NotYet(Waits::Physical) => "the entropy service waits for a physical source",
            Error::NotYet(Waits::Reseed) => "the entropy service waits for its reseed",
            Error::BadLength { .. } => "the entropy service refused the length",
            Error::Late => "the entropy service didn't answer in time",
            Error::Gone => "the entropy service is gone",
        })
    }
}

/// What one try to call the service came to.
pub(crate) enum Try {
    /// Nothing changes that, or the caller has to know of it.
    End(Error),
    /// The same request is sent again.
    Again(Sent),
    /// The request is made anew, after a pause.
    Anew,
    /// The session is over. Another is bound, after a pause.
    Over,
}

impl Try {
    /// What an error means that isn't the interface's own.
    pub fn of<E>(e: &CallError<'_, E>) -> Try {
        match (&e.kind, e.sent) {
            (ErrorKind::Rpc(RpcError::Indeterminate(_)), Some(sent)) => Try::Again(sent),
            (ErrorKind::Rpc(RpcError::DeadlinePassed(_)), _) => Try::End(Error::Late),
            (ErrorKind::Rpc(RpcError::Indeterminate(_) | RpcError::Unreachable(_)), _) => Try::Over,
            (ErrorKind::Rpc(RpcError::Canceled(_)), _) => Try::Anew,
            (ErrorKind::Rpc(_), _) if e.disposition == Disposition::LATER => Try::Anew,
            (ErrorKind::Rpc(_), _) if e.disposition == Disposition::REBIND => Try::Over,
            _ => Try::End(Error::Gone),
        }
    }
}

/// The session, with what it takes to bind it. `C` is its generated client.
pub(crate) struct Link<'a, K: Kernel, C> {
    pub caller: Caller<'a, K>,
    grant: CSlot,
    interface: &'static InterfaceMeta,
    groups: Option<&'a [Str<'a>]>,
    /// The process's name in the service's log.
    label: &'a str,
    client: fn(Session<'a, K>) -> C,
    session: Option<C>,
    /// Counts the sessions, so that what came from an earlier one is known.
    pub bound: u64,
}

impl<'a, K: Kernel, C> Link<'a, K, C> {
    pub fn new(
        caller: &Caller<'a, K>,
        grant: CSlot,
        interface: &'static InterfaceMeta,
        groups: Option<&'a [Str<'a>]>,
        label: &'a str,
        client: fn(Session<'a, K>) -> C,
    ) -> Self {
        Link {
            caller: caller.clone(),
            grant,
            interface,
            groups,
            label,
            client,
            session: None,
            bound: 0,
        }
    }

    fn bind(&mut self, by: u64) -> Result<(), Try> {
        let mut binder = Binder::new(&self.caller, self.grant);
        let want = Want {
            groups: self.groups,
            ..Want::all(self.interface, self.label)
        };
        match binder.bind(&want, Until::At(by)) {
            Ok(session) => {
                self.session = Some((self.client)(session));
                self.bound += 1;
                Ok(())
            }
            // The binder was borrowed, so the same bind can't be sent again
            // through a new one. A session that nobody got ends with the
            // grant.
            Err(NotBound::Call(e)) => Err(match Try::of(&e) {
                Try::Again(_) => Try::Anew,
                t => t,
            }),
            Err(NotBound::Short { .. }) => Err(Try::End(Error::Gone)),
        }
    }

    /// The count `ms` milliseconds from now.
    pub fn within(&self, ms: u64) -> u64 {
        let counts = u128::from(ms) * u128::from(self.caller.timing.hz) / 1_000;
        let counts = u64::try_from(counts).unwrap_or(u64::MAX);
        self.caller.kernel.now().saturating_add(counts)
    }

    /// Has `once` make a request until it is answered or refused, and no
    /// longer than until `by`.
    pub fn ask<T>(
        &mut self,
        by: u64,
        mut once: impl FnMut(&mut C, &CallOptions) -> Result<T, Try>,
    ) -> Result<T, Error> {
        let kernel = self.caller.kernel.clone();
        let new = CallOptions::new(Until::At(by).deadline());
        let mut opts = new;
        for _ in 0..ROUNDS {
            if kernel.now() >= by {
                return Err(Error::Late);
            }
            let tried = match &mut self.session {
                Some(client) => once(client, &opts),
                None => match self.bind(by) {
                    Ok(()) => continue,
                    Err(t) => Err(t),
                },
            };
            opts = match tried {
                Ok(v) => return Ok(v),
                Err(Try::End(e)) => return Err(e),
                Err(Try::Again(sent)) => {
                    opts = CallOptions::again(sent);
                    continue;
                }
                Err(Try::Anew) => new,
                Err(Try::Over) => {
                    self.session = None;
                    new
                }
            };
            let pause = self.caller.timing.hz.div_ceil(PAUSES_A_SECOND);
            kernel.sleep_until(kernel.now().saturating_add(pause).min(by));
        }
        Err(Error::Gone)
    }

    /// Gives the session up. The next request binds another.
    pub fn end(&mut self) {
        self.session = None;
    }
}
