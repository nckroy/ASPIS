// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A session that is bound when it is needed, and again once it has ended.

use aspis_keys::world::{StoreError, Time};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Session, Until, Want};
use idl_rt::channel::CallOptions;
use idl_rt::error::{CallError, Disposition, ErrorKind, Outcome, RpcError};
use idl_rt::meta::InterfaceMeta;

const SECOND: u128 = 1_000_000_000;

/// The time now, on the clock that this crate's limits are measured with: the
/// node's virtual count, in nanoseconds.
pub fn now<K: Kernel>(caller: &Caller<'_, K>) -> Time {
    let count = u128::from(caller.kernel.now());
    let nanos = count * SECOND / u128::from(caller.timing.hz.max(1));
    Time(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// A time as a count of the node's virtual counter.
pub(crate) fn count<K: Kernel>(caller: &Caller<'_, K>, time: Time) -> u64 {
    caller.timing.counts(time.0)
}

/// What a call that failed leaves.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Undone {
    pub error: StoreError,
    /// The session is of no use any more.
    over: bool,
}

impl Undone {
    /// An answer that is none.
    pub const UNUSABLE: Undone = Undone {
        error: StoreError::Unknown,
        over: false,
    };

    /// What an error says. `named` gives the meaning of the interface's own,
    /// unless an earlier send of the same call may have run.
    pub fn of<E>(e: &CallError<'_, E>, named: impl FnOnce(&E) -> StoreError) -> Undone {
        let error = match (&e.kind, e.outcome) {
            (_, Outcome::Indeterminate) => StoreError::Unknown,
            (ErrorKind::App(own), _) => named(own),
            (_, Outcome::Refused | Outcome::Unreachable) => StoreError::Offline,
            (_, Outcome::Failed) => StoreError::Unknown,
        };
        let over = match &e.kind {
            ErrorKind::Rpc(
                RpcError::Indeterminate(_) | RpcError::Unreachable(_) | RpcError::SessionEnded(_),
            ) => true,
            ErrorKind::Rpc(_) => e.disposition == Disposition::REBIND,
            _ => false,
        };
        Undone { error, over }
    }
}

/// The session. `C` is its generated client.
pub(crate) struct Link<'a, K: Kernel, C> {
    pub caller: Caller<'a, K>,
    /// None when the session came without one, and can't be had again.
    grant: Option<CSlot>,
    interface: &'static InterfaceMeta,
    client: fn(Session<'a, K>) -> C,
    session: Option<C>,
}

impl<'a, K: Kernel, C> Link<'a, K, C> {
    /// Through the grant in this slot, which stays the caller's.
    pub fn new(
        caller: &Caller<'a, K>,
        grant: CSlot,
        interface: &'static InterfaceMeta,
        client: fn(Session<'a, K>) -> C,
    ) -> Self {
        Link {
            caller: caller.clone(),
            grant: Some(grant),
            interface,
            client,
            session: None,
        }
    }

    /// Over the session in this slot, which stays the caller's.
    pub fn given(
        caller: &Caller<'a, K>,
        session: CSlot,
        interface: &'static InterfaceMeta,
        minor: u16,
        client: fn(Session<'a, K>) -> C,
    ) -> Self {
        Link {
            caller: caller.clone(),
            grant: None,
            interface,
            client,
            session: Some(client(Session::borrowed(caller, session, minor))),
        }
    }

    /// A bind changes nothing that the key service asks about, so whatever
    /// went wrong with it, nothing was changed.
    fn bind(&self, by: u64) -> Result<C, StoreError> {
        let grant = self.grant.ok_or(StoreError::Offline)?;
        if self.caller.kernel.now() >= by {
            return Err(StoreError::Offline);
        }
        let mut binder = Binder::new(&self.caller, grant);
        let want = Want::all(self.interface, "key-service");
        let session = binder.bind(&want, Until::At(by));
        session.map(self.client).map_err(|_| StoreError::Offline)
    }

    /// Makes a call by `until`. A call that finds the session ended before
    /// anything ran is made once more, on a new one.
    pub fn call<T>(
        &mut self,
        until: Time,
        once: impl FnMut(&mut C, &CallOptions) -> Result<T, Undone>,
    ) -> Result<T, StoreError> {
        if self.session.is_none() {
            let _apart = self.caller.kernel.serve(None);
            let by = count(&self.caller, until);
            self.session = Some(self.bind(by)?);
        }
        self.make(until, true, once)
    }

    /// Makes a call that belongs to the last one: **only on the same session,
    /// so with the same run of the server.** A new run knows nothing of what
    /// the last one was told, and would do nothing and say that it is done.
    pub fn go_on<T>(
        &mut self,
        until: Time,
        once: impl FnMut(&mut C, &CallOptions) -> Result<T, Undone>,
    ) -> Result<T, StoreError> {
        self.make(until, false, once)
    }

    fn make<T>(
        &mut self,
        until: Time,
        mut again: bool,
        mut once: impl FnMut(&mut C, &CallOptions) -> Result<T, Undone>,
    ) -> Result<T, StoreError> {
        // Apart from the request that the thread serves: its deadline would
        // bound this call too.
        let _apart = self.caller.kernel.serve(None);
        let by = count(&self.caller, until);
        let opts = CallOptions::new(Until::At(by).deadline());
        loop {
            if self.caller.kernel.now() >= by {
                return Err(StoreError::Offline);
            }
            let Some(client) = &mut self.session else {
                return Err(StoreError::Offline);
            };
            let undone = match once(client, &opts) {
                Ok(v) => return Ok(v),
                Err(undone) => undone,
            };
            // A session that nobody can bind again stays, and says each time
            // that it has ended.
            if undone.over && self.grant.is_some() {
                self.session = None;
                if again && undone.error == StoreError::Offline {
                    again = false;
                    self.session = Some(self.bind(by)?);
                    continue;
                }
            }
            return Err(undone.error);
        }
    }
}
