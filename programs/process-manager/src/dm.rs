// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm wants, as this process asks it (`aspis.pad.programs/1`).
//!
//! **A call waits for 2 s at the most.** dm answers sooner, but a machine may
//! stand still. What had no answer is asked again, and dm takes each call twice.
//!
//! The session lasts as long as the process does: if dm ends, the root server ends
//! this process too, and starts both again.

use aspis_interfaces::aspis::pad::programs::v1::{self as programs, errors::Error, methods};
use aspis_process_manager::limits::PROGRAMS;
use aspis_process_manager::outside::{How, NoDm, NoPlace, Wishes};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Rt, Session, Until, Want};
use idl_rt::channel::CallOptions;
use idl_rt::error::{CallError, RpcError};
use idl_rt::rpc::v1::types::IndeterminateCause;
use idl_rt::view::Unknown;

const WITHIN_MS: u64 = 2_000;

pub struct Dm<'a> {
    caller: Caller<'a, Rt>,
    grant: CSlot,
    /// How many programs may run, whatever dm wants.
    most: usize,
    client: Option<programs::Client<Session<'a, Rt>>>,
    /// The eventcount that advances when there is something new.
    points: Option<CSlot>,
    /// Its count when it was looked at last.
    seen: u64,
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// Whether dm, or this session, is gone. Everything else may go by.
fn is_gone(e: Option<&RpcError<'_>>) -> bool {
    match e {
        Some(RpcError::SessionEnded(_)) => true,
        Some(RpcError::Indeterminate(d)) => d.cause == IndeterminateCause::SERVER_EXITED,
        _ => false,
    }
}

fn no_dm(e: &CallError<'_, Error<'_>>) -> NoDm {
    let is_old = matches!(e.app(), Some(Error::NotCurrent(_)));
    match is_old || is_gone(e.rpc()) {
        true => NoDm::Gone,
        false => NoDm::Later,
    }
}

impl<'a> Dm<'a> {
    pub fn new(caller: &Caller<'a, Rt>, grant: CSlot, most: usize) -> Self {
        Dm {
            caller: caller.clone(),
            grant,
            most,
            client: None,
            points: None,
            seen: 0,
        }
    }

    fn until(&self) -> Until {
        let now = self.caller.kernel.now();
        Until::At(now.saturating_add(self.caller.timing.counts(WITHIN_MS * 1_000_000)))
    }

    /// The session, and how long a call on it may take.
    fn session(&mut self) -> Result<(&mut programs::Client<Session<'a, Rt>>, CallOptions), NoDm> {
        let until = self.until();
        if self.client.is_none() {
            let want = Want::all(&programs::META, "process-manager");
            let mut binder = Binder::new(&self.caller, self.grant);
            let channel = match binder.bind(&want, until) {
                Ok(session) => session,
                Err(_) => return Err(NoDm::Later),
            };
            self.client = Some(programs::Client { channel });
        }
        let client = self.client.as_mut().ok_or(NoDm::Later)?;
        Ok((client, CallOptions::new(until.deadline())))
    }

    /// Becomes dm's process manager. Returns the eventcount the first time.
    pub fn begin(&mut self) -> Result<Option<CSlot>, NoDm> {
        let (client, opts) = self.session()?;
        let req = methods::begin::Request { unknown_: u() };
        client.begin(&opts, req).map_err(|e| no_dm(&e))?;
        if self.points.is_some() {
            return Ok(None);
        }
        let (client, opts) = self.session()?;
        let req = methods::wait_points::Request { unknown_: u() };
        let mut got = client.wait_points(&opts, req).map_err(|e| no_dm(&e))?;
        self.points = got.caps.take(got.reply.changed);
        Ok(self.points)
    }

    /// Whether dm has something new to say, or has ended.
    pub fn has_news(&mut self) -> bool {
        let Some(points) = self.points else {
            return false;
        };
        match self.caller.kernel.count(points) {
            Some(count) => count > core::mem::replace(&mut self.seen, count),
            None => true,
        }
    }

    pub fn wishes(&mut self) -> Result<Wishes, NoDm> {
        let most = self.most;
        let (client, opts) = self.session()?;
        let req = methods::wishes::Request { unknown_: u() };
        let reply = client.wishes(&opts, req).map_err(|e| no_dm(&e))?;
        let mut closed = [false; PROGRAMS];
        for place in reply.closed.iter() {
            if let Some(closed) = closed.get_mut(usize::from(place)) {
                *closed = true;
            }
        }
        Ok(Wishes {
            login: reply.login,
            wanted: usize::from(reply.wanted).min(most),
            closed,
        })
    }

    /// The bind capability for a program in this place.
    pub fn place(&mut self, login: u64, place: usize, run: u64) -> Result<CSlot, NoPlace> {
        let (client, opts) = self.session().map_err(NoPlace::Dm)?;
        let req = methods::place::Request {
            login,
            place: place as u8,
            run,
            unknown_: u(),
        };
        let mut got = client.place(&opts, req).map_err(|e| match e.app() {
            Some(Error::OtherLogin(_)) => NoPlace::OtherLogin,
            Some(Error::Occupied(_)) => NoPlace::Occupied,
            _ => NoPlace::Dm(no_dm(&e)),
        })?;
        got.caps.take(got.reply.pad).ok_or(NoPlace::Dm(NoDm::Later))
    }

    pub fn ended(
        &mut self,
        place: usize,
        run: u64,
        how: How,
        next_ms: Option<u64>,
    ) -> Result<(), NoDm> {
        use programs::types::How as Its;

        let (client, opts) = self.session()?;
        let req = methods::ended::Request {
            place: place as u8,
            run,
            how: match how {
                How::Done => Its::DONE,
                How::Failed => Its::FAILED,
                How::Hung => Its::HUNG,
                How::Stopped => Its::STOPPED,
                How::NotStarted => Its::NOT_STARTED,
            },
            next_nanoseconds: next_ms.map(|ms| ms.saturating_mul(1_000_000)),
            unknown_: u(),
        };
        client.ended(&opts, req).map(drop).map_err(|e| no_dm(&e))
    }
}
