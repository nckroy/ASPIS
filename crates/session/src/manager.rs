// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Manager`], a process's client of `aspis.manager/1` (ADR 0072, rule 5):
//! what it says to, and asks of, whoever started it.
//!
//! The session is in the startup block's SELF record. It is the process's as
//! long as the process lives, so nothing here closes it. A process may have
//! none: its creator chooses.
//!
//! Each call says how long it waits, as a bind does ([`crate::bind`]).

use aspis_interfaces::aspis::manager::v1::{
    self as manager,
    errors::Error,
    methods,
    types::{Status, WaitingFor},
};
use aspis_rt::{slots::CSlot, start::Start};
use idl_rt::{
    cap::CapArg, channel::CallOptions, error::CallError, meta::InterfaceMeta, view::Unknown,
};

use crate::{
    kernel::Kernel,
    session::{Session, Until},
    transport::Caller,
};

/// How to configure a scheduling context. The numbers are
/// `aspis.kernel.sched_control/1`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Configure {
    pub core: u16,
    /// Microseconds in each period.
    pub budget: u64,
    pub period: u64,
    /// Refills past the minimum.
    pub extra_refills: u64,
    /// What the context's faults carry.
    pub badge: u64,
}

/// A process's session with its manager (module docs).
#[derive(Debug)]
pub struct Manager<'a, K: Kernel> {
    client: manager::Client<Session<'a, K>>,
}

type Done<'r> = Result<(), CallError<'r, Error<'r>>>;

fn opts(until: Until) -> CallOptions {
    CallOptions::new(until.deadline())
}

impl<'a, K: Kernel> Manager<'a, K> {
    /// The session that the process was started with. None when it got none.
    ///
    /// `caller` may have taken the start's free slots already.
    pub fn of(start: &Start<'_>, caller: &Caller<'a, K>) -> Option<Self> {
        let session = start.manager_session()?;
        let cap = start.slot(session.address())?;
        Some(Manager {
            // No bind tells the manager's minor. It speaks the highest it
            // serves, and refuses a field that it doesn't know.
            client: manager::Client {
                channel: Session::borrowed(caller, cap, manager::MINOR),
            },
        })
    }

    /// Says that the process is ready to serve.
    pub fn ready(&mut self, until: Until) -> Done<'_> {
        let unknown_ = Unknown::default();
        let req = methods::ready::Request { unknown_ };
        self.client.ready(&opts(until), req).map(|_| ())
    }

    /// Hands the manager the session that mints the process's bind grants,
    /// moved or shared.
    pub fn announce(&mut self, grant_minter: CapArg<'_, CSlot>, until: Until) -> Done<'_> {
        let req = methods::announce::Request {
            grant_minter,
            unknown_: Unknown::default(),
        };
        self.client.announce(&opts(until), req).map(|_| ())
    }

    /// Offers the manager a session of the interface `of`, which the process
    /// serves, as the offer `number` that the manager expects of it.
    pub fn offer(
        &mut self,
        number: u16,
        of: &InterfaceMeta,
        session: CapArg<'_, CSlot>,
        until: Until,
    ) -> Done<'_> {
        let req = methods::offer::Request {
            number,
            interface: of.id,
            major: of.major,
            session,
            unknown_: Unknown::default(),
        };
        self.client.offer(&opts(until), req).map(|_| ())
    }

    /// Reports how the process is doing. `detail` is a number of its own.
    /// `waiting_for` goes with [`Status::WAITING`].
    pub fn report(
        &mut self,
        status: Status,
        detail: u32,
        waiting_for: Option<WaitingFor>,
        until: Until,
    ) -> Done<'_> {
        let req = methods::report::Request {
            status,
            detail,
            waiting_for,
            unknown_: Unknown::default(),
        };
        self.client.report(&opts(until), req).map(|_| ())
    }

    /// Has a scheduling context of the process's configured. The process
    /// keeps the context: the manager gets a copy with no rights.
    pub fn configure(&mut self, context: &CSlot, c: Configure, until: Until) -> Done<'_> {
        let req = methods::configure::Request {
            context: CapArg::Share(context),
            core: c.core,
            budget: c.budget,
            period: c.period,
            extra_refills: c.extra_refills,
            badge: c.badge,
            unknown_: Unknown::default(),
        };
        self.client.configure(&opts(until), req).map(|_| ())
    }
}
