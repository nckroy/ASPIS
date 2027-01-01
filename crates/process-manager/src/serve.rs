// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.manager/1` for the programs: to each of them the process manager is what
//! the root server is to an entry of the boot manifest, so a program needn't know
//! which of the two started it.
//!
//! The program knows by the account of the session who calls, and makes a
//! [`Serves`] for each request.
//!
//! A program must offer its lifecycle session, as number 0, before it is ready:
//! that is how it is asked whether it takes calls. It may hand over a grant
//! minter, which is taken and dropped, since nobody gets a grant of a program's
//! here.

use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle,
    manager::v1::{
        self as manager,
        errors::{Error, detail},
        methods,
    },
};
use idl_rt::{
    cap::{CapIn, CapRef},
    channel::{Ctx, Fail},
    error::RpcError,
    rpc::v1::errors::detail::MethodNotGranted,
    view::Unknown,
};

use crate::limits::{ROOM_CORE, ROOMS};

/// The number of the offer that is a program's lifecycle session.
pub const LIFECYCLE: u16 = 0;

/// What a program asks for one of its threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub budget_us: u64,
    pub period_us: u64,
    pub extra_refills: u64,
    pub badge: u64,
}

/// Why a context wasn't configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotConfigured {
    /// The room has no such share left.
    OverShare,
    Busy,
    Invalid,
}

/// What [`Serves`] needs of the program.
pub trait Around {
    type Cap: Clone + 'static;

    /// Moves the lifecycle session of a run to its place. False if it can't.
    fn keep(&mut self, room: usize, run: u64, session: &Self::Cap) -> bool;

    /// Configures a thread's context on [`ROOM_CORE`]. The kernel holds the
    /// program's job to its room's share.
    fn configure(&mut self, context: &Self::Cap, share: Share) -> Result<(), NotConfigured>;

    /// A run is ready ([`Machine::is_ready`](crate::machine::Machine::is_ready)).
    fn is_ready(&mut self, room: usize, run: u64) -> bool;
}

#[derive(Clone, Copy, Debug)]
struct Run {
    run: u64,
    offered: bool,
    ready: bool,
}

/// Which runs may say something, by room.
#[derive(Debug, Default)]
pub struct Runs([Option<Run>; ROOMS]);

impl Runs {
    pub const fn new() -> Self {
        Runs([None; ROOMS])
    }

    /// Before the program has its session.
    pub fn open(&mut self, room: usize, run: u64) {
        if let Some(row) = self.0.get_mut(room) {
            *row = Some(Run {
                run,
                offered: false,
                ready: false,
            });
        }
    }

    /// Nothing that it says counts any more.
    pub fn close(&mut self, room: usize) {
        if let Some(row) = self.0.get_mut(room) {
            *row = None;
        }
    }
}

/// One request of the program in `room`, or of nobody that is known.
#[derive(Debug)]
pub struct Serves<'v, A> {
    pub runs: &'v mut Runs,
    pub room: Option<usize>,
    pub around: &'v mut A,
}

/// The refusal of a call that comes at the wrong time, as the root server's.
fn refused<'a>() -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::rpc(RpcError::MethodNotGranted(MethodNotGranted { unknown_ }))
}

fn not_configured<'a>(why: NotConfigured) -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::app(match why {
        NotConfigured::OverShare => Error::OverShare(detail::OverShare { unknown_ }),
        NotConfigured::Busy => Error::Busy(detail::Busy { unknown_ }),
        NotConfigured::Invalid => Error::InvalidArgument(detail::InvalidArgument { unknown_ }),
    })
}

/// A capability that came with the request, and isn't one of the process
/// manager's own.
fn came<'a, C>(cx: &Ctx<'a, C>, at: CapRef) -> Result<&'a C, Fail<'a, Error<'a>>> {
    match cx.cap(at) {
        Some(CapIn::Slot(c)) => Ok(c),
        _ => Err(refused()),
    }
}

impl<A> Serves<'_, A> {
    fn who<'a>(&mut self) -> Result<(usize, &mut Run, &mut A), Fail<'a, Error<'a>>> {
        let row = self.room.and_then(|n| Some((n, self.runs.0.get_mut(n)?)));
        match row {
            Some((room, Some(run))) => Ok((room, run, &mut *self.around)),
            _ => Err(refused()),
        }
    }
}

impl<A: Around> manager::Server for Serves<'_, A> {
    type Cap = A::Cap;

    fn ready<'a>(
        &'a mut self,
        _: &Ctx<'a, A::Cap>,
        _: methods::ready::Request<'a>,
    ) -> Result<methods::ready::Reply<'a>, Fail<'a, Error<'a>>> {
        let (room, row, around) = self.who()?;
        if !row.offered || (!row.ready && !around.is_ready(room, row.run)) {
            return Err(refused());
        }
        row.ready = true;
        let unknown_ = Unknown::default();
        Ok(methods::ready::Reply { unknown_ })
    }

    fn announce<'a>(
        &'a mut self,
        _: &Ctx<'a, A::Cap>,
        _: methods::announce::Request<'a>,
    ) -> Result<methods::announce::Reply<'a>, Fail<'a, Error<'a>>> {
        let (_, row, _) = self.who()?;
        if row.ready {
            return Err(refused());
        }
        // The runtime deletes what came.
        let unknown_ = Unknown::default();
        Ok(methods::announce::Reply { unknown_ })
    }

    fn report<'a>(
        &'a mut self,
        _: &Ctx<'a, A::Cap>,
        _: methods::report::Request<'a>,
    ) -> Result<methods::report::Reply<'a>, Fail<'a, Error<'a>>> {
        // Nothing depends on a program, so nobody reads what it reports.
        self.who()?;
        let unknown_ = Unknown::default();
        Ok(methods::report::Reply { unknown_ })
    }

    fn configure<'a>(
        &'a mut self,
        cx: &Ctx<'a, A::Cap>,
        req: methods::configure::Request<'a>,
    ) -> Result<methods::configure::Reply<'a>, Fail<'a, Error<'a>>> {
        let (_, _, around) = self.who()?;
        let context = came(cx, req.context)?;
        if req.core != ROOM_CORE {
            return Err(not_configured(NotConfigured::Invalid));
        }
        let share = Share {
            budget_us: req.budget,
            period_us: req.period,
            extra_refills: req.extra_refills,
            badge: req.badge,
        };
        around.configure(context, share).map_err(not_configured)?;
        let unknown_ = Unknown::default();
        Ok(methods::configure::Reply { unknown_ })
    }

    fn offer<'a>(
        &'a mut self,
        cx: &Ctx<'a, A::Cap>,
        req: methods::offer::Request<'a>,
    ) -> Result<methods::offer::Reply<'a>, Fail<'a, Error<'a>>> {
        let (room, row, around) = self.who()?;
        let is_lifecycle = req.number == LIFECYCLE
            && req.interface == lifecycle::ID
            && req.major == lifecycle::MAJOR;
        if !is_lifecycle || row.offered || row.ready {
            return Err(refused());
        }
        if !around.keep(room, row.run, came(cx, req.session)?) {
            return Err(refused());
        }
        row.offered = true;
        let unknown_ = Unknown::default();
        Ok(methods::offer::Reply { unknown_ })
    }
}
