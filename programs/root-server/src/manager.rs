// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! S: `aspis.manager`, the session that every process has with whoever
//! started it (ADR 0072, rule 5).
//!
//! Step 4 of C19 adds the sessions, `ready` and `report`, and step 5
//! `announce` and `configure`. Until then nobody has a session, so nothing
//! arrives, and S does what B asks alone.

use aspis_boot::badge::Run;
use aspis_boot::cells::Work;
use aspis_boot::check::ROOT_SHARES;
use aspis_call::authorize::Objects;
use aspis_call::limits::{Bound, Limits, Served, Table};
use aspis_call::server::{Host, Service};
use aspis_call::session::Object;
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::manager::v1::{self as manager, errors::Error, methods};
use aspis_rt::handoff::Handoff;
use aspis_rt::slots::CSlot;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::RpcError;
use idl_rt::rpc::v1::errors::detail;
use idl_rt::view::Unknown;

use crate::cells;
use crate::serve::{self, Desked, Tables};
use crate::threads::{HIGH, Seat, Spec};

/// What S starts with.
pub static SEAT: Handoff<Seat> = Handoff::new();

/// S.
pub const SPEC: Spec = Spec {
    name: "serve",
    stack: serve::STACK,
    priority: HIGH,
    share: ROOT_SHARES[1],
    entry,
};

static SERVED: [Served; 1] = [Served {
    meta: &manager::META,
    highest_minor: manager::MINOR,
}];

/// 32 entries, each with an account of its own for its run's session, and
/// one duplicate of it.
const LIMITS: Limits = Limits {
    slots: 128,
    runtime_slots: 32,
    grants: 0,
    issued: 33,
    badges: Bound { floor: 1, max: 2 },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 128,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 2,
    cells_per_badge: 8,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

extern "C" fn entry(_: u64) -> ! {
    let Some(seat) = SEAT.take() else {
        panic!("the manager thread starts with nothing");
    };
    serve::run(seat, &SERVED, LIMITS, Manager, &cells::SERVE)
}

/// The service.
struct Manager;

impl Desked for Manager {
    fn work(&mut self, _: &mut Tables<'_>, work: Work, _: Run) -> bool {
        match work {
            // No run has a session yet.
            Work::End => true,
            // Step 4.
            Work::Issue => false,
            // K's.
            Work::Adopt | Work::Drop => false,
        }
    }
}

impl Objects for Manager {
    fn resolve(&self, _: Option<&[u8; 32]>) -> Option<Object> {
        // No grant is ever made, so nothing binds.
        None
    }
}

impl Source for Manager {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Manager {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        manager::dispatch(self, req, resp);
    }
}

/// The refusal of a method that isn't built yet.
fn not_yet<'a>() -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::rpc(RpcError::MethodNotGranted(detail::MethodNotGranted {
        unknown_,
    }))
}

impl manager::Server for Manager {
    type Cap = CSlot;

    fn ready<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::ready::Request<'a>,
    ) -> Result<methods::ready::Reply<'a>, Fail<'a, Error<'a>>> {
        Err(not_yet())
    }

    fn announce<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::announce::Request<'a>,
    ) -> Result<methods::announce::Reply<'a>, Fail<'a, Error<'a>>> {
        Err(not_yet())
    }

    fn report<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::report::Request<'a>,
    ) -> Result<methods::report::Reply<'a>, Fail<'a, Error<'a>>> {
        Err(not_yet())
    }

    fn configure<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::configure::Request<'a>,
    ) -> Result<methods::configure::Reply<'a>, Fail<'a, Error<'a>>> {
        Err(not_yet())
    }
}
