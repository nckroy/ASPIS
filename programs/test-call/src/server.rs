// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server (module docs of the program): an active one, with small
//! tables, whose clients bind through grants that its manager mints.

use aspis_call::{
    MAX_INLINE,
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Served, Table},
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_rt::{slots::CSlot, start::Start, untyped::Object as Obj};
use aspis_session::{Parts, Rt, Server, Space};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder},
    view::Unknown,
};

use crate::{
    Calls,
    interfaces::org::example::calls::{v1, v2},
    limit, make, manager,
};

static SERVED: [Served; 2] = [
    Served {
        meta: &v1::META,
        highest_minor: v1::MINOR,
    },
    Served {
        meta: &v2::META,
        highest_minor: v2::MINOR,
    },
];

/// For three clients at a time, each with a grant of its own.
const LIMITS: Limits = Limits {
    slots: 64,
    runtime_slots: 16,
    grants: 3,
    issued: 0,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 24,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 4,
    cells_per_badge: 6,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The tables that [`LIMITS`] needs.
type Small<'s> = Server<'s, Rt, Bootstrap, 3, 4, 32, 0, 24, 0>;

/// The server is one object, which has no ID.
struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// The service behind both majors.
struct Adder<'a> {
    space: &'a Space,
    total: u64,
    /// How many times a method that adds has run.
    runs: u32,
}

impl Adder<'_> {
    fn add(&mut self, n: u64) -> u64 {
        self.runs += 1;
        self.total = self.total.saturating_add(n);
        self.total
    }
}

/// A total as major 1 has it.
fn narrow(total: u64) -> u32 {
    u32::try_from(total).unwrap_or(u32::MAX)
}

impl v1::Server for Adder<'_> {
    type Cap = CSlot;

    fn add<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: v1::methods::add::Request<'a>,
    ) -> Result<v1::methods::add::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        Ok(v1::methods::add::Reply {
            total: narrow(Adder::add(self, req.n.into())),
            unknown_: Unknown::default(),
        })
    }

    fn total<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: v1::methods::total::Request<'a>,
    ) -> Result<v1::methods::total::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        Ok(v1::methods::total::Reply {
            total: narrow(self.total),
            unknown_: Unknown::default(),
        })
    }
}

impl v2::Server for Adder<'_> {
    type Cap = CSlot;

    fn add<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: v2::methods::add::Request<'a>,
    ) -> Result<v2::methods::add::Reply<'a>, Fail<'a, v2::errors::Error<'a>>> {
        Ok(v2::methods::add::Reply {
            total: Adder::add(self, req.n),
            runs: self.runs,
            unknown_: Unknown::default(),
        })
    }

    fn badge<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: v2::methods::badge::Request<'a>,
    ) -> Result<v2::methods::badge::Reply<'a>, Fail<'a, v2::errors::Error<'a>>> {
        Ok(v2::methods::badge::Reply {
            badge: cx.badge,
            unknown_: Unknown::default(),
        })
    }

    fn free_slots<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: v2::methods::free_slots::Request<'a>,
    ) -> Result<v2::methods::free_slots::Reply<'a>, Fail<'a, v2::errors::Error<'a>>> {
        Ok(v2::methods::free_slots::Reply {
            slots: self.space.available(),
            unknown_: Unknown::default(),
        })
    }
}

/// It has no streams.
impl Source for Adder<'_> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Adder<'_> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match served {
            0 => v1::dispatch(self, req, resp),
            _ => v2::dispatch(self, req, resp),
        }
    }
}

/// Serves for good (the program's `mode::SERVE`).
pub fn serve(start: &mut Start<'_>, caller: &Calls<'_>) -> ! {
    let endpoint = make(start.untyped, caller.space, Obj::Endpoint);
    let reply = make(start.untyped, caller.space, Obj::Reply);
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch: 1,
        served: &SERVED,
    };
    let mut server: Small<'_> = match Server::start(parts, caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    let minter = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    let mut manager = manager(start, caller);
    if let Err(e) = manager.announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    if let Err(e) = manager.ready(limit()) {
        panic!("ready: {e:?}");
    }
    let mut adder = Adder {
        space: caller.space,
        total: 0,
        runs: 0,
    };
    let stop = server.run(&mut adder, &mut [0; MAX_INLINE]);
    panic!("the server stopped: {stop:?}")
}
