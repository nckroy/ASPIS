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
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_rt::{
    slots::CSlot,
    start::Start,
    untyped::{Object as Obj, Pool},
};
use aspis_session::{Kernel, Manager, Parts, Rt, Server, Session, Turn};
use aspis_startup_block::MAX_PIECES;
use idl_rt::{
    cap::{CapArg, CapIn, CapRef},
    channel::{CallOptions, Ctx, Deadline, Fail, Request, Responder},
    view::Unknown,
    wire::{EncodeCx, Opened},
};

use crate::{
    Calls,
    interfaces::org::example::calls::{v1, v2},
    limit, make, manager, passes,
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
pub const LIMITS: Limits = Limits {
    slots: 64,
    runtime_slots: 16,
    grants: 3,
    issued: 0,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 1, max: 1 },
    cells: Table {
        total: 24,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 8,
        floor: 1,
        max: 4,
    },
    badges_per_session: 4,
    cells_per_badge: 6,
    marks_per_badge: 4,
    streams_per_session: 1,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The tables that [`LIMITS`] needs.
type Small<'s> = Server<'s, Rt, Bootstrap, 3, 4, 32, 4, 24, 8>;

/// The server is one object, which has no ID.
pub struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// The service behind both majors.
struct Adder<'c, 'a, 'u> {
    /// What its methods' own calls are made with.
    caller: &'c Calls<'a>,
    manager: Manager<'a, Rt>,
    untyped: &'u mut Pool<MAX_PIECES>,
    total: u64,
    /// How many times a method that adds has run, `slow` included.
    runs: u32,
    /// What `give` and `slow` return.
    bell: CSlot,
    /// The open stream: its eventcount, and its last item's position. The
    /// runtime owns the eventcount.
    feed: Option<(CSlot, u64)>,
}

impl Adder<'_, '_, '_> {
    fn add(&mut self, n: u64) -> u64 {
        self.runs += 1;
        self.total = self.total.saturating_add(n);
        self.total
    }

    /// Advances the bell, and gives it.
    fn ring(&self) -> CapArg<'_, CSlot> {
        assert!(self.caller.kernel.advance(self.bell), "a bell that is gone");
        CapArg::Share(&self.bell)
    }
}

/// A total as major 1 has it.
fn narrow(total: u64) -> u32 {
    u32::try_from(total).unwrap_or(u32::MAX)
}

impl v1::Server for Adder<'_, '_, '_> {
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

/// The slot of a capability that came as an argument.
pub fn slot(cx: &Ctx<'_, CSlot>, r: CapRef) -> CSlot {
    match cx.cap(r) {
        Some(CapIn::Slot(c)) => *c,
        other => panic!("an argument came as {other:?}"),
    }
}

/// Major 2 for one request, with the runtime's end of it, which opens
/// streams.
struct Two<'t, 'c, 'a, 'u> {
    adder: &'t mut Adder<'c, 'a, 'u>,
    host: &'t mut dyn Host<CSlot>,
}

impl v2::Server for Two<'_, '_, '_, '_> {
    type Cap = CSlot;

    fn add<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: v2::methods::add::Request<'a>,
    ) -> Result<v2::methods::add::Reply<'a>, Fail<'a, v2::errors::Error<'a>>> {
        Ok(v2::methods::add::Reply {
            total: self.adder.add(req.n),
            runs: self.adder.runs,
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
            slots: self.adder.caller.space.available(),
            unknown_: Unknown::default(),
        })
    }

    fn note<'a>(&'a mut self, _: &Ctx<'a, CSlot>, req: v2::methods::note::Request<'a>) {
        self.adder.add(req.n);
    }

    fn deadline<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: v2::methods::deadline::Request<'a>,
    ) -> Result<v2::methods::deadline::Reply<'a>, Fail<'a, v2::errors::Error<'a>>> {
        Ok(v2::methods::deadline::Reply {
            deadline: cx.deadline.unwrap_or(0),
            unknown_: Unknown::default(),
        })
    }

    fn relay<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: v2::methods::relay::Request<'a>,
    ) -> Result<v2::methods::relay::Reply<'a>, Fail<'a, v2::errors::Error<'a>>> {
        let caller = self.adder.caller;
        // As the runtime keeps it, in the thread's IPC buffer.
        let mine = caller.kernel.served_deadline().unwrap_or(0);
        let to = match caller.space.keep(&caller.kernel, slot(cx, req.to)) {
            Ok(c) => c,
            Err(e) => panic!("can't keep the session: {e:?}"),
        };
        // Its badge is this server's now, which closes it at the end.
        let mut to = v2::Client {
            channel: Session::<Rt>::new(caller, to, v2::MINOR),
        };
        let d = match req.detached {
            true => Deadline::Detached(Some(mine + 1)),
            false => Deadline::Inherit,
        };
        let unknown_ = Unknown::default();
        let req = v2::methods::deadline::Request { unknown_ };
        let theirs = match to.deadline(&CallOptions::new(d), req) {
            Ok(r) => r.deadline,
            Err(e) => panic!("the nested call: {e:?}"),
        };
        Ok(v2::methods::relay::Reply {
            mine,
            theirs,
            unknown_: Unknown::default(),
        })
    }

    fn give<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: v2::methods::give::Request<'a>,
    ) -> Result<v2::methods::give::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, v2::errors::Error<'a>>>
    {
        Ok(v2::methods::give::Reply {
            bell: self.adder.ring(),
            unknown_: Unknown::default(),
        })
    }

    fn slow<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: v2::methods::slow::Request<'a>,
    ) -> Result<v2::methods::slow::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, v2::errors::Error<'a>>>
    {
        self.adder.add(0);
        let runs = self.adder.runs;
        if let Err(e) = self
            .adder
            .manager
            .report(Status::RUNNING, runs, None, limit())
        {
            panic!("report: {e:?}");
        }
        passes(self.adder.caller, slot(cx, req.gate), 1);
        Ok(v2::methods::slow::Reply {
            runs,
            bell: self.adder.ring(),
            unknown_: Unknown::default(),
        })
    }

    fn watch<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: v2::methods::watch::Request<'a>,
    ) -> Result<Opened<v2::methods::watch::Reply<'a>>, Fail<'a, v2::errors::Error<'a>>> {
        let (a, start) = (&mut *self.adder, req.after.unwrap_or(0));
        let eventcount = make(a.untyped, a.caller.space, Obj::Eventcount);
        let id = match self.host.open_stream(0, eventcount) {
            Ok(id) => id,
            Err(e) => panic!("no stream: {e:?}"),
        };
        assert!(a.feed.is_none(), "a second stream");
        a.feed = Some((eventcount, start));
        let unknown_ = Unknown::default();
        let reply = v2::methods::watch::Reply { unknown_ };
        Ok(Opened { id, start, reply })
    }

    fn push<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: v2::methods::push::Request<'a>,
    ) -> Result<v2::methods::push::Reply<'a>, Fail<'a, v2::errors::Error<'a>>> {
        let Some((eventcount, last)) = &mut self.adder.feed else {
            panic!("no stream is open");
        };
        *last += 1;
        let ok = self.adder.caller.kernel.advance(*eventcount);
        assert!(ok, "a stream's eventcount that is gone");
        Ok(v2::methods::push::Reply {
            position: *last,
            unknown_: Unknown::default(),
        })
    }
}

impl Source for Adder<'_, '_, '_> {
    fn pull(&mut self, _: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        let last = self.feed.map_or(0, |(_, last)| last);
        for position in after + 1..=last {
            let unknown_ = Unknown::default();
            let t = v2::types::Tick { position, unknown_ };
            let cx = EncodeCx::ANY;
            if out.item(position, &mut |w| t.encode(w, &cx)).is_err() {
                break;
            }
        }
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {
        assert!(self.feed.take().is_some(), "a stream ended twice");
    }
}

impl Service<CSlot> for Adder<'_, '_, '_> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match served {
            0 => v1::dispatch(self, req, resp),
            _ => v2::dispatch(&mut Two { adder: self, host }, req, resp),
        }
    }
}

/// Serves for good (the program's `mode::SERVE` and `mode::TALLY`), on the
/// endpoint that CAPS names `endpoint`, or on one of its own.
#[inline(never)]
pub fn serve(start: &mut Start<'_>, caller: &Calls<'_>, epoch: u16, tally: bool) -> ! {
    let given = start.cap("endpoint").and_then(|a| start.slot(a));
    let endpoint = given.unwrap_or_else(|| make(start.untyped, caller.space, Obj::Endpoint));
    let reply = make(start.untyped, caller.space, Obj::Reply);
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch,
        served: &SERVED,
        long: None,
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
        caller,
        manager,
        bell: make(start.untyped, caller.space, Obj::Eventcount),
        untyped: start.untyped,
        total: 0,
        runs: 0,
        feed: None,
    };
    let mut buf = [0; MAX_INLINE];
    if tally {
        for n in 1.. {
            match server.turn(&mut adder, &mut buf) {
                Turn::Message => {}
                t => panic!("the server's turn: {t:?}"),
            }
            if let Err(e) = adder.manager.report(Status::RUNNING, n, None, limit()) {
                panic!("report {n}: {e:?}");
            }
        }
    }
    let stop = server.run(&mut adder, &mut buf);
    panic!("the server stopped: {stop:?}")
}
