// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A passive server that the root server asks whether it still takes calls
//! (C73; ADR 0082, rule 7). It answers on the root server's own processor
//! time. In its first run its worker loops in the question number `SPINS_AT`,
//! and so on what the boot thread lent it. The boot thread must have that
//! back at its deadline, and end the run.
//!
//! The main thread is the worker's guardian, as in every passive server
//! (`aspis_session::guardian`).

use core::sync::atomic::AtomicU64;

use aspis_boot::check::LIFECYCLE_OFFER;
use aspis_call::MAX_INLINE;
use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::grants::Groups;
use aspis_call::limits::{Bound, Limits, Served, Table, Timing};
use aspis_call::server::{Host, Issue, Service};
use aspis_call::session::Object as Of;
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::Untyped;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::Builder;
use aspis_rt::untyped::Object;
use aspis_session::guardian::{Charge, FAULTS, Guards, STARTED};
use aspis_session::manager::Configure;
use aspis_session::server::RUNTIME_SLOTS;
use aspis_session::{Caller, Guardian, Kernel, Parts, Passive, Rt, Server, Space, Until};
use idl_rt::cap::{CapArg, Rights};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use crate::server::{self, Itself};
use crate::stopping::spin;
use crate::{PAGE, Process, limit};

static SERVED: [Served; 1] = [Served {
    meta: &lifecycle::META,
    highest_minor: lifecycle::MINOR,
}];

/// The worker's priority, the endpoint's `serves_at` in the entry's row.
const WORKER_AT: u8 = 120;
/// Its server's tables are on it, and several copies of them at the start.
const STACK: u64 = 64 * PAGE;

/// Small tables, for nobody but the root server.
const ACCOUNTS: usize = 3;
const BADGES: usize = 2 * ACCOUNTS;
const CELLS: usize = 2 * ACCOUNTS;
const LIMITS: Limits = Limits {
    slots: 32,
    runtime_slots: RUNTIME_SLOTS,
    grants: 1,
    issued: 1,
    badges: Bound { floor: 1, max: 2 },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 1,
        max: 2,
    },
    marks: Table {
        total: ACCOUNTS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: 2,
    cells_per_badge: 2,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
/// The tables that [`LIMITS`] needs. They are of other sizes than the active
/// servers' ([`server::Tables`]): code for one size that two servers share
/// is in functions of its own, whose frames an active server's main stack
/// has no room for.
type Tables<'s> = Passive<'s, Rt, Bootstrap, 1, ACCOUNTS, BADGES, 0, CELLS, ACCOUNTS>;

/// Its slots: those of [`LIMITS`], and some to spare.
const SLOTS: u64 = LIMITS.slots as u64 + 8;
/// The spare's budget and period, in microseconds.
const SPARE: (u64, u64) = (1_000, 40_000);

static RESCUES: AtomicU64 = AtomicU64::new(0);

/// What the worker starts with.
struct Work {
    endpoint: CSlot,
    reply: CSlot,
    started: CSlot,
    slots: Slots,
    timing: Timing,
    run: u16,
    /// An empty slot of the main thread's, for the session that it offers.
    offered: CSlot,
    /// The question that it loops in, or 0.
    spins_at: u64,
}

static WORK: Handoff<Work> = Handoff::new();

struct Hollow {
    asked: u64,
    spins_at: u64,
}

server::no_streams!(Hollow);

impl lifecycle::Server for Hollow {
    type Cap = CSlot;

    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        let unknown_ = Unknown::default();
        Ok(lifecycle::methods::stop::Reply { unknown_ })
    }

    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Result<lifecycle::methods::alive::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        self.asked += 1;
        if self.asked == self.spins_at {
            spin();
        }
        aspis_session::lifecycle::alive()
    }
}

impl Service<CSlot> for Hollow {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        lifecycle::dispatch(self, req, resp);
    }
}

extern "C" fn worker(_: u64) -> ! {
    let (Some(mut w), Some(kernel)) = (WORK.take(), Rt::new()) else {
        panic!("the worker has nothing to start with");
    };
    let space = Space::new(&mut w.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: aspis_rt::id::request_prefix,
        timing: w.timing,
    };
    let parts = Parts {
        endpoint: w.endpoint,
        reply: w.reply,
        limits: LIMITS,
        epoch: w.run,
        long: None,
        served: &SERVED,
    };
    let made = Server::start_passive(parts, &caller, Bootstrap, w.started);
    let mut server: Tables<'_> = match made {
        Ok(s) => s,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    let Some(payer) = core.open_account() else {
        panic!("no account for the offered session");
    };
    let issue = Issue {
        served: 0,
        groups: Groups::All,
        object: Of::Unnamed,
        label: "offered",
    };
    let cap = match core.issue(payer, issue, port) {
        Ok(s) => s.cap,
        Err(e) => panic!("the offered session isn't made: {e:?}"),
    };
    if let Err(e) = kernel.move_to(cap, w.offered) {
        panic!("can't hand the session over: {e:?}");
    }
    space.free(cap);
    let mut service = Hollow {
        asked: 0,
        spins_at: w.spins_at,
    };
    let stop = server.run(&mut service, &mut [0; MAX_INLINE]);
    panic!("the server stopped: {stop:?}")
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let kernel = p.caller.kernel;
    let endpoint = p.named("main");

    // The timeout endpoint's two copies can send, and take no capability.
    let timeouts = p.make(Object::Endpoint);
    let sends = p.slot();
    if let Err(e) = kernel.copy(timeouts, sends, Rights::WRITE.union(Rights::GRANT_REPLY)) {
        panic!("can't copy the timeout endpoint: {e:?}");
    }
    let [faults, started] = [FAULTS, STARTED].map(|badge| {
        let to = p.slot();
        if let Err(e) = kernel.mint(sends, to, badge) {
            panic!("no badge {badge} on the timeout endpoint: {e:?}");
        }
        to
    });

    // The worker's reply object has a piece of its own, the smallest.
    let (piece, reply) = (p.slot(), p.slot());
    if let Err(e) = p.start.untyped.carve(12, &piece) {
        panic!("no piece for the reply object: {e:?}");
    }
    let piece = Untyped::from(Slot(piece.address));
    assert!(kernel.make_reply(piece, reply), "no reply object");

    let b = Builder::new(p.start.block.self_, 0)
        .stack(STACK)
        .priority(WORKER_AT, WORKER_AT);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(span);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| b.make_in(area, pool, slots, worker, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make the worker: {e:?}"),
    };
    let role = thread::types::EndpointRole::TIMEOUT;
    let to = Some(Slot(faults.address));
    if let Err(e) = thread::Calls::set_endpoint(&made.thread, role, to) {
        panic!("can't set the worker's timeout endpoint: {e:?}");
    }
    let Some(spare) = p.start.slot(made.sc.address()) else {
        panic!("the spare is in no slot");
    };
    let mut manager = p.manager();
    let c = Configure {
        // The one that every machine has.
        core: 0,
        budget: SPARE.0,
        period: SPARE.1,
        extra_refills: 0,
        badge: 0,
    };
    if let Err(e) = manager.configure(&spare, c, limit()) {
        panic!("the spare's share: {e:?}");
    }

    let Some(slots) = p.caller.space.with(|s| s.split_off(SLOTS)) else {
        panic!("no slots for the worker");
    };
    let offered = p.slot();
    let work = Work {
        endpoint,
        reply,
        started,
        slots,
        timing: p.caller.timing,
        run: p.run(),
        offered,
        spins_at: if p.run() == 1 {
            p.number("SPINS_AT")
        } else {
            0
        },
    };
    assert!(WORK.put(work).is_ok(), "a second worker");
    let charge = Charge {
        endpoint: timeouts,
        reply: p.make(Object::Reply),
        worker: made.thread,
        spare: made.sc,
        worker_reply: reply,
        piece,
        rescues: &RESCUES,
    };
    let mut guardian = Guardian::new(kernel, charge);
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the worker: {e:?}");
    }
    let Until::At(by) = limit() else {
        panic!("a limit without a count");
    };
    if let Err(e) = guardian.run_until_started(by) {
        panic!("the worker didn't start: {e:?}");
    }
    let (number, _, _) = LIFECYCLE_OFFER;
    let session = CapArg::Move(offered);
    if let Err(e) = manager.offer(number, &lifecycle::META, session, limit()) {
        panic!("offer {number}: {e:?}");
    }
    p.ready();
    panic!("the guardian stopped: {:?}", guardian.run())
}
