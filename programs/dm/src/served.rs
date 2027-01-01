// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm serves: `aspis.pad/1` to the shells and `aspis.pad.programs/1` to the
//! process manager, which are `aspis-dm`'s own, and `aspis.lifecycle/1` to the
//! root server. Here is what the first two need of the kernel.

use alloc::{boxed::Box, vec, vec::Vec};

use aspis_boot::badge::place_grant_numbers;
use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::limits::Served;
use aspis_call::loans::Loan;
use aspis_call::server::{Host, Service};
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_dm::errands::Errands;
use aspis_dm::pads::Pads;
use aspis_dm::programs::PLACES_AT;
use aspis_dm::serve::{
    self, ANSWERS, Around, LIMITS_WITH_OFFER, LONGEST_ANSWER, LONGEST_REQUEST, PAD, POINTS,
    PadServer,
};
use aspis_dm::shares::ENDPOINT;
use aspis_driver::{Process, limit, server};
use aspis_interfaces::aspis::pad::{programs::v1 as programs, v1 as pad};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::Copier;
use aspis_session::{Caller, Kernel, LongParts, Parts, Rt, Server, Space};
use idl_rt::cap::{CapArg, Rights};
use idl_rt::channel::{Request, Responder};
use idl_rt::error::LocalError;

use crate::shared::{PAGE, buffer, now, room};

static SERVED: [Served; 3] = [
    Served {
        meta: &pad::META,
        highest_minor: pad::MINOR,
    },
    Served {
        meta: &programs::META,
        highest_minor: programs::MINOR,
    },
    server::LIFECYCLE,
];
const _: () = assert!(PAD == 0 && PLACES_AT == 1 && serve::SERVED.len() == 2);

/// The room for one request and its answer, a header included.
pub const TURN: usize = (LONGEST_ANSWER + PAGE) as usize;

/// The tables, as long as [`LIMITS_WITH_OFFER`] needs them (a test in
/// `crates/dm/tests/serve.rs`).
pub type Runtime<'s> = Server<'s, Rt, Bootstrap, 17, 19, 87, 0, 140, 0>;

/// What the pads need of the kernel: an eventcount for each program, and the
/// process manager's.
pub struct Points<'s> {
    kernel: Rt,
    space: &'s Space,
    points: [CSlot; POINTS],
}

impl Points<'_> {
    fn at(&self, place: usize) -> CSlot {
        match self.points.get(place) {
            Some(point) => *point,
            None => panic!("a program without a place"),
        }
    }
}

impl Around<CSlot> for Points<'_> {
    fn now(&self) -> u64 {
        now()
    }

    fn copy(&self, place: usize) -> Result<CSlot, LocalError> {
        let from = self.at(place);
        self.space
            .fill(&self.kernel, |to| self.kernel.copy(from, to, Rights::READ))
    }

    fn second(&self, copy: &CSlot) -> Result<CSlot, LocalError> {
        self.space
            .fill(&self.kernel, |to| self.kernel.copy(*copy, to, Rights(15)))
    }

    fn ring(&self, place: usize) {
        crate::shared::ring(&self.kernel, self.at(place));
    }

    fn renew(&self, place: usize) {
        assert!(self.kernel.revoke(self.at(place)), "it isn't taken back");
    }
}

/// All three interfaces. What dm asks itself is for the date, and has no words.
pub struct Both<'s>(pub PadServer<'static, CSlot, (), Points<'s>>);

impl Source for Both<'_> {
    fn pull(&mut self, token: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        self.0.pull(token, after, out)
    }

    fn ended(&mut self, token: u64) {
        self.0.ended(token);
    }
}

impl Service<CSlot> for Both<'_> {
    fn objects(&self) -> &dyn Objects {
        self.0.objects()
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        which: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match which {
            PAD | PLACES_AT => self.0.dispatch(host, which, req, resp),
            // It answers for the thread that everything here depends on.
            _ => server::idle(req, resp),
        }
    }
}

/// Starts serving, and gives the root server what it needs of that.
///
/// Its large values are moved over the stack once. So it is no part of the frame
/// of whoever calls it.
#[inline(never)]
pub fn start<'s>(p: &mut Process<'s, '_>) -> (Box<Runtime<'s>>, Both<'s>) {
    let caller = p.caller;
    let answers = (0..ANSWERS.total).map(|_| {
        let room = room(p, LONGEST_ANSWER);
        buffer(caller, room)
    });
    // None of these is ever given back.
    let buffers = Vec::leak(answers.collect());
    let loans = Vec::leak(vec![Loan::Free; buffers.len()]);
    let parts = Parts {
        endpoint: p.named(ENDPOINT),
        reply: p.make(Object::Reply),
        limits: LIMITS_WITH_OFFER,
        epoch: p.run,
        served: &SERVED,
        long: Some(LongParts {
            copier: Copier::new(p.addresses(LONGEST_REQUEST.div_ceil(PAGE) + 1)),
            room: Vec::leak(vec![0; LONGEST_REQUEST as usize]),
            buffers,
            loans,
            shares: ANSWERS,
        }),
    };
    let mut runtime = runtime(parts, caller);
    let minter: CSlot = {
        let (core, port) = runtime.split();
        match core.issue_minter(port) {
            Ok(m) => m.cap,
            Err(e) => panic!("no grant minter: {e:?}"),
        }
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    server::offer_lifecycle(p, &mut runtime, &SERVED);
    let Ok(errands) = Errands::new() else {
        panic!("no memory for questions");
    };
    let points = Points {
        kernel: caller.kernel,
        space: caller.space,
        points: [(); POINTS].map(|()| p.make(Object::Eventcount)),
    };
    let mut pads = PadServer::new(
        Box::leak(Box::new(Pads::new())),
        Box::leak(Box::new(errands)),
        points,
    );
    let (core, port) = runtime.split();
    if let Err(e) = pads.mint_places(core, port, place_grant_numbers()) {
        panic!("no places for programs: {e:?}");
    }
    (runtime, Both(pads))
}

/// The server's own tables, of some 100 KiB, which are made on the stack.
#[inline(never)]
fn runtime<'s>(parts: Parts<'s, '_, Rt>, caller: &'s Caller<'s, Rt>) -> Box<Runtime<'s>> {
    match Runtime::start(parts, caller, Bootstrap) {
        Ok(s) => Box::new(s),
        Err(e) => panic!("the server doesn't start: {e:?}"),
    }
}

/// The questions of whoever is logged in.
pub type Sessions = Errands<CSlot, ()>;
