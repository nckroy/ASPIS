// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Offers a session before it is ready, which `client-a` has from its first
//! run on. It has a keep node and keep memory, in which it counts its runs.

use aspis_boot::check::{KEEP, KEEP_MEMORY};
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object as Kind;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Request, Responder};

use crate::interfaces::org::example::counter::v1 as counter;
use crate::server::{self, Itself, Known};
use crate::store::Counter;
use crate::{Process, limit, stay};

static SERVED: [Served; 1] = [Served {
    meta: &counter::META,
    highest_minor: counter::MINOR,
}];

/// The number of its one offer, as the table has it.
const NUMBER: u16 = 1;

struct Offers(Counter);

server::no_streams!(Offers);

impl Service<CSlot> for Offers {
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
        counter::dispatch(&mut self.0, req, resp);
    }
}

/// Makes an offer that the root server must refuse.
fn refused(p: &mut Process<'_, '_>, number: u16) {
    let session = CapArg::Move(p.make(Kind::Endpoint));
    let mut manager = p.manager();
    let r = manager.offer(number, &counter::META, session, limit());
    server::refused("offer", r);
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let run = aspis_boot::env::run(p.environment).unwrap_or(0);
    let _ = p.named(KEEP);
    let memory = p.named(KEEP_MEMORY);
    let kept = p.map(memory, 1);
    let runs = kept.read_word(0).unwrap_or(0) + 1;
    assert!(kept.write_word(0, runs), "the keep memory isn't mapped");
    say!(p, "is on its run {run}, the {runs}th that its memory saw");

    let known = Known::default();
    let mut server = server::start(p, "offer", &SERVED, &known);
    // A route expects the offer, so it can't be ready before this.
    server::refused("ready", p.manager().ready(limit()));
    // No route names another number, and each is taken once in a run.
    refused(p, NUMBER + 1);
    server::offer(p, &mut server, &SERVED[0], NUMBER);
    refused(p, NUMBER);
    p.ready();
    server::serve(&mut server, &mut Offers(Counter { count: 0, run }));
    #[allow(unreachable_code)]
    stay()
}
