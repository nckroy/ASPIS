// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manager that others hold grants on, and which can end in the middle of a
//! client's start.
//!
//! - It serves `org.example.counter`. `run` says which run of it answers.
//! - `next` ends its first run by a fault, and counts in the later ones.
//! - With `ENDS=1`, a manager holds a grant on another one, `one`. Once its
//!   first run is ready, it waits for [`MIDDLE_MS`], serves nobody, and then
//!   calls `next` there. The root server starts the entry behind it
//!   meanwhile. It has that entry's grant minted by `one`, and waits for this
//!   manager to do the same. So the start loses `one` in the middle.

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Want};
use idl_rt::channel::{CallOptions, Ctx, Fail, Request, Responder};
use idl_rt::view::Unknown;

use crate::interfaces::org::example::counter::v1::{self as counter, errors::Error, methods};
use crate::server::{self, Itself, Known};
use crate::{Process, limit, sleep_ms, until_ms};

static SERVED: [Served; 1] = [Served {
    meta: &counter::META,
    highest_minor: counter::MINOR,
}];

/// How long the root server has to come to the middle of the next start. It
/// takes about a tenth of this on one core of a laptop.
const MIDDLE_MS: u64 = 1_500;
/// How long the call may take that the other manager never answers.
const LAST_MS: u64 = 1_000;

struct Keeper {
    run: u16,
    count: u64,
}

impl counter::Server for Keeper {
    type Cap = CSlot;

    fn next<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::next::Request<'a>,
    ) -> Result<methods::next::Reply<'a>, Fail<'a, Error<'a>>> {
        if self.run == 1 {
            crate::fault();
        }
        self.count += 1;
        Ok(methods::next::Reply {
            count: self.count,
            unknown_: Unknown::default(),
        })
    }

    fn run<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::run::Request<'a>,
    ) -> Result<methods::run::Reply<'a>, Fail<'a, Error<'a>>> {
        Ok(methods::run::Reply {
            run: self.run,
            unknown_: Unknown::default(),
        })
    }
}

server::no_streams!(Keeper);

impl Service<CSlot> for Keeper {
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
        counter::dispatch(self, req, resp);
    }
}

/// `ENDS`: whether it ends `one`'s first run.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let known = Known::default();
    let mut server = server::start(p, "main", &SERVED, &known);
    server::announce(p, &mut server);
    p.ready();
    let run = p.run();
    if run == 1 && p.text("ENDS") == "1" {
        end_the_other(p);
    }
    server::serve(&mut server, &mut Keeper { run, count: 0 })
}

fn end_the_other(p: &Process<'_, '_>) {
    let mut b = Binder::new(p.caller, p.named("one"));
    let channel = match b.bind(&Want::all(&counter::META, p.name), limit()) {
        Ok(s) => s,
        Err(e) => panic!("bind: {e:?}"),
    };
    sleep_ms(MIDDLE_MS);
    say!(p, "ends the other manager, in the middle of a start");
    let unknown_ = Unknown::default();
    let opts = CallOptions::new(until_ms(LAST_MS).deadline());
    let mut one = counter::Client { channel };
    if let Ok(r) = one.next(&opts, methods::next::Request { unknown_ }) {
        panic!(
            "the other manager counts {}, and should have ended",
            r.count
        );
    }
}
