// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root server stops, or tries to, when the node shuts down (C72;
//! ADR 0081, rule 4), and asks now and then whether it still answers (C73;
//! ADR 0082, rule 7). It serves `aspis.lifecycle`, whose session it offers
//! before it is ready, and a counter for its clients, if it has any.
//!
//! - `STOP`: what it does when it is asked to finish. `finishes` and
//!   `unfinished` answer. `never`, `spins` and `faults` don't. `deaf` takes
//!   no call at all from when it is ready.
//! - `STOP_MS`: how long it waits before that.
//! - `TURN_MS`: how long each of its turns takes, or 0.
//! - `MINTS`: `1` if others have a grant of it.
//! - `DEAF_AFTER`: its first run takes no call at all once it has answered so
//!   many times that it does. Without it, every run goes on.
//!
//! None of them goes on for good: after [`LONG_MS`] the root server has
//! failed to end it, and it says so.

use aspis_boot::check::LIFECYCLE_OFFER;
use aspis_call::MAX_INLINE;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_rt::slots::CSlot;
use aspis_rt::time::Deadline;
use aspis_session::Turn;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::Unknown;

use crate::interfaces::org::example::counter::v1 as counter;
use crate::server::{self, Itself, Known};
use crate::store::Counter;
use crate::{Process, fault, sleep_ms};

static SERVED: [Served; 2] = [
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
    Served {
        meta: &counter::META,
        highest_minor: counter::MINOR,
    },
];

/// The detail that `unfinished` gives.
const DETAIL: u32 = 7;
/// Longer than any run goes on.
const LONG_MS: u64 = 120_000;

/// Waits for the root server to end this.
pub fn hang() -> ! {
    sleep_ms(LONG_MS);
    panic!("nobody ended it");
}

/// The same, with every bit of its share.
pub fn spin() -> ! {
    if let Ok(until) = Deadline::after(LONG_MS * 1_000_000) {
        while until.has_passed() == Ok(false) {
            core::hint::spin_loop();
        }
    }
    panic!("nobody ended it");
}

struct Stopping<'p, 'q, 's> {
    p: &'p Process<'q, 's>,
    counter: Counter,
    /// How often it has said that it answers.
    answered: u64,
}

server::no_streams!(Stopping<'_, '_, '_>);

impl lifecycle::Server for Stopping<'_, '_, '_> {
    type Cap = CSlot;

    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        let does = self.p.text("STOP");
        say!(self.p, "is asked to finish, and {does}");
        sleep_ms(self.p.number("STOP_MS"));
        let unknown_ = Unknown::default();
        match does {
            "finishes" => Ok(lifecycle::methods::stop::Reply { unknown_ }),
            "unfinished" => Err(Fail::app(lifecycle::errors::Error::Unfinished(
                lifecycle::errors::detail::Unfinished {
                    detail: DETAIL,
                    unknown_,
                },
            ))),
            "never" => {
                say!(self.p, "never finishes, and its time to say so has come");
                hang()
            }
            "spins" => spin(),
            "faults" => fault(),
            _ => panic!("what is {does}?"),
        }
    }

    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Result<lifecycle::methods::alive::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        self.answered += 1;
        aspis_session::lifecycle::alive()
    }
}

impl Service<CSlot> for Stopping<'_, '_, '_> {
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
            0 => lifecycle::dispatch(self, req, resp),
            _ => counter::dispatch(&mut self.counter, req, resp),
        }
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    // Its name in the manifest, since several entries do this.
    p.name = p.text("NAME");
    let known = Known::default();
    let mut server = server::start(p, "main", &SERVED, &known);
    let (number, _, _) = LIFECYCLE_OFFER;
    server::offer(p, &mut server, &SERVED[0], number);
    if p.text("MINTS") == "1" {
        server::announce(p, &mut server);
    }
    p.ready();
    if p.text("STOP") == "deaf" {
        hang();
    }
    let turn_ms = p.number("TURN_MS");
    let counter = Counter { count: 0, run: 0 };
    let deaf_after = match p.text("DEAF_AFTER") {
        "" => None,
        _ => (p.run() == 1).then(|| p.number("DEAF_AFTER")),
    };
    let mut service = Stopping {
        p,
        counter,
        answered: 0,
    };
    let mut buf = [0; MAX_INLINE];
    loop {
        match server.turn(&mut service, &mut buf) {
            Turn::Message | Turn::Advance(_) => {}
            t => panic!("the server's turn: {t:?}"),
        }
        if deaf_after.is_some_and(|n| service.answered >= n) {
            say!(p, "takes no more calls");
            hang();
        }
        if turn_ms > 0 {
            sleep_ms(turn_ms);
        }
    }
}
