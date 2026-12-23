// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The generic watchdog's driver (ADR 0075): it serves `aspis.watchdog`.
//!
//! `mmio0` is the watchdog's control frame, and `mmio1` its refresh frame.
//! Its interrupt says only that the first stage has run out, which `state`
//! answers too, so the driver leaves it alone.
//!
//! **A new run leaves the watchdog as it is.** One that is armed stays so
//! while its driver is started again: whoever armed it pets it afterwards,
//! or the machine is reset, as it should be when the driver never comes back.
//!
//! **If the manifest says that it watches the node** ([`WATCHES`]), it offers
//! the root server a session, which arms the watchdog and pets it.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_driver::gwdt::Gwdt;
use aspis_driver::server::{self, Itself};
use aspis_driver::{Process, no_streams, say, with};
use aspis_interfaces::aspis::watchdog::v1 as watchdog;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::window::Mmio;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::Unknown;

use watchdog::errors::{Error, detail};
use watchdog::methods::{arm, disarm, pet, state};

/// Each frame takes a page.
const FRAME_BITS: u8 = 12;

static SERVED: [Served; 1] = [Served {
    meta: &watchdog::META,
    highest_minor: watchdog::MINOR,
}];

/// The variable with "1" that the boot manifest's table gives the entry that
/// drives the node's watchdog (`tools/boot-manifest/src/table.rs`).
const WATCHES: &str = "WATCHES";
/// The number of the offer (`aspis_boot::check::WATCHDOG_OFFER`).
const OFFER: u16 = aspis_boot::check::WATCHDOG_OFFER.0;

struct Watchdog {
    device: Gwdt<Mmio, Mmio>,
}

no_streams!(Watchdog);

impl Service<CSlot> for Watchdog {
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
        watchdog::dispatch(self, req, resp);
    }
}

impl watchdog::Server for Watchdog {
    type Cap = CSlot;

    fn arm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: arm::Request<'a>,
    ) -> Result<arm::Reply<'a>, Fail<'a, Error<'a>>> {
        let unknown_ = Unknown::default();
        match self.device.arm(req.timeout_ms) {
            Ok(actual_ms) => Ok(arm::Reply {
                actual_ms,
                unknown_,
            }),
            Err(_) => Err(Fail::app(Error::OutOfRange(detail::OutOfRange {
                unknown_,
            }))),
        }
    }

    fn pet<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: pet::Request<'a>,
    ) -> Result<pet::Reply<'a>, Fail<'a, Error<'a>>> {
        let unknown_ = Unknown::default();
        match self.device.pet() {
            Ok(()) => Ok(pet::Reply { unknown_ }),
            Err(_) => Err(Fail::app(Error::NotArmed(detail::NotArmed { unknown_ }))),
        }
    }

    fn disarm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: disarm::Request<'a>,
    ) -> Result<disarm::Reply<'a>, Fail<'a, Error<'a>>> {
        self.device.disarm();
        Ok(disarm::Reply {
            unknown_: Unknown::default(),
        })
    }

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: state::Request<'a>,
    ) -> Result<state::Reply<'a>, Fail<'a, Error<'a>>> {
        let s = self.device.state();
        Ok(state::Reply {
            armed: s.armed,
            warned: s.warned,
            unknown_: Unknown::default(),
        })
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let control = p.registers("mmio0", FRAME_BITS);
    let refresh = p.registers("mmio1", FRAME_BITS);
    // It counts at the rate of the system's counter.
    let device = Gwdt::adopt(control, refresh, p.caller.timing.hz);
    let armed = device.state().armed;
    let offer = (p.text(WATCHES) == "1").then_some(OFFER);
    let mut server = server::offering::start(p, "watchdog", &SERVED, offer);
    say!(
        p,
        "ready: the watchdog is {}",
        if armed { "armed already" } else { "not armed" }
    );
    server::serve(&mut server, &mut Watchdog { device })
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "watchdog", run)
}

aspis_rt::entry!(main);
