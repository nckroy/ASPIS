// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The watchdog's driver (ADR 0075): it serves `aspis.watchdog`. It drives the
//! one of the two that the machine has:
//!
//! - **the generic watchdog,** with `mmio0` for its control frame and `mmio1` for
//!   its refresh frame. Its interrupt says only that the first stage has run out,
//!   which `state` answers too, so the driver leaves it alone;
//! - **the Raspberry Pi 4's,** whose registers are all in `mmio0`. It counts 16 s
//!   at the most, so the driver feeds it between the pets
//!   ([`aspis_driver::pm_wdt`]).
//!
//! **A new run leaves the watchdog as it is.** One that is armed stays so
//! while its driver is started again: whoever armed it pets it afterwards,
//! or the machine is reset, as it should be when the driver never comes back.
//!
//! **The Raspberry Pi 4's says from where the board starts next,** too, since that
//! is in the same registers (`start_from`). The generic one can't.
//!
//! **If the manifest says that it watches the node** ([`WATCHES`]), it offers
//! the root server a session, which arms the watchdog and pets it.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_driver::gwdt::{Gwdt, NotArmed, OutOfRange, State};
use aspis_driver::pm_wdt::PmWdt;
use aspis_driver::server::{self, Itself};
use aspis_driver::{Process, no_streams, say, with};
use aspis_interfaces::aspis::watchdog::v1 as watchdog;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_rt::window::Mmio;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::Unknown;

use watchdog::errors::{Error, detail};
use watchdog::methods::{arm, disarm, pet, start_from, state};
use watchdog::types::Origin;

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

/// The hardware.
enum Device {
    Generic(Gwdt<Mmio, Mmio>),
    Pi(PmWdt<Mmio>),
}

impl Device {
    /// Takes what the device manager gave, as it is.
    fn adopt(p: &mut Process<'_, '_>) -> Device {
        // Both count at the rate of the system's counter, or are told it.
        let hz = p.caller.timing.hz;
        let registers = p.registers("mmio0", FRAME_BITS);
        // Only the generic one has two frames (`aspis_devices::tree`).
        match p.start.cap("mmio1") {
            Some(_) => {
                Device::Generic(Gwdt::adopt(registers, p.registers("mmio1", FRAME_BITS), hz))
            }
            None => Device::Pi(PmWdt::adopt(registers, hz)),
        }
    }

    fn arm(&mut self, ms: u32) -> Result<u32, OutOfRange> {
        match self {
            Device::Generic(d) => d.arm(ms),
            Device::Pi(d) => d.arm(ms, now()),
        }
    }

    fn pet(&mut self) -> Result<(), NotArmed> {
        match self {
            Device::Generic(d) => d.pet(),
            Device::Pi(d) => d.pet(now()),
        }
    }

    fn disarm(&mut self) {
        match self {
            Device::Generic(d) => d.disarm(),
            Device::Pi(d) => d.disarm(),
        }
    }

    fn state(&self) -> State {
        match self {
            Device::Generic(d) => d.state(),
            Device::Pi(d) => d.state(now()),
        }
    }

    /// Whether the machine starts from there next.
    fn start_from(&mut self, origin: Origin) -> bool {
        match (self, origin) {
            (Device::Pi(d), Origin::USUAL) => d.start_from_computer(false),
            (Device::Pi(d), Origin::COMPUTER) => d.start_from_computer(true),
            _ => return false,
        }
        true
    }

    /// What it needs between two calls, and when it needs it again.
    fn look(&mut self) -> Option<u64> {
        match self {
            Device::Generic(_) => None,
            Device::Pi(d) => d.look(now()),
        }
    }
}

/// The count of the clock.
fn now() -> u64 {
    match time::now() {
        Ok(n) => n,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

struct Watchdog {
    device: Device,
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

    fn start_from<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: start_from::Request<'a>,
    ) -> Result<start_from::Reply<'a>, Fail<'a, Error<'a>>> {
        let unknown_ = Unknown::default();
        if self.device.start_from(req.origin) {
            Ok(start_from::Reply { unknown_ })
        } else {
            Err(Fail::app(Error::Unsupported(detail::Unsupported {
                unknown_,
            })))
        }
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let device = Device::adopt(p);
    let armed = device.state().armed;
    let offer = (p.text(WATCHES) == "1").then_some(OFFER);
    let mut server = server::offering::start(p, "watchdog", &SERVED, offer);
    say!(
        p,
        "ready: the watchdog is {}",
        if armed { "armed already" } else { "not armed" }
    );
    server::serve_and(&mut server, &mut Watchdog { device }, |w| w.device.look())
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "watchdog", run)
}

aspis_rt::entry!(main);
