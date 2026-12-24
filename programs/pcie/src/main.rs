// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The PCIe (Peripheral Component Interconnect Express) driver (ADR 0075,
//! rule 5). It alone reaches the bus's configuration space, and it serves
//! `aspis.pci`: each function that has a role goes to the driver whose grant
//! names that role.
//!
//! **What it is started with.** `mmio0` is the configuration space of bus 0,
//! and `mmio1` the part of the bridge's window where registers go. The
//! device capabilities come from `device_control`, which covers the bus's
//! requesters.
//!
//! **The order of a start.**
//!
//! 1. Every function of the bus is turned off, whoever left it on, and then
//!    looked at (`aspis_pci::scan`).
//! 2. The device manager is told of the functions, and answers with their
//!    roles. After a new run of this driver it starts their drivers anew, so
//!    a driver that waits for something else, and would never notice, gets
//!    its device back.
//! 3. The registers of the functions with a role get their places.
//! 4. The driver serves, and says that it is ready. A function's driver can
//!    bind from here on.
//!
//! What a function goes through at an `open` is `aspis_pci::unit`'s, tested
//! on the host, and what this program adds to it is in [`machine`].
//!
//! **The root server asks it** whether it still takes calls
//! (`aspis.lifecycle`; ADR 0082, rule 7), and in a shutdown to stop (ADR 0081,
//! rule 4.7). Then it turns every function off for good
//! (`aspis_pci::Units::stop`): no device reaches memory or sends an interrupt
//! any more, and no `open` gets a function. It resets none, so it answers at
//! once. How many functions don't confirm that they are off is `unfinished`'s
//! `detail`.
//!
//! An end without that is a crash's. The kernel ends the devices with the job,
//! and the next run's scan turns the functions off.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

mod machine;

use aspis_boot::check::KEEP_MEMORY;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_devices::report::{Found, report};
use aspis_devices::roles::FUNCTIONS;
use aspis_driver::reporter::Reporter;
use aspis_driver::server::{self, Itself, giving};
use aspis_driver::{Process, no_streams, now_ms, say, with};
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_interfaces::aspis::pci::v1 as pci;
use aspis_pci::config::read_config;
use aspis_pci::node::Kept;
use aspis_pci::unit::{OpenError, Refused};
use aspis_pci::{Function, Scan, Unit, Units, Window, scan};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::window::Rw;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::kernel::Slot;
use idl_rt::rpc::v1::errors as rpc;
use idl_rt::view::Unknown;

use machine::{Parts, Pcie, Space, describe};
use pci::errors::{Error, detail};
use pci::methods;

/// The configuration space of a bus: 256 functions of 4 KiB each.
const SPACE_BITS: u8 = 20;

static SERVED: [Served; 2] = [
    Served {
        meta: &pci::META,
        highest_minor: pci::MINOR,
    },
    server::LIFECYCLE,
];
/// The place of the bus in it.
const BUS: u8 = 0;

/// What the driver knows, for as long as it runs.
struct Driver<'c, 'p, 's> {
    machine: Pcie<'c, 'p, 's>,
    units: Units,
    /// The page that lasts from one run to the next. Its first word is not 0
    /// once a run may have reset a function.
    kept: Rw,
    first_requester: u32,
}

/// One call, by a session of this role.
struct Call<'d, 'c, 'p, 's> {
    driver: &'d mut Driver<'c, 'p, 's>,
    role: Option<u32>,
}

no_streams!(Driver<'_, '_, '_>);

impl Service<CSlot> for Driver<'_, '_, '_> {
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
        if served != BUS {
            return lifecycle::dispatch(&mut Asked(self), req, resp);
        }
        let role = host.session().role;
        pci::dispatch(&mut Call { driver: self, role }, req, resp);
    }
}

/// A call of the root server's.
struct Asked<'d, 'c, 'p, 's>(&'d mut Driver<'c, 'p, 's>);

impl lifecycle::Server for Asked<'_, '_, '_, '_> {
    type Cap = CSlot;

    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        use lifecycle::errors::{Error, detail};
        match self.0.units.stop(&mut self.0.machine) {
            0 => {
                say!(self.0.machine.p, "every function is off for good");
                aspis_session::lifecycle::stop()
            }
            left => {
                let unknown_ = Unknown::default();
                Err(Fail::app(Error::Unfinished(detail::Unfinished {
                    detail: left,
                    unknown_,
                })))
            }
        }
    }

    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Result<lifecycle::methods::alive::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        aspis_session::lifecycle::alive()
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

fn no_function<'a>() -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::app(Error::NoFunction(detail::NoFunction { unknown_ }))
}

fn not_open<'a>() -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::app(Error::NotOpen(detail::NotOpen { unknown_ }))
}

impl<'c, 'p, 's> Call<'_, 'c, 'p, 's> {
    /// The unit of the session's role, and the machine.
    fn unit(&mut self) -> Option<(&mut Unit, &mut Pcie<'c, 'p, 's>)> {
        let unit = self.driver.units.by_role(self.role?)?;
        Some((unit, &mut self.driver.machine))
    }

    /// A copy of a capability, for an answer.
    fn copy<'a>(&mut self, unit: usize, what: Kept) -> Answer<'a, CapArg<'a, CSlot>> {
        match self.driver.machine.copy(unit, what) {
            Some(c) => Ok(CapArg::Move(c)),
            None => Err(Fail::rpc(rpc::Error::Internal(rpc::detail::Internal {
                unknown_: Unknown::default(),
            }))),
        }
    }
}

impl pci::Server for Call<'_, '_, '_, '_> {
    type Cap = CSlot;

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::info::Request<'a>,
    ) -> Answer<'a, methods::info::Reply<'a>> {
        let first = self.driver.first_requester;
        let (unit, _) = self.unit().ok_or_else(no_function)?;
        let (f, ids) = (unit.function(), unit.function().ids());
        Ok(methods::info::Reply {
            requester: first | u32::from(f.place().number()),
            vendor: ids.vendor,
            device: ids.device,
            subsystem_vendor: ids.subsystem_vendor,
            subsystem: ids.subsystem,
            class: ids.class,
            revision: ids.revision,
            vectors: f.vectors(),
            unknown_: Unknown::default(),
        })
    }

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::open::Request<'a>,
    ) -> Answer<'a, methods::open::Reply<'a, CapArg<'a, CSlot>>> {
        // A run that ends in a function's reset leaves one that doesn't
        // answer. The next run's scan then waits for it.
        assert!(self.driver.kept.write_word(0, 1), "the kept page is gone");
        let (unit, machine) = self.unit().ok_or_else(no_function)?;
        let (index, role) = (unit.index(), unit.role());
        // A badge is a session here (`giving::LIMITS`), and none comes twice.
        match unit.open(machine, cx.badge) {
            Ok(device) => {
                let translated = device.translated;
                let device = self.copy(index, Kept::Device)?;
                Ok(methods::open::Reply {
                    device,
                    translated,
                    unknown_: Unknown::default(),
                })
            }
            Err(OpenError::Failed(why)) => {
                machine.note(format_args!("the function of role {role} failed: {why:?}"));
                let unknown_ = Unknown::default();
                Err(Fail::app(Error::FunctionFailed(detail::FunctionFailed {
                    unknown_,
                })))
            }
            Err(OpenError::Fatal(e)) => panic!("role {role} can't be opened: {e}"),
        }
    }

    fn bar<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::bar::Request<'a>,
    ) -> Answer<'a, methods::bar::Reply<'a, CapArg<'a, CSlot>>> {
        let (unit, _) = self.unit().ok_or_else(not_open)?;
        let bar = unit.bar(cx.badge, req.index).map_err(|e| match e {
            Refused::NotOpen => not_open(),
            Refused::None => Fail::app(Error::NoBar(detail::NoBar {
                unknown_: Unknown::default(),
            })),
        })?;
        let index = unit.index();
        Ok(methods::bar::Reply {
            registers: self.copy(index, Kept::Bar(req.index))?,
            size: bar.size,
            unknown_: Unknown::default(),
        })
    }

    fn vector<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::vector::Request<'a>,
    ) -> Answer<'a, methods::vector::Reply<'a, CapArg<'a, CSlot>>> {
        let (unit, _) = self.unit().ok_or_else(not_open)?;
        unit.vector(cx.badge, req.index).map_err(|e| match e {
            Refused::NotOpen => not_open(),
            Refused::None => Fail::app(Error::NoVector(detail::NoVector {
                unknown_: Unknown::default(),
            })),
        })?;
        let index = unit.index();
        Ok(methods::vector::Reply {
            handler: self.copy(index, Kept::Handler(req.index))?,
            unknown_: Unknown::default(),
        })
    }

    fn read_config<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::read_config::Request<'a>,
    ) -> Answer<'a, methods::read_config::Reply<'a>> {
        let (unit, machine) = self.unit().ok_or_else(no_function)?;
        let place = unit.function().place();
        let unknown_ = Unknown::default();
        match read_config(machine, place, req.offset, req.size) {
            Some(value) => Ok(methods::read_config::Reply { value, unknown_ }),
            None => Err(Fail::app(Error::BadOffset(detail::BadOffset { unknown_ }))),
        }
    }

    fn bus_master<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::bus_master::Request<'a>,
    ) -> Answer<'a, methods::bus_master::Reply<'a>> {
        let (unit, machine) = self.unit().ok_or_else(not_open)?;
        match unit.bus_master(machine, cx.badge, req.on) {
            Ok(()) => Ok(methods::bus_master::Reply {
                unknown_: Unknown::default(),
            }),
            Err(_) => Err(not_open()),
        }
    }
}

/// A function in the device manager's terms.
fn found(f: &Function) -> Found {
    let ids = f.ids();
    Found {
        place: f.place().number(),
        vendor: ids.vendor,
        device: ids.device,
        subsystem_vendor: ids.subsystem_vendor,
        subsystem: ids.subsystem,
        class: ids.class,
        revision: ids.revision,
    }
}

/// The endpoints of the bus, in rising order of place, and how many.
fn endpoints(scan: &Scan) -> ([Found; FUNCTIONS], usize) {
    let mut all = [Found::default(); FUNCTIONS];
    let mut n = 0;
    for (to, f) in all
        .iter_mut()
        .zip(scan.functions().filter(|f| f.is_endpoint()))
    {
        *to = found(f);
        n += 1;
    }
    (all, n)
}

/// Gives the functions their roles, and logs what is there.
fn units(p: &Process<'_, '_>, scan: &Scan, roles: &[Option<u32>]) -> Units {
    let mut units = Units::new();
    let mut roles = roles.iter();
    for f in scan.functions() {
        let role = if f.is_endpoint() {
            roles.next().copied().flatten()
        } else {
            None
        };
        let (at, ids) = (f.place(), f.ids());
        let (slot, number) = (at.device(), at.function());
        let what = format_args!("{:04x}:{:04x}", ids.vendor, ids.device);
        match role {
            Some(r) => say!(p, "function {slot}.{number}, {what}, has role {r}"),
            None => say!(p, "function {slot}.{number}, {what}, has no role"),
        }
        if let Some(why) = f.fault() {
            say!(p, "function {slot}.{number} can't be used: {why}");
        }
        if let Some(r) = role
            && units.add(r, *f).is_err()
        {
            // It stays off.
            say!(p, "there is no more room for role {r}");
        }
    }
    if scan.dropped() > 0 {
        let n = scan.dropped();
        say!(p, "{n} functions more answered, and stay off");
    }
    units
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let begun = now_ms();
    let mut space = Space(p.registers("mmio0", SPACE_BITS));
    let memory = Memory::from(Slot(p.named(KEEP_MEMORY).address));
    let kept = match Rw::map_in(p.addresses(1), memory, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("can't map the kept page: {e:?}"),
    };
    let again = kept.read_word(0) != Some(0);
    let scan = scan(&mut space, again);
    let scanned = now_ms();

    let (all, n) = endpoints(&scan);
    let mut manager = Reporter::new(p, "devices");
    // A run reports once, so this is always its first.
    let answer = match report(&mut manager, all.get(..n).unwrap_or(&[]), true) {
        Ok(a) => a,
        Err(e) => panic!("no report to the device manager: {e:?}"),
    };
    let reported = now_ms();

    let mut units = units(p, &scan, &answer.roles);
    let bus = answer.bus;
    let Some(window) = Window::new(bus.window_bus, bus.window_size) else {
        panic!("the bridge's window can't be used: {bus:?}");
    };
    let plan = units.place(window);
    let parts = Parts::make(p, &units, &plan);
    for u in units.iter() {
        let (f, role) = (u.function(), u.role());
        if let Some(why) = f.fault() {
            say!(p, "role {role} gets nothing: {why}");
            continue;
        }
        say!(p, "role {role}{}", describe(f.bars(), f.msix()));
        if !f.has_registers() {
            say!(p, "role {role} has no registers for its driver");
        }
    }
    let mut server = giving::start(p, "pci", &SERVED);
    p.ready();
    let (looked, told) = (scanned - begun, reported - scanned);
    let how = if again { "again " } else { "" };
    say!(
        p,
        "ready: {} functions, scanned {how}in {looked} ms, reported in {told} ms, {} tries",
        scan.functions().count(),
        answer.tries
    );
    let first_requester = bus.first_requester;
    let mut driver = Driver {
        machine: parts.machine(p, space, first_requester),
        units,
        kept,
        first_requester,
    };
    server::serve(&mut server, &mut driver)
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "pcie", run)
}

aspis_rt::entry!(main);
