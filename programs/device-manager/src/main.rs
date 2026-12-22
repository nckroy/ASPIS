// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The device manager (ADR 0075, rule 1). It holds no device, no memory of
//! one, and no job. It reads the device tree, says which manifest entry
//! drives what, and has the root server start those entries
//! (`aspis.device_authority`). To the PCIe driver, its client, it answers
//! which role each function has (`aspis.devices`).
//!
//! **The order.** It reads the tree, starts to serve, says that it is ready,
//! and only then asks for the drivers of the tree's devices: the PCIe driver
//! can then bind as soon as it runs. The matching itself is
//! `aspis-devices`', tested on the host.
//!
//! **What it leaves alone.** A run that starts after another asks for the
//! same drivers again, which the root server leaves running. An entry that
//! the manifest lacks costs a line of the log and nothing more.
//!
//! `/chosen`, a node of the tree, holds the boot's random seed. The device
//! manager never reads that node, and never logs what a tree says but in the
//! terms of `aspis-devices`.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_devices::roles::Functions;
use aspis_devices::tree::{self, Tree};
use aspis_devices::{Ask, Bus};
use aspis_driver::server::{self, Itself};
use aspis_driver::{Process, no_streams, now_ms, opts, say, with};
use aspis_interfaces::aspis::device_authority::v1 as authority;
use aspis_interfaces::aspis::devices::v1 as devices;
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::window::Ro;
use aspis_session::{Rt, Session};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::ErrorKind;
use idl_rt::kernel::Slot;
use idl_rt::view::{Str, Unknown};

use authority::errors::Error as Refused;
use devices::errors::{Error, detail};
use devices::methods::{bridge, function, scanned};

static SERVED: [Served; 1] = [Served {
    meta: &devices::META,
    highest_minor: devices::MINOR,
}];

/// Reads the device tree. A machine without one, or one whose tree can't be
/// read, has no devices.
fn read_tree(p: &mut Process<'_, '_>) -> Tree {
    let Some(object) = p.start.cap("device_tree") else {
        say!(p, "the machine has no device tree");
        return Tree::EMPTY;
    };
    let object = Memory::from(Slot(object));
    let pages = match memory::Calls::info(&object) {
        Ok(i) => i.pages,
        Err(e) => panic!("the device tree's memory: {e:?}"),
    };
    let there = match Ro::map_in(p.addresses(pages), object, 0) {
        Ok(m) => m,
        Err((_, e)) => panic!("can't map the device tree: {e:?}"),
    };
    match tree::read(there.bytes()) {
        Ok(t) => t,
        Err(e) => {
            say!(p, "the device tree can't be read: {e}");
            Tree::EMPTY
        }
    }
}

/// The session with the root server's device authority.
struct Authority<'c, 'p, 's> {
    client: authority::Client<Session<'c, Rt>>,
    /// For the log.
    p: &'c Process<'p, 's>,
}

impl Authority<'_, '_, '_> {
    /// Asks for one driver. A refusal is a mistake in the manifest or in the
    /// tree, or an entry that this node doesn't have. It is logged, and the
    /// other drivers are asked for all the same.
    fn ask(&mut self, ask: &Ask) {
        let r = &ask.resources;
        let request = authority::methods::start::Request {
            entry: Str::Borrowed(ask.entry),
            memory: r.memory.as_slice().into(),
            interrupts: r.interrupts.as_slice().into(),
            requesters: r.requesters.clone(),
            again: ask.again,
            unknown_: Unknown::default(),
        };
        let Err(e) = self.client.start(&opts(), request) else {
            return;
        };
        let (p, entry) = (self.p, ask.entry);
        match &e.kind {
            ErrorKind::App(Refused::NoSuchEntry(_)) => {
                say!(p, "the manifest has no driver {entry} to start on request");
            }
            _ => say!(p, "the driver {entry} isn't started: {e:?}"),
        }
    }
}

/// What the PCIe driver asks.
struct Manager<'c, 'p, 's> {
    authority: Authority<'c, 'p, 's>,
    bus: Option<Bus>,
    /// Who got which role: one for the whole run, so that no role ever moves
    /// from one function to another.
    functions: Functions,
}

no_streams!(Manager<'_, '_, '_>);

impl Service<CSlot> for Manager<'_, '_, '_> {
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
        devices::dispatch(self, req, resp);
    }
}

impl devices::Server for Manager<'_, '_, '_> {
    type Cap = CSlot;

    fn bridge<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: bridge::Request<'a>,
    ) -> Result<bridge::Reply<'a>, Fail<'a, Error<'a>>> {
        let unknown_ = Unknown::default();
        let Some(b) = self.bus else {
            return Err(Fail::app(Error::NoBridge(detail::NoBridge { unknown_ })));
        };
        self.functions.bridge();
        Ok(bridge::Reply {
            first_requester: b.first_requester,
            bus: b.bus,
            window_cpu: b.window_cpu,
            window_bus: b.window_bus,
            window_size: b.window_size,
            unknown_,
        })
    }

    fn function<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: function::Request<'a>,
    ) -> Result<function::Reply<'a>, Fail<'a, Error<'a>>> {
        let f = &req.function;
        let unknown_ = Unknown::default();
        match self.functions.function(f.requester, f.vendor, f.device) {
            Ok(role) => Ok(function::Reply { role, unknown_ }),
            Err(_) => Err(Fail::app(Error::TooMany(detail::TooMany { unknown_ }))),
        }
    }

    fn scanned<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: scanned::Request<'a>,
    ) -> Result<scanned::Reply<'a>, Fail<'a, Error<'a>>> {
        for ask in self.functions.scanned(req.first) {
            self.authority.ask(&ask);
        }
        Ok(scanned::Reply {
            unknown_: Unknown::default(),
        })
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let tree = read_tree(p);
    for (kind, why) in tree.skipped() {
        say!(p, "a device is left out: {kind:?}, for its {why:?}");
    }
    let mut server = server::start(p, "devices", &SERVED);
    say!(
        p,
        "ready: {} devices, and {} PCIe host bridge",
        tree.devices().len(),
        if tree.bridge().is_some() { "a" } else { "no" }
    );
    let session = Session::borrowed(p.caller, p.named("device_authority"), authority::MINOR);
    let mut authority = Authority {
        client: authority::Client { channel: session },
        p,
    };
    let (start, mut asked) = (now_ms(), 0);
    for ask in tree.asks() {
        authority.ask(&ask);
        asked += 1;
    }
    say!(p, "asked for {asked} drivers in {} ms", now_ms() - start);
    let mut manager = Manager {
        authority,
        bus: tree.bridge().map(|b| b.bus),
        functions: Functions::new(),
    };
    server::serve(&mut server, &mut manager)
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "device-manager", run)
}

aspis_rt::entry!(main);
