// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A PCIe function, as its driver has it: the client of `aspis.pci` (ADR
//! 0075, rule 5).
//!
//! The order: [`Function::open`] first, which resets the function and takes
//! it from whoever had it. Then its registers, its interrupts and its
//! device capability, in any order. Bus mastering comes last, once the
//! driver has reset its device.
//!
//! A refusal here ends the driver, since it can only be a mistake or a
//! function that can't be used. [`Function::client`] is for whoever wants
//! the answer.

use aspis_interfaces::aspis::pci::v1 as pci;
use aspis_rt::kernel::DeviceMemory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::Mmio;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::channel::WithCaps;
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use pci::errors::Error;
use pci::methods::{bar, bus_master, info, open, read_config, vector};

use crate::irq::Irq;
use crate::{Process, limit, opts};

/// A page, in octets.
const PAGE: u64 = 4096;

/// The session with the PCIe driver, of the function whose role the grant
/// names.
pub struct Function<'c> {
    pub client: pci::Client<Session<'c, Rt>>,
}

/// What [`Function::open`] gives.
#[derive(Clone, Copy, Debug)]
pub struct Opened {
    /// The slot of the device capability.
    pub device: CSlot,
    /// Whether an IOMMU (input/output memory management unit) stands between
    /// the device and memory.
    pub translated: bool,
}

/// What the function is.
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub requester: u32,
    pub vendor: u16,
    pub device: u16,
    /// How many interrupts its driver can have.
    pub vectors: u8,
}

impl<'c> Function<'c> {
    /// Binds by the grant that CAPS names `name`.
    pub fn bind(p: &Process<'c, '_>, name: &str) -> Function<'c> {
        let mut binder = Binder::new(p.caller, p.named(name));
        let want = Want::all(&pci::META, p.name);
        match binder.bind(&want, limit()) {
            Ok(channel) => Function {
                client: pci::Client { channel },
            },
            Err(e) => panic!("no session with the PCIe driver: {e:?}"),
        }
    }

    pub fn info(&mut self) -> Info {
        let unknown_ = Unknown::default();
        match self.client.info(&opts(), info::Request { unknown_ }) {
            Ok(i) => Info {
                requester: i.requester,
                vendor: i.vendor,
                device: i.device,
                vectors: i.vectors,
            },
            Err(e) => panic!("pci/info: {e:?}"),
        }
    }

    /// Takes the function over, reset and with bus mastering off.
    pub fn open(&mut self) -> Opened {
        let unknown_ = Unknown::default();
        let r = self.client.open(&opts(), open::Request { unknown_ });
        let WithCaps { reply, mut caps } = match r {
            Ok(r) => r,
            Err(e) => panic!("pci/open: {e:?}"),
        };
        Opened {
            device: got(caps.take(reply.device)),
            translated: reply.translated,
        }
    }

    /// Maps the registers of a BAR (base address register). `None` where the
    /// function has no memory BAR of that number, or its driver may not have
    /// it.
    pub fn registers(&mut self, p: &mut Process<'_, '_>, index: u8) -> Option<Mmio> {
        let unknown_ = Unknown::default();
        let r = self.client.bar(&opts(), bar::Request { index, unknown_ });
        let WithCaps { reply, mut caps } = match r {
            Ok(r) => r,
            Err(e) if matches!(e.app(), Some(Error::NoBar(_))) => return None,
            Err(e) => panic!("pci/bar {index}: {e:?}"),
        };
        let memory = DeviceMemory::from(Slot(got(caps.take(reply.registers)).address));
        // Its size is a power of two, and its object at least a page.
        let pages = reply.size.div_ceil(PAGE);
        match Mmio::map_in(p.addresses(pages), memory, 0) {
            Ok(m) => Some(m),
            Err((_, e)) => panic!("can't map BAR {index}: {e:?}"),
        }
    }

    /// The interrupt of a vector, with an eventcount of its own.
    pub fn interrupt(&mut self, p: &mut Process<'_, '_>, index: u8) -> Irq {
        let handler = self.vector(index);
        Irq::of(p, handler)
    }

    /// The handler of a vector's interrupt.
    pub fn vector(&mut self, index: u8) -> CSlot {
        let unknown_ = Unknown::default();
        let request = vector::Request { index, unknown_ };
        let WithCaps { reply, mut caps } = match self.client.vector(&opts(), request) {
            Ok(r) => r,
            Err(e) => panic!("pci/vector {index}: {e:?}"),
        };
        got(caps.take(reply.handler))
    }

    /// The 32 bits of its configuration space at `offset`, a multiple of 4.
    pub fn configuration(&mut self, offset: u16) -> Option<u32> {
        let request = read_config::Request {
            offset,
            size: 4,
            unknown_: Unknown::default(),
        };
        let r = self.client.read_config(&opts(), request);
        r.map(|r| r.value).ok()
    }

    /// Lets the device reach memory by itself, or stops it. Whether that
    /// went well.
    pub fn bus_master(&mut self, on: bool) -> bool {
        let unknown_ = Unknown::default();
        let request = bus_master::Request { on, unknown_ };
        self.client.bus_master(&opts(), request).is_ok()
    }
}

/// The capability that a field of a reply names. The stub has checked that
/// it came, with its kind and its rights.
fn got(cap: Option<CSlot>) -> CSlot {
    match cap {
        Some(c) => c,
        None => panic!("the PCIe driver's answer lacks its capability"),
    }
}
