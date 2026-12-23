// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of a virtio disk (ADR 0075, rule 6), which serves
//! `aspis.block` to one client at a time.
//!
//! It has one thread, and does one request at a time: while the disk works
//! on one, other calls wait. The longest takes
//! [`aspis_driver::blk::LONGEST_MS`]. What the requests do, and what a disk
//! that fails leaves in doubt, is [`aspis_driver::blk`]'s, tested on the
//! host.
//!
//! **The root server's question** whether it still takes calls waits as they do
//! (`aspis.lifecycle`; ADR 0082, rule 7), so its row gives it more than twice
//! that time. It answers `stop` at once: what a client wrote and didn't flush
//! is the client's to finish (C72's step 5).
//!
//! **The disk reaches only the entry's keep memory,** which no other process
//! ever gets: a request that is in flight when this run ends may still write
//! there. The client's buffer is an object of this run, and the driver
//! copies.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_driver::blk::{self, BUFFER, Disk, Ended, SHAPE, Serial};
use aspis_driver::lent::LentMemory;
use aspis_driver::pci::Function;
use aspis_driver::server::{self, Itself, giving};
use aspis_driver::virtio::Virtio;
use aspis_driver::{Device as _, Process, no_streams, say, with};
use aspis_interfaces::aspis::block::v1 as block;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::{Bytes, Unknown};

use block::errors::{Error, detail};
use block::methods;

static SERVED: [Served; 2] = [
    Served {
        meta: &block::META,
        highest_minor: block::MINOR,
    },
    server::LIFECYCLE,
];
/// The place of the disk in it.
const DISK: u8 = 0;

struct Driver<'c> {
    /// The disk and its client.
    disk: Disk<Virtio<'c, 1>, LentMemory<'c>>,
    /// The serial number that the last answer gave.
    serial: Option<Serial>,
}

no_streams!(Driver<'_>);

impl Service<CSlot> for Driver<'_> {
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
        if served != DISK {
            return server::idle(req, resp);
        }
        block::dispatch(self, req, resp);
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

/// The run can't go on with its disk. The root server says when the next
/// one starts.
fn ended(why: Ended) -> ! {
    panic!("{why}");
}

fn fail<'a>(e: blk::Error) -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::app(match e {
        blk::Error::OutOfRange => Error::OutOfRange(detail::OutOfRange { unknown_ }),
        blk::Error::ReadOnly => Error::ReadOnly(detail::ReadOnly { unknown_ }),
        blk::Error::NotOpen => Error::NotOpen(detail::NotOpen { unknown_ }),
        blk::Error::DeviceFailed { all } => {
            Error::DeviceFailed(detail::DeviceFailed { all, unknown_ })
        }
        blk::Error::Ended(why) => ended(why),
    })
}

/// A badge is a session here (`giving::LIMITS`), and none comes twice in a
/// run.
impl block::Server for Driver<'_> {
    type Cap = CSlot;

    fn info<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::info::Request<'a>,
    ) -> Answer<'a, methods::info::Reply<'a>> {
        let i = self.disk.info(cx.badge);
        Ok(methods::info::Reply {
            sectors: i.sectors,
            max_sectors: i.max_sectors,
            read_only: i.read_only,
            open: i.open,
            unknown_: Unknown::default(),
        })
    }

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::open::Request<'a>,
    ) -> Answer<'a, methods::open::Reply<'a, CapArg<'a, CSlot>>> {
        if let Err(why) = self.disk.open(cx.badge) {
            ended(why);
        }
        Ok(methods::open::Reply {
            buffer: CapArg::Share(self.disk.buffer.lent.lend()),
            size: BUFFER as u32,
            unknown_: Unknown::default(),
        })
    }

    fn read<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::read::Request<'a>,
    ) -> Answer<'a, methods::read::Reply<'a>> {
        let r = self
            .disk
            .read(cx.badge, req.sector, req.sectors, req.offset);
        let unknown_ = Unknown::default();
        r.map(|()| methods::read::Reply { unknown_ }).map_err(fail)
    }

    fn write<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::write::Request<'a>,
    ) -> Answer<'a, methods::write::Reply<'a>> {
        let r = self
            .disk
            .write(cx.badge, req.sector, req.sectors, req.offset);
        let unknown_ = Unknown::default();
        r.map(|()| methods::write::Reply { unknown_ }).map_err(fail)
    }

    fn flush<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::flush::Request<'a>,
    ) -> Answer<'a, methods::flush::Reply<'a>> {
        let unknown_ = Unknown::default();
        let r = self.disk.flush(cx.badge);
        r.map(|()| methods::flush::Reply { unknown_ }).map_err(fail)
    }

    fn serial<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::serial::Request<'a>,
    ) -> Answer<'a, methods::serial::Reply<'a>> {
        self.serial = self.disk.serial().map_err(fail)?;
        let serial = self.serial.as_ref();
        Ok(methods::serial::Reply {
            serial: serial.map(|s| Bytes::Borrowed(s.as_bytes())),
            unknown_: Unknown::default(),
        })
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let function = Function::bind(p, "pci");
    let buffer = LentMemory::make(p, LentMemory::pages(BUFFER));
    let virtio = Virtio::open(p, function, SHAPE, None);
    let translated = virtio.translated();
    let disk = match Disk::start(virtio, buffer) {
        Ok(d) => d,
        Err(why) => ended(why),
    };
    let mut server = giving::start(p, "block", &SERVED);
    p.ready();
    let i = disk.info(0);
    let writes = if i.read_only { "read-only, " } else { "" };
    let behind = if translated { "behind" } else { "not behind" };
    say!(
        p,
        "ready: {} sectors, {writes}{} at once, {behind} an IOMMU",
        i.sectors,
        i.max_sectors
    );
    let serial = None;
    server::serve(&mut server, &mut Driver { disk, serial })
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "virtio-blk", run)
}

aspis_rt::entry!(main);
