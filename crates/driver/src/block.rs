// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The program of a disk's driver, which serves `aspis.block` (ADR 0075, rule 6),
//! whatever the disk is: to one client at a time, or to one in each of the disk's
//! two places (ADR 0111).
//!
//! It has one thread, and does one request at a time: while the disk works
//! on one, other calls wait. The longest takes [`crate::blk::LONGEST_MS`]. What
//! the requests do, and what a disk that fails leaves in doubt, is
//! [`crate::blk`]'s, tested on the host.
//!
//! **The root server's question** whether it still takes calls waits as they do
//! (`aspis.lifecycle`; ADR 0082, rule 7), so its row gives it more than twice
//! that time. It answers `stop` at once: what a client wrote and didn't flush
//! is the client's to finish.
//!
//! **Whose place it is** says the role of the client's grant, which the boot manifest
//! gives, and not the client. A role without a place here gets nothing.
//!
//! **The client's buffer** is an object of this run, and the driver copies: no
//! disk reaches it.

// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

use core::fmt::Display;

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::block::v1 as block;
use aspis_rt::slots::CSlot;
use idl_rt::cap::CapArg;
use idl_rt::channel::{self, Ctx, Fail, Request, Responder};
use idl_rt::rpc::v1::errors::{Error as RpcError, detail as rpc};
use idl_rt::view::{Bytes, Unknown};

use block::errors::{Error, detail};
use block::methods;

use crate::Process;
use crate::blk::{self, BUFFER, Disk, Ended, Info, Medium, Serial};
use crate::lent::LentMemory;
use crate::server::{self, Itself, giving};

static SERVED: [Served; 2] = [
    Served {
        meta: &block::META,
        highest_minor: block::MINOR,
    },
    server::LIFECYCLE,
];
/// The place of the disk in it.
const DISK: u8 = 0;

struct Driver<'c, D: Medium> {
    /// The disk and its clients.
    disk: Disk<D, LentMemory<'c>>,
    /// The serial number that the last answer gave.
    serial: Option<Serial>,
}

impl<D: Medium> Source for Driver<'_, D> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl<D: Medium> Service<CSlot> for Driver<'_, D> {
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
        if served != DISK {
            return server::idle(req, resp);
        }
        if !self.disk.turn_to(host.session().role) {
            let unknown_ = Unknown::default();
            let refused = RpcError::MethodNotGranted(rpc::MethodNotGranted { unknown_ });
            return channel::fail(resp, Fail::<Error<'_>>::rpc(refused));
        }
        block::dispatch(self, req, resp);
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

/// The run can't go on with its disk. The root server says when the next
/// one starts.
fn end(why: Ended<impl Display>) -> ! {
    panic!("{why}");
}

fn fail<'a>(e: blk::Error<impl Display>) -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::app(match e {
        blk::Error::OutOfRange => Error::OutOfRange(detail::OutOfRange { unknown_ }),
        blk::Error::ReadOnly => Error::ReadOnly(detail::ReadOnly { unknown_ }),
        blk::Error::NotOpen => Error::NotOpen(detail::NotOpen { unknown_ }),
        blk::Error::DeviceFailed { all } => {
            Error::DeviceFailed(detail::DeviceFailed { all, unknown_ })
        }
        blk::Error::Ended(why) => end(why),
    })
}

/// A badge is a session here (`giving::LIMITS`), and none comes twice in a
/// run.
impl<D: Medium> block::Server for Driver<'_, D> {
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
            end(why);
        }
        Ok(methods::open::Reply {
            buffer: CapArg::Share(self.disk.its_buffer().lent.lend()),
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

/// The memory that the client shares.
pub fn buffer<'c>(p: &mut Process<'c, '_>) -> LentMemory<'c> {
    LentMemory::make(p, LentMemory::pages(BUFFER))
}

/// Starts the disk, and serves it on the endpoint `block` for as long as the
/// process runs. With a buffer `boot` it has two places, and `buffer` is that of
/// [`blk::STORE`]. `says` logs what the disk is, once the root server knows that
/// it is ready.
pub fn run<'c, D: Medium>(
    p: &mut Process<'c, '_>,
    disk: D,
    buffer: LentMemory<'c>,
    boot: Option<LentMemory<'c>>,
    says: impl FnOnce(&Process<'c, '_>, Info),
) -> ! {
    let started = match boot {
        None => Disk::start(disk, buffer),
        Some(boot) => Disk::start_shared(disk, buffer, boot),
    };
    let disk = match started {
        Ok(d) => d,
        Err(why) => end(why),
    };
    let mut server = giving::start(p, "block", &SERVED);
    p.ready();
    says(p, disk.info(0));
    let serial = None;
    server::serve(&mut server, &mut Driver { disk, serial })
}
