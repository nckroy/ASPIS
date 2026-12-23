// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of a virtio network device (ADR 0075, rule 6), which serves
//! `aspis.net.link` to one client at a time.
//!
//! The device wakes it as well as its client: a frame that came must advance
//! the client's eventcount while the client only waits. So a worker
//! ([`aspis_driver::worker`]) serves, to which the device's eventcount is
//! bound. What it does with frames and slots is [`aspis_driver::net`]'s,
//! tested on the host.
//!
//! **The device reaches only the entry's keep memory,** which no other
//! process ever gets. The client's slots are an object of this run, and the
//! driver copies.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

use aspis_call::MAX_INLINE;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_driver::lent::{LentCount, LentMemory};
use aspis_driver::net::{self, BUFFER, EACH_WAY, Ended, Frame, Link, List, SHAPE, SHARE};
use aspis_driver::pci::Function;
use aspis_driver::server::{Itself, giving};
use aspis_driver::virtio::Virtio;
use aspis_driver::{Device as _, Process, no_streams, say, worker};
use aspis_interfaces::aspis::net::link::v1 as link;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::time::Deadline;
use aspis_session::Turn;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::{Array, Seq, Unknown};

use link::errors::{Error, detail};
use link::methods;

static SERVED: [Served; 1] = [Served {
    meta: &link::META,
    highest_minor: link::MINOR,
}];

struct Driver<'c> {
    /// The device and its client.
    link: Link<Virtio<'c, 2>, LentMemory<'c>, LentCount<'c>>,
    /// What the last answer gave.
    frames: [link::types::Frame; EACH_WAY],
    free: List<u16>,
}

no_streams!(Driver<'_>);

impl Service<CSlot> for Driver<'_> {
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
        link::dispatch(self, req, resp);
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

/// The run can't go on with its device. The root server says when the next
/// one starts.
fn ended(why: Ended) -> ! {
    panic!("{why}");
}

fn fail<'a>(e: net::Error) -> Fail<'a, Error<'a>> {
    let unknown_ = Unknown::default();
    Fail::app(match e {
        net::Error::BadSlot => Error::BadSlot(detail::BadSlot { unknown_ }),
        net::Error::BadLength => Error::BadLength(detail::BadLength { unknown_ }),
        net::Error::NotOpen => Error::NotOpen(detail::NotOpen { unknown_ }),
        net::Error::Ended(why) => ended(why),
    })
}

/// A badge is a session here (`giving::LIMITS`), and none comes twice in a
/// run.
impl link::Server for Driver<'_> {
    type Cap = CSlot;

    fn info<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::info::Request<'a>,
    ) -> Answer<'a, methods::info::Reply<'a>> {
        let i = self.link.info(cx.badge);
        Ok(methods::info::Reply {
            address: Array(Seq::Slice(self.link.address())),
            max_frame: net::MAX_FRAME,
            link_up: i.link_up,
            link_changes: i.link_changes,
            open: i.open,
            unknown_: Unknown::default(),
        })
    }

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::open::Request<'a>,
    ) -> Answer<'a, methods::open::Reply<'a, CapArg<'a, CSlot>>> {
        if let Err(why) = self.link.open(cx.badge) {
            ended(why);
        }
        Ok(methods::open::Reply {
            frames: CapArg::Share(self.link.buffer.lent.lend()),
            events: CapArg::Share(self.link.events.lent.lend()),
            receive_slots: EACH_WAY as u16,
            send_slots: EACH_WAY as u16,
            unknown_: Unknown::default(),
        })
    }

    fn receive<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::receive::Request<'a>,
    ) -> Answer<'a, methods::receive::Reply<'a>> {
        let give_back = List::of(req.give_back.iter());
        let r = self.link.receive(cx.badge, give_back.as_slice());
        let came = r.map_err(fail)?;
        for (to, &Frame { slot, length }) in self.frames.iter_mut().zip(came.as_slice()) {
            *to = link::types::Frame { slot, length };
        }
        let count = came.as_slice().len();
        Ok(methods::receive::Reply {
            frames: Seq::Slice(self.frames.get(..count).unwrap_or_default()),
            unknown_: Unknown::default(),
        })
    }

    fn send<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::send::Request<'a>,
    ) -> Answer<'a, methods::send::Reply<'a>> {
        let frames = req.frames.iter().map(|f| Frame {
            slot: f.slot,
            length: f.length,
        });
        let frames = List::of(frames);
        let taken = self.link.send(cx.badge, frames.as_slice()).map_err(fail)?;
        let unknown_ = Unknown::default();
        Ok(methods::send::Reply { taken, unknown_ })
    }

    fn sent<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::sent::Request<'a>,
    ) -> Answer<'a, methods::sent::Reply<'a>> {
        self.free = self.link.sent(cx.badge).map_err(fail)?;
        Ok(methods::sent::Reply {
            free: Seq::Slice(self.free.as_slice()),
            unknown_: Unknown::default(),
        })
    }
}

/// The worker's.
fn serve(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    let function = Function::bind(p, "pci");
    let buffer = LentMemory::make(p, LentMemory::pages(BUFFER));
    let events = LentCount::make(p);
    let virtio = Virtio::open(p, function, SHAPE, Some(bell));
    let translated = virtio.translated();
    let link = match Link::start(virtio, buffer, events) {
        Ok(l) => l,
        Err(why) => ended(why),
    };
    let mut server = giving::start(p, "link", &SERVED);
    p.ready();
    let up = if link.info(0).link_up { "up" } else { "down" };
    let behind = if translated { "behind" } else { "not behind" };
    say!(p, "ready: the link is {up}, {behind} an IOMMU");

    let mut driver = Driver {
        link,
        frames: [const { link::types::Frame { slot: 0, length: 0 } }; EACH_WAY],
        free: List::default(),
    };
    let mut buf = [0; MAX_INLINE];
    loop {
        // A device that keeps a frame may never interrupt again.
        let due = driver.link.due().map(|ms| ms.saturating_mul(1_000_000));
        let due = due.map(|ns| match Deadline::after(ns) {
            Ok(d) => d.counts(),
            Err(e) => panic!("no clock: {e:?}"),
        });
        match server.turn_until(&mut driver, &mut buf, due) {
            Turn::Message => {}
            Turn::Advance(_) | Turn::TimedOut => {
                if let Err(why) = driver.link.look() {
                    ended(why);
                }
            }
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    worker::run(start, "virtio-net", SHARE, serve)
}

aspis_rt::entry!(main);
