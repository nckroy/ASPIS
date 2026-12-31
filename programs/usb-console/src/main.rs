// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The driver of the Raspberry Pi 4's USB-C port, by which the board is serial
//! ports of the computer that powers it. How they work is
//! [`aspis_driver::usb_serial`]'s.
//!
//! **The console** (`aspis.console`; ADR 0110) is there in every build: programs
//! talk to a person, one at a time ([`aspis_driver::console`]).
//!
//! **The log** has a port before it, in test builds alone. This driver sends it
//! the kernel's log ring (ADR 0042, rule 5), and hands the lines that are typed
//! there to the root server's boot monitor (ADR 0073, rule 11). What is on that
//! screen is [`aspis_driver::typing`]'s. The log can show how memory is laid out,
//! and the monitor can stop any program, so only a test build's manifest may give
//! an entry either (ADR 0073, rule 5). The driver makes the port if it gets them.
//!
//! - It begins with the oldest record there is, once a program on the computer
//!   opens the port, so one that is opened late shows the boot from its first
//!   line. Closed and opened again, it goes on where it was. Records that were
//!   overwritten meanwhile are said to be lost.
//! - It shows what the kernel shows on its own serial port: the same lines, but
//!   those of the level `debug`.
//!
//! **It logs little,** since each of its lines goes out too: that it is ready, and
//! that the log's port was opened or closed, but nothing about a packet, and
//! nothing of what is typed at either port. What is typed at the console may be a
//! passphrase: it is cleared at each place that it goes through, and this program
//! logs fixed words only.
//!
//! **Whoever has this controller's registers could have it reach all memory,**
//! since nothing on this board confines a device. This program has no unsafe code,
//! and keeps that off.
//!
//! It is a worker ([`aspis_driver::worker`]), since calls and the interrupt both
//! wake it.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

use aspis_boot::typed;
use aspis_call::MAX_INLINE;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_driver::console::{Console, TooMany, name_of};
use aspis_driver::irq::Irq;
use aspis_driver::server::{self, Itself};
use aspis_driver::typing::Screen;
use aspis_driver::usb_serial::{Failed, Line, Serial};
use aspis_driver::worker::{self, Budget, Share};
use aspis_driver::{Log, Process, no_streams, now_ms, sleep_ms};
use aspis_interfaces::aspis::console::v1 as console;
use aspis_log::fixed;
use aspis_rt::buffer::Page as IpcBuffer;
use aspis_rt::interfaces::log_ring::v1::{self as log_ring, types::Level};
use aspis_rt::kernel::{LogRing, LogStream, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::time::Deadline;
use aspis_rt::window::{Mmio, Rw};
use aspis_session::Turn;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Unknown};
use zeroize::Zeroize;

use console::errors::{Error, detail};
use console::methods::{show, typed as keys};

static SERVED: [Served; 1] = [Served {
    meta: &console::META,
    highest_minor: console::MINOR,
}];

/// The entry's share, which the worker gets nearly whole
/// (`tools/boot-manifest/src/entries/devices.rs` has the same).
const SHARE: Share = Share {
    core: 1,
    whole: Budget {
        budget_us: 1_000,
        period_us: 50_000,
    },
    priority: 150,
};

aspis_boot::typed_page! {
    /// The page that the boot monitor reads lines from.
    Monitor
}

/// Maps it.
fn monitor(p: &mut Process<'_, '_>) -> Monitor {
    let page = Memory::from(Slot(p.named("typed").address));
    match Rw::map_in(p.addresses(1), page, 0) {
        Ok(page) => Monitor(page),
        Err((_, e)) => panic!("the boot monitor's page can't be mapped: {e:?}"),
    }
}

/// The port of the log, if there is one. The console's is the last.
const LOG: usize = 0;
/// The registers take 64 KiB, with the FIFOs.
const REGISTER_BITS: u8 = 16;

/// How long it waits for a call or the controller at the most before it looks at
/// the log. Nothing else says that the log has more.
const LOOKS_MS: u64 = 20;
/// The same without a log, to see which programs are gone.
const IDLE_MS: u64 = 1_000;

/// Starts the ports, or ends the driver: the root server then tries again.
fn start(usb: &mut Serial<Mmio>) {
    if let Err(why) = usb.start(|| sleep_ms(1)) {
        panic!("the USB controller doesn't start: {why}");
    }
}

/// The port of the log.
struct Records {
    stream: LogStream,
    monitor: Monitor,
    screen: Screen,
    was_open: bool,
}

impl Records {
    /// If the manifest gives this entry the log to read.
    fn of(p: &mut Process<'_, '_>) -> Option<Records> {
        let ring = LogRing::from(Slot(p.start.cap("records")?));
        let stream = match log_ring::Calls::read(&ring, None) {
            Ok(r) => r,
            Err(e) => panic!("the log can't be read: {e:?}"),
        };
        Some(Records {
            stream,
            monitor: monitor(p),
            screen: Screen::new(),
            was_open: false,
        })
    }

    /// The next record to show, as a line, if there is one.
    fn next(stream: &mut LogStream, line: &mut Line) -> bool {
        loop {
            match stream.try_next() {
                Ok(Some(r)) if r.value.level == Level::DEBUG => {}
                Ok(Some(r)) => {
                    line.record(r.lost, r.value.tag.as_str(), r.value.text.as_str());
                    return true;
                }
                Ok(None) => return false,
                Err(e) => panic!("the log can't be read: {e:?}"),
            }
        }
    }

    fn look(&mut self, usb: &mut Serial<Mmio>, log: Log) {
        let is_open = usb.is_open(LOG);
        if is_open != self.was_open {
            self.was_open = is_open;
            if is_open {
                fixed!(log, INFO, "the log's port is open");
            } else {
                fixed!(log, INFO, "the log's port is closed");
            }
            if !is_open {
                self.screen.closed();
            }
        }
        let (monitor, screen) = (&self.monitor, &mut self.screen);
        usb.typed(LOG, |octets| {
            if is_open {
                screen.typed(octets, |line| {
                    // It is no longer than the monitor takes.
                    typed::put(monitor, line);
                });
            }
        });
        let stream = &mut self.stream;
        while usb.has_room(LOG) && self.screen.more(|line| Records::next(stream, line)) {
            let sent = usb.send(LOG, self.screen.left());
            self.screen.went(sent);
        }
    }
}

struct Driver {
    usb: Serial<Mmio>,
    irq: Irq,
    log: Log,
    records: Option<Records>,
    console: Console,
    /// The console's port.
    port: usize,
    was_open: bool,
    /// Who makes the call that is served.
    session: u64,
    name: &'static str,
    /// What its answer has.
    octets: [u8; console::consts::MAX_TYPED as usize],
}

impl Driver {
    /// Sees to both ports, after a call, an interrupt or a wait.
    fn look(&mut self) {
        self.octets.zeroize();
        if let Err(why) = self.usb.poll() {
            match why {
                Failed::Unknown(_) => fixed!(self.log, WARNING, "the USB controller is gone"),
                Failed::Late(_) => fixed!(self.log, WARNING, "the USB controller was late"),
            }
            start(&mut self.usb);
        }
        if let Some(records) = &mut self.records {
            records.look(&mut self.usb, self.log);
        }
        self.console.look(now_ms());
        let is_open = self.usb.is_open(self.port);
        if is_open != self.was_open {
            self.was_open = is_open;
            self.console.opened(is_open);
        }
        let console = &mut self.console;
        self.usb.typed(self.port, |octets| {
            if is_open {
                console.keys(octets, now_ms());
            }
        });
        while self.usb.has_room(self.port) && !self.console.left().is_empty() {
            let sent = self.usb.send(self.port, self.console.left());
            self.console.went(sent);
        }
        self.irq.done();
    }
}

no_streams!(Driver);

impl Service<CSlot> for Driver {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let session = host.session();
        (self.session, self.name) = (session.number, name_of(session.role));
        console::dispatch(self, req, resp);
    }
}

fn fail<'a>(_: TooMany) -> Fail<'a, Error<'a>> {
    Fail::app(Error::TooMany(detail::TooMany {
        unknown_: Unknown::default(),
    }))
}

impl console::Server for Driver {
    type Cap = CSlot;

    fn show<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: show::Request<'a>,
    ) -> Result<show::Reply<'a>, Fail<'a, Error<'a>>> {
        let text = &*req.text;
        self.console
            .show(self.session, self.name, text, now_ms())
            .map_err(fail)?;
        Ok(show::Reply {
            unknown_: Unknown::default(),
        })
    }

    fn typed<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: keys::Request<'a>,
    ) -> Result<keys::Reply<'a>, Fail<'a, Error<'a>>> {
        let got = self
            .console
            .typed(self.session, self.name, &mut self.octets, now_ms())
            .map_err(fail)?;
        Ok(keys::Reply {
            octets: Bytes::from(self.octets.get(..got.len).unwrap_or(&[])),
            here: got.here,
            lost: got.lost,
            unknown_: Unknown::default(),
        })
    }
}

fn serve(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    let records = Records::of(p);
    let port = if records.is_some() { LOG + 1 } else { LOG };
    let mut usb = Serial::new(p.registers("mmio0", REGISTER_BITS), port + 1);
    let irq = Irq::on(p.named("irq0"), bell);
    start(&mut usb);
    let waits = if records.is_some() { LOOKS_MS } else { IDLE_MS };
    let mut driver = Driver {
        usb,
        irq,
        log: p.log(),
        records,
        console: Console::new(),
        port,
        was_open: false,
        session: 0,
        name: "",
        octets: [0; _],
    };
    let mut server = server::start(p, "console", &SERVED);
    if port > LOG {
        fixed!(
            driver.log,
            INFO,
            "ready: a console on the USB-C port, and the log with the boot monitor's commands"
        );
    } else {
        fixed!(driver.log, INFO, "ready: a console on the USB-C port");
    }
    let mut buf = [0; MAX_INLINE];
    loop {
        driver.look();
        let until = match Deadline::after(waits * 1_000_000) {
            Ok(d) => d.counts(),
            Err(e) => panic!("no clock: {e:?}"),
        };
        match server.turn_until(&mut driver, &mut buf, Some(until)) {
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
        // The answer may have been a passphrase, or a part of one.
        buf.zeroize();
        if let Some(page) = IpcBuffer::current() {
            page.clear_message();
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    worker::run(start, "usb-console", SHARE, serve)
}

aspis_rt::entry!(main);
