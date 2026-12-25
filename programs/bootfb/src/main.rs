// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The display driver of the framebuffer that the firmware set up (ADR 0080,
//! rules 5 to 7; C24), which serves `aspis.display` with one output.
//!
//! It copies: `present` returns when the damage is on the screen, and other
//! calls wait meanwhile, the root server's among them. The copy is a second
//! thread's work ([`copier`]), for which the first one waits. It
//! ends a driver that doesn't mint a grant within the row's
//! `ready_within_ms`, so a copy of the whole screen must take well under that
//! (`tools/boot-manifest/src/entries/bootfb.rs`). Who has the output, what a buffer
//! must be and the copy are `aspis_display`'s, tested on the host. The calls
//! to the kernel are in [`screen`].
//!
//! **It draws nothing of its own.** Until a client claims the output, the
//! kernel's console stays on the screen. A run of the driver keeps nothing
//! for the next one: the kernel remembers who draws, and the client claims
//! again.
//!
//! **A machine without a framebuffer** has the entry too. The root server
//! then leaves the names of its two routes out, and the driver serves an
//! empty list of outputs, as it does for a framebuffer that it can't use.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

mod copier;
mod screen;

use aspis_call::MAX_INLINE;
use aspis_call::accounts::Payer;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_display::{OUTPUT, Output, Owner, Refusal};
use aspis_driver::server::{self, Itself, giving, idle};
use aspis_driver::{Process, no_streams, say, with};
use aspis_interfaces::aspis::display::v1 as display;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_session::Turn;
use idl_rt::cap::{CapArg, CapIn};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::{Seq, Unknown};

use display::errors::Error;
use display::{methods, types};
use screen::{Screen, View};

static SERVED: [Served; 2] = [
    Served {
        meta: &display::META,
        highest_minor: display::MINOR,
    },
    server::LIFECYCLE,
];
/// The place of the output in it.
const DISPLAY: u8 = 0;

/// What the driver knows, for as long as it runs. A client is its session,
/// and its grant is the account that pays for that.
struct Driver<'c> {
    output: Output<Payer>,
    screen: Screen<'c>,
}

/// One call, by the session of this number and account.
struct Call<'d, 'c> {
    driver: &'d mut Driver<'c>,
    session: u64,
    payer: Payer,
    /// The answer to `outputs`.
    list: Option<types::Output<'static>>,
}

no_streams!(Driver<'_>);

impl Service<CSlot> for Driver<'_> {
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
        if served != DISPLAY {
            return idle(req, resp);
        }
        let session = host.session();
        let mut call = Call {
            session: session.number,
            payer: session.payer,
            driver: self,
            list: None,
        };
        display::dispatch(&mut call, req, resp);
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

fn no<'a>(why: Refusal) -> Fail<'a, Error<'a>> {
    Fail::app(why.into())
}

/// A badge is a session here (`giving::LIMITS`).
impl display::Server for Call<'_, '_> {
    type Cap = CSlot;

    fn outputs<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::outputs::Request<'a>,
    ) -> Answer<'a, methods::outputs::Reply<'a>> {
        self.list = self.driver.output.shape().map(|s| types::Output {
            number: OUTPUT,
            width: s.width(),
            height: s.height(),
            format: s.format(),
            unknown_: Unknown::default(),
        });
        Ok(methods::outputs::Reply {
            outputs: Seq::Slice(self.list.as_slice()),
            unknown_: Unknown::default(),
        })
    }

    fn claim<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::claim::Request<'a>,
    ) -> Answer<'a, methods::claim::Reply<'a>> {
        let by = Owner {
            badge: cx.badge,
            session: self.session,
            grant: self.payer,
        };
        let Driver { output, screen } = &mut *self.driver;
        let console = output.claim(screen, by, req.output).map_err(no)?;
        Ok(methods::claim::Reply {
            console: console.map(|c| types::Console {
                position: c.position,
                line: c.line,
                rows: c.rows,
                columns: c.columns,
                first_row: c.first_row,
                cursor_row: c.cursor_row,
                cursor_column: c.cursor_column,
                cell_width: c.cell_width,
                cell_height: c.cell_height,
                level: c.level,
                unknown_: Unknown::default(),
            }),
            unknown_: Unknown::default(),
        })
    }

    fn import_buffer<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::import_buffer::Request<'a>,
    ) -> Answer<'a, methods::import_buffer::Reply<'a>> {
        // One that isn't there named the driver's own endpoint.
        let memory = match cx.cap(req.memory) {
            Some(CapIn::Slot(memory)) => Some(*memory),
            _ => None,
        };
        let Driver { output, screen } = &mut *self.driver;
        let size = (req.width, req.height, req.stride);
        let buffer = output
            .import(screen, cx.badge, memory, req.format, size)
            .map_err(no)?;
        Ok(methods::import_buffer::Reply {
            buffer,
            unknown_: Unknown::default(),
        })
    }

    fn drop_buffer<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::drop_buffer::Request<'a>,
    ) -> Answer<'a, methods::drop_buffer::Reply<'a>> {
        let Driver { output, screen } = &mut *self.driver;
        output
            .drop_buffer(screen, cx.badge, req.buffer)
            .map_err(no)?;
        Ok(methods::drop_buffer::Reply {
            unknown_: Unknown::default(),
        })
    }

    fn present<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::present::Request<'a>,
    ) -> Answer<'a, methods::present::Reply<'a>> {
        let Driver { output, screen } = &mut *self.driver;
        let damage = req.damage.iter();
        let frame = output
            .present(screen, cx.badge, req.output, req.buffer, damage)
            .map_err(no)?;
        Ok(methods::present::Reply {
            frame,
            unknown_: Unknown::default(),
        })
    }

    fn points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::points::Request<'a>,
    ) -> Answer<'a, methods::points::Reply<'a, CapArg<'a, CSlot>>> {
        let Driver { output, screen } = &mut *self.driver;
        output.points(req.output).map_err(no)?;
        // Every client reads the same two, and none can advance them.
        Ok(methods::points::Reply {
            released: CapArg::Share(screen.released.lent.lend()),
            presented: CapArg::Share(screen.presented.lent.lend()),
            unknown_: Unknown::default(),
        })
    }

    fn set_mode<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::set_mode::Request<'a>,
    ) -> Answer<'a, methods::set_mode::Reply<'a>> {
        Err(no(self.driver.output.set_mode(cx.badge, req.output)))
    }

    fn flip<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::flip::Request<'a>,
    ) -> Answer<'a, methods::flip::Reply<'a>> {
        let output = &self.driver.output;
        Err(no(output.flip(cx.badge, req.output, req.buffer)))
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let view = View::open(p);
    let shape = view.as_ref().ok().map(|v| v.shape);
    let why = view.as_ref().err().copied();
    let mut driver = Driver {
        output: Output::new(shape),
        screen: Screen::new(p, view.ok()),
    };
    let mut server = giving::start(p, "main", &SERVED);
    p.ready();
    if let Some(s) = shape {
        let (width, height) = (s.width(), s.height());
        // No client has been served yet: this is how the driver found it.
        let state = driver.screen.drawn_by();
        say!(p, "ready: output {OUTPUT} is {width}x{height}, {state}");
    }
    if let Some(why) = why {
        say!(p, "ready: no output: {why}");
    }
    let mut buf = [0; MAX_INLINE];
    loop {
        match server.turn(&mut driver, &mut buf) {
            // No eventcount is bound to the thread, and a turn without a
            // deadline doesn't time out.
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
        // A session's end is a message, so the claim ends in its turn.
        let (core, _) = server.split();
        let Driver { output, screen } = &mut driver;
        output.settle(screen, |badge| core.knows(badge));
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "bootfb", run)
}

aspis_rt::entry!(main);
