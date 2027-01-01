// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The display driver of a virtio GPU (ADR 0108; VIRTIO 1.4, section 5.7),
//! which serves `aspis.display` with one output.
//!
//! **It copies no pixel.** The device reads a client's buffer by itself, and
//! shows a frame only once it has all of it. The pointer is a layer of the
//! device's own. What happens on the device, and what each method does, is
//! `aspis_virtio_gpu`'s, tested on the host. The calls to the kernel are in
//! [`port`].
//!
//! The device wakes it as well as its clients, since the pointer's last place
//! waits until the device has taken the one before. So a worker
//! ([`aspis_driver::worker`]) serves, to which the interrupts' eventcount is
//! bound.
//!
//! **Until somebody claims the output it shows the kernel's console,** which is on
//! the framebuffer that the firmware set up. The device copies that ten times a
//! second. A run that starts after a claim shows a black screen instead: what the
//! kernel drew there is old.
//!
//! **It draws nothing of its own, but for a dark screen** when its client has
//! been gone for 30 s and nobody has claimed the output again
//! ([`aspis_display::Dark`]).
//!
//! **A machine without the device** has the entry too, since the display
//! server waits for it. The PCIe driver then has no function for its role, and
//! it serves an empty list of outputs.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

mod port;

use aspis_boot::env;
use aspis_call::MAX_INLINE;
use aspis_call::accounts::Payer;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_display::{Dark, OUTPUT, Owner, Refusal};
use aspis_driver::pci::Function;
use aspis_driver::server::{self, Itself, giving, idle_after};
use aspis_driver::virtio::Virtio;
use aspis_driver::{Device as _, Process, no_streams, now_ms, say, worker};
use aspis_interfaces::aspis::display::v1 as display;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_session::Turn;
use aspis_virtio_gpu::link::SHAPE;
use aspis_virtio_gpu::modes::{MODES, Mode};
use aspis_virtio_gpu::pointer::SIDE;
use aspis_virtio_gpu::screen::{Ended, MIRROR_MS};
use aspis_virtio_gpu::{FORMAT, Fail as Failed, Gpu, SHARE};
use idl_rt::cap::{CapArg, CapIn};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::{Seq, Unknown};

use display::errors::Error;
use display::{methods, types};
use port::Port;

static SERVED: [Served; 2] = [
    Served {
        meta: &display::META,
        highest_minor: display::MINOR,
    },
    server::LIFECYCLE,
];
/// The place of the output in it.
const DISPLAY: u8 = 0;

/// The largest pointer that clients may use, which is less than the device's
/// layer has.
const POINTER: u32 = display::consts::MAX_POINTER;
const _: () = assert!(POINTER <= SIDE);

/// The longest request, with a pointer's image.
const REQUEST: usize = display::consts::MAX_IMAGE as usize + 512;

/// The device and its clients. A client is its session, and its grant is the
/// account that pays for that.
type Output<'c> = Gpu<Virtio<'c, 2>, Port<'c>, Payer>;

/// What the driver knows, for as long as it runs.
struct Driver<'c> {
    /// None without the device.
    output: Option<Output<'c>>,
}

/// One call, by the session of this number and account.
struct Call<'d, 'c> {
    driver: &'d mut Driver<'c>,
    session: u64,
    payer: Payer,
    /// The answer to `outputs`.
    list: Option<types::Output<'static>>,
    /// The answer to `modes`.
    modes: [types::Mode; MODES],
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
            // A pointer would outlive the driver, on the device's own layer. If the
            // device failed instead, there is nobody left who could mind.
            let output = &mut self.output;
            let mut before = || {
                if let Some(output) = output {
                    let _ = output.stop();
                }
            };
            return idle_after(req, resp, &mut before);
        }
        let session = host.session();
        let mut call = Call {
            session: session.number,
            payer: session.payer,
            driver: self,
            list: None,
            modes: [const {
                types::Mode {
                    width: 0,
                    height: 0,
                }
            }; MODES],
        };
        display::dispatch(&mut call, req, resp);
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

/// The run can't go on with its device. The root server says when the next
/// one starts.
fn ended(why: Ended) -> ! {
    panic!("{why}");
}

fn no<'a>(why: impl Into<Failed>) -> Fail<'a, Error<'a>> {
    match why.into() {
        Failed::No(why) => Fail::app(why.into()),
        Failed::Over(why) => ended(why),
    }
}

impl<'c> Call<'_, 'c> {
    fn output(&mut self) -> Result<&mut Output<'c>, Failed> {
        let output = self.driver.output.as_mut();
        output.ok_or(Failed::No(Refusal::NoSuchOutput))
    }
}

/// A badge is a session here (`giving::LIMITS`).
impl display::Server for Call<'_, '_> {
    type Cap = CSlot;

    fn outputs<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::outputs::Request<'a>,
    ) -> Answer<'a, methods::outputs::Reply<'a>> {
        #[cfg(aspis_test_build)]
        if let Some(output) = &mut self.driver.output {
            output.outside().says_what_it_used();
        }
        let mode = self.driver.output.as_ref().and_then(Gpu::mode);
        self.list = mode.map(|m| types::Output {
            number: OUTPUT,
            width: m.width,
            height: m.height,
            format: FORMAT,
            pointer_side: POINTER,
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
        let output = self.output().map_err(no)?;
        let console = output.claim(by, req.output).map_err(no)?;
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
        // Without an output nobody has claimed one.
        let output = self.output().map_err(|_| no(Refusal::NotClaimed))?;
        let size = (req.width, req.height, req.stride);
        let buffer = output
            .import(cx.badge, memory, req.format, size)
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
        let output = self.output().map_err(|_| no(Refusal::NoSuchBuffer))?;
        output.drop_buffer(cx.badge, req.buffer).map_err(no)?;
        Ok(methods::drop_buffer::Reply {
            unknown_: Unknown::default(),
        })
    }

    fn present<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::present::Request<'a>,
    ) -> Answer<'a, methods::present::Reply<'a>> {
        let output = self.output().map_err(no)?;
        let damage = req.damage.iter();
        let frame = output
            .present(cx.badge, req.output, req.buffer, damage)
            .map_err(no)?;
        #[cfg(aspis_test_build)]
        says_frame(output, frame);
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
        let output = self.output().map_err(no)?;
        output.points(req.output).map_err(no)?;
        // Every client reads the same two, and none can advance them.
        let port = output.outside();
        Ok(methods::points::Reply {
            released: CapArg::Share(port.released.lent.lend()),
            presented: CapArg::Share(port.presented.lent.lend()),
            unknown_: Unknown::default(),
        })
    }

    /// The device has one rate, so what is asked for of that is ignored.
    fn set_mode<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::set_mode::Request<'a>,
    ) -> Answer<'a, methods::set_mode::Reply<'a>> {
        let output = self.output().map_err(no)?;
        output
            .set_mode(cx.badge, req.output, req.width, req.height)
            .map_err(no)?;
        Ok(methods::set_mode::Reply {
            unknown_: Unknown::default(),
        })
    }

    fn flip<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::flip::Request<'a>,
    ) -> Answer<'a, methods::flip::Reply<'a>> {
        let output = self.output().map_err(no)?;
        Err(no(output.flip(cx.badge, req.output, req.buffer)))
    }

    fn modes<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::modes::Request<'a>,
    ) -> Answer<'a, methods::modes::Reply<'a>> {
        let all = self.output().map_err(no)?.modes(req.output).map_err(no)?;
        let mut count = 0;
        for (to, Mode { width, height }) in self.modes.iter_mut().zip(all) {
            *to = types::Mode { width, height };
            count += 1;
        }
        Ok(methods::modes::Reply {
            modes: Seq::Slice(self.modes.get(..count).unwrap_or_default()),
            unknown_: Unknown::default(),
        })
    }

    fn set_pointer<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::set_pointer::Request<'a>,
    ) -> Answer<'a, methods::set_pointer::Reply<'a>> {
        let output = self.output().map_err(no)?;
        let (size, hot) = ((req.width, req.height), (req.hot_x, req.hot_y));
        let pixels = req.pixels.as_deref();
        output
            .set_pointer(cx.badge, req.output, pixels, size, hot)
            .map_err(no)?;
        Ok(methods::set_pointer::Reply {
            unknown_: Unknown::default(),
        })
    }

    fn move_pointer<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::move_pointer::Request<'a>,
    ) -> Answer<'a, methods::move_pointer::Reply<'a>> {
        let output = self.output().map_err(no)?;
        output
            .move_pointer(cx.badge, req.output, (req.x, req.y), req.shown)
            .map_err(no)?;
        Ok(methods::move_pointer::Reply {
            unknown_: Unknown::default(),
        })
    }
}

#[cfg(aspis_test_build)]
fn says_frame(output: &mut Output<'_>, frame: u64) {
    let c = output.copied();
    let port = output.outside();
    if port.says_frames {
        let (rectangles, pixels) = (c.rectangles, c.pixels);
        port.log.say(format_args!(
            "frame {frame}: copied {pixels} pixels in {rectangles} rectangles"
        ));
    }
}

/// The first mode: what the entry's environment says, or else the size of the
/// framebuffer that the firmware set up.
fn first_mode(p: &Process<'_, '_>, port: &Port<'_>) -> Option<Mode> {
    let asked = env::get(p.start.environment(), "mode").unwrap_or_default();
    if asked.is_empty() {
        return port.firmwares();
    }
    let mode = core::str::from_utf8(asked).ok().and_then(Mode::named);
    if mode.is_none() {
        say!(p, "mode= names no size that this driver has");
    }
    mode.or_else(|| port.firmwares())
}

/// The driver's device, if the machine has one.
fn open<'c>(p: &mut Process<'c, '_>, bell: CSlot) -> Option<Output<'c>> {
    let mut function = Function::bind(p, "pci");
    if !function.is_there() {
        p.ready();
        say!(p, "ready: no output: there is no virtio GPU");
        return None;
    }
    let device = Virtio::open(p, function, SHAPE, Some(bell));
    let behind = if device.translated() {
        "behind"
    } else {
        "not behind"
    };
    let port = Port::new(p, Some(device.device()));
    let first = first_mode(p, &port);
    let mut output = match Gpu::start(device, port, first) {
        Ok(o) => o,
        Err(why) => ended(why),
    };
    // The kernel's report after a panic comes on the screen without this driver.
    let is_left = output.for_panic().copied().is_some_and(|list| {
        let registers = output.device().registers(list.bar);
        registers.is_some_and(|r| output.outside().leaves_for_panic(&r, &list))
    });
    if !is_left {
        say!(p, "a panic's report will not be on this device's screen");
    }
    // The kernel's console, or black.
    let shown = match output.mirror() {
        Ok(false) => output.darken(),
        shown => shown.map(|_| ()),
    };
    if let Err(why) = shown {
        ended(why);
    }
    p.ready();
    match (output.mode(), output.modes(OUTPUT)) {
        (Some(mode), Ok(all)) => {
            let count = all.count();
            say!(
                p,
                "ready: output {OUTPUT} is {mode}, of {count} modes, {behind} an IOMMU"
            );
        }
        _ => say!(p, "ready: no output: the device has no screen"),
    }
    Some(output)
}

/// The worker's.
fn serve(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    let mut room = [0; REQUEST];
    let mut server = giving::start_with(p, "main", &SERVED, &mut room);
    let mut driver = Driver {
        output: open(p, bell),
    };
    // A start leaves nothing on the screen.
    let mut dark = Dark::new(false, now_ms());
    // When the kernel's console is to be copied again. Never without a device: a
    // time that has passed and that nobody moves on would keep this thread awake,
    // and it would use its whole share for nothing.
    let mut mirror = driver.output.is_some().then_some(0);
    let mut buf = [0; MAX_INLINE];
    loop {
        // A device that keeps a command of the pointer's may never interrupt
        // again.
        let pointer = driver.output.as_mut().and_then(Gpu::due);
        let due = [pointer, dark.due(), mirror].into_iter().flatten().min();
        let due = due.map(|ms| p.caller.timing.counts(ms.saturating_mul(1_000_000)));
        match server.turn_until(&mut driver, &mut buf, due) {
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
        let Some(output) = &mut driver.output else {
            continue;
        };
        // A session's end is a message, so the claim ends in its turn.
        let (core, _) = server.split();
        let mut done = output.settle(|badge| core.knows(badge));
        done = done.and_then(|()| output.look());
        if done.is_ok() && mirror.is_some_and(|at| at <= now_ms()) {
            done = output.mirror().map(|shown| {
                mirror = shown.then(|| now_ms() + MIRROR_MS);
            });
        }
        dark.look(output.owner().is_some(), now_ms());
        // The device does it all at once, so one strip is the screen.
        if dark.strip(0, now_ms()).is_some() {
            done = done.and_then(|()| output.darken());
            say!(p, "nobody has claimed the output again: the screen is dark");
        }
        if let Err(why) = done {
            ended(why);
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    worker::run(start, "virtio-gpu", SHARE, serve)
}

aspis_rt::entry!(main);
