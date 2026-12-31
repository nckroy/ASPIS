// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that takes keys, and calls: it serves `aspis.screen` and
//! `aspis.surface`, and `aspis.lifecycle` for the root server. It has the desk
//! and the console's text, and waits for nobody: whatever takes long is the
//! other thread's.
//!
//! **What a key was in is overwritten after the turn that had it:** the message,
//! the buffer of the answer, and the stack ([`WIPED`]). A turn has one if a
//! driver brought it, if a key repeats, or if a holder read its events.

use alloc::boxed::Box;

use aspis_call::MAX_INLINE;
use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::limits::{Limits, Served, Table};
use aspis_call::server::{Host, Service};
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_crypto::stack;
use aspis_display_svg::limits::{BATCH, SURFACES};
use aspis_display_svg::serve::{self, Around, Screen};
use aspis_display_svg::shares::{DRAWING, ENDPOINT, FONTS};
use aspis_display_svg::{Bell, Cell, ConsoleText, Desk, Next, Size, cell_height};
use aspis_driver::process::Log;
use aspis_driver::server::{LIFECYCLE, offer_lifecycle};
use aspis_driver::{Process, limit, sleep_ms};
use aspis_interfaces::aspis::kernel::log_ring::v1 as log_ring;
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_log::fixed;
use aspis_rt::buffer::Page;
use aspis_rt::handoff::InPlace;
use aspis_rt::kernel::{LogRing, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Copier, Rw};
use aspis_session::lifecycle as answers;
use aspis_session::{Binder, Kernel, LongParts, Parts, Rt, Server, Space, Turn};
use idl_rt::cap::{CapArg, Rights};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::LocalError;
use idl_rt::kernel::Slot;
use klog::Level;
use klog::screen::Item;
use zeroize::Zeroize;

use core::sync::atomic::Ordering::Release;

use crate::display::{Display, Output, PIXEL};
use crate::drawing::{self, Fetches};
use crate::fonts;
#[cfg(aspis_test_build)]
use crate::input::Inputs;
use crate::letters::letters;
use crate::shared::{
    AGAIN_NS, Bells, DRAWS, FROM_DRAWING, FromDrawing, HEAP, KEYS_ARENA, Kernels, STOPS,
    TO_DRAWING, now, ring,
};
use crate::threads::Needs;
use crate::{threads, waker};

const PAGE: u64 = 4096;

/// The thread's stack. What it serves with is 200 KiB of tables, which take 700
/// KiB while they are copied to the heap ([`sessions`]). It uses little after
/// that. This is twice the 765,952 octets that were seen in use, and a page has
/// memory only once it is used.
pub const STACK: u64 = 1_536 << 10;

/// How much of the stack is overwritten after a turn that had a key.
const WIPED: usize = 64 << 10;

/// The grants of input devices' drivers, which a test build alone has: the two of
/// the table `screen-input`. In the other tables the boot tests' stand-in has one
/// of them. A driver's next run gets its grant once the last one's is given back,
/// so two are enough for a driver that is started again too.
const INPUTS: u8 = if cfg!(aspis_test_build) { 2 } else { 0 };

const LIMITS: Limits = serve::limits(INPUTS);
const GRANTS: usize = LIMITS.grants as usize;
const ACCOUNTS: usize = 1 + GRANTS + LIMITS.issued as usize;
const ROWS: (usize, usize) = serve::rows(&LIMITS);
const CELLS: usize = LIMITS.cells.total as usize;
const MARKS: usize = LIMITS.marks.total as usize;

type Sessions<'s> =
    Server<'s, Rt, Bootstrap, GRANTS, ACCOUNTS, { ROWS.0 }, { ROWS.1 }, CELLS, MARKS>;

/// What it serves. The first two have the places that `serve` gives them.
static SERVED: &[Served] = &[
    serve::SERVED[serve::SCREEN as usize],
    serve::SERVED[serve::SURFACE as usize],
    LIFECYCLE,
    #[cfg(aspis_test_build)]
    crate::input::SERVED,
];
const LIFE: u8 = 2;
#[cfg(aspis_test_build)]
const INPUT: u8 = 3;

/// Room for the largest request: a batch, and what is around it.
const REQUEST: usize = BATCH + PAGE as usize;
static ROOM: InPlace<[u8; REQUEST]> = InPlace::new([0; REQUEST]);

/// How long a `stop` waits for the thread that draws, whose piece may be a
/// frame on its way to the screen.
const REST_NS: u64 = 2_000_000_000;
/// How often a display's driver is asked at the start, and how long after
/// one that gives no answer.
const TRIES: u32 = 20;
const TRY_MS: u64 = 500;

/// The kernel, as the surfaces need it.
struct World<'c> {
    kernel: Rt,
    space: &'c Space,
    /// Each reader's eventcount: those of the places, and the window manager's.
    bells: [CSlot; SURFACES + 1],
}

impl World<'_> {
    fn at(&self, bell: Bell) -> CSlot {
        let at = match bell {
            Bell::Place(at) => at,
            Bell::Manager => SURFACES,
        };
        match self.bells.get(at) {
            Some(slot) => *slot,
            None => panic!("no eventcount {at}"),
        }
    }
}

impl Around<CSlot> for World<'_> {
    fn now(&self) -> u64 {
        now()
    }

    fn copy(&self, bell: Bell) -> Result<CSlot, LocalError> {
        let from = self.at(bell);
        self.space.fill(&self.kernel, |to| {
            self.kernel
                .copy(from, to, Rights::READ.union(Rights::WRITE))
        })
    }

    fn discard(&self, copy: CSlot) {
        self.space.discard(&self.kernel, copy);
    }

    fn ring(&self, bell: Bell) {
        ring(&self.kernel, self.at(bell));
    }

    fn renew(&self, bell: Bell) {
        assert!(self.kernel.revoke(self.at(bell)), "a bell isn't taken back");
    }
}

/// All that it serves.
struct Program<'d, 'c> {
    screen: Screen<'d, World<'c>>,
    log: Log,
    bells: Bells,
    /// The turn had a key.
    key: bool,
    #[cfg(aspis_test_build)]
    inputs: Inputs,
}

impl Source for Program<'_, '_> {
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        self.key = true;
        self.screen.pull(cookie, after, out)
    }

    fn ended(&mut self, cookie: u64) {
        self.screen.ended(cookie);
    }
}

impl Service<CSlot> for Program<'_, '_> {
    fn objects(&self) -> &dyn Objects {
        self.screen.objects()
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match served {
            LIFE => lifecycle::dispatch(&mut Life(self), req, resp),
            #[cfg(aspis_test_build)]
            INPUT => {
                self.key = true;
                self.inputs.dispatch(self.screen.desk, host, req, resp);
            }
            _ => self.screen.dispatch(host, served, req, resp),
        }
    }
}

/// The root server's questions.
struct Life<'l, 'd, 'c>(&'l mut Program<'d, 'c>);

type Answer<'a, R> = Result<R, Fail<'a, lifecycle::errors::Error<'a>>>;

impl lifecycle::Server for Life<'_, '_, '_> {
    type Cap = CSlot;

    /// Nothing is saved. The thread that draws ends its piece, and shows
    /// nothing after it: the last picture stays.
    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Answer<'a, lifecycle::methods::stop::Reply<'a>> {
        let Program {
            screen, bells, log, ..
        } = &*self.0;
        let kernel = screen.around().kernel;
        STOPS.store(true, Release);
        ring(&kernel, bells.drawing);
        let until = aspis_rt::time::Deadline::after(REST_NS).map(|d| d.counts());
        let rests = kernel.wait_count(bells.rests, 1, until.ok()).is_ok();
        fixed!(
            log,
            INFO,
            "it stops, and nothing is drawn any more: {}",
            u32::from(rests)
        );
        answers::stop()
    }

    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Answer<'a, lifecycle::methods::alive::Reply<'a>> {
        match DRAWS.hangs(now()) {
            true => answers::hangs(),
            false => answers::alive(),
        }
    }
}

/// The kernel's log, and the console's text of it.
struct Console {
    ring: LogRing,
    surface: u64,
    /// Once the display is this process's.
    text: Option<ConsoleText>,
    /// When it has something to do. At once if this is past.
    next: Option<u64>,
    /// A line of the log says that a batch was refused.
    said: bool,
}

/// A record's words, whose type the crate doesn't know.
struct Words<T>(T);

impl<const N: usize> AsRef<str> for Words<idl_rt::kernel::Text<N>> {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

/// The record at this position of the ring, or the oldest one after it.
fn record(ring: &LogRing, position: u64) -> Option<Item<impl AsRef<str>, impl AsRef<str>>> {
    let mut records = log_ring::Calls::read(ring, Some(position)).ok()?;
    let r = records.try_next().ok()??;
    let level = match r.value.level {
        log_ring::types::Level::DEBUG => Level::Debug,
        log_ring::types::Level::INFO => Level::Info,
        log_ring::types::Level::NOTICE => Level::Notice,
        log_ring::types::Level::WARNING => Level::Warning,
        log_ring::types::Level::ERROR => Level::Error,
        _ => Level::Panic,
    };
    Some(Item {
        level,
        tag: Words(r.value.tag),
        text: Words(r.value.text),
        position: r.position,
        lost: r.lost,
    })
}

impl Console {
    /// The display is this process's now. The text begins as the kernel's was,
    /// or, if an earlier run had the display, with the ring's oldest record in
    /// letters that are `height` high.
    fn begin(&mut self, desk: &Desk<u16>, kernels: Option<Kernels>, (level, height): (Level, u32)) {
        let height = kernels.map_or(height, |k| k.cell_height);
        let cell = Cell::of(&letters(), height);
        let level = kernels.map_or(level, |k| k.level);
        let mut text = ConsoleText::new(self.surface, cell, level);
        if let Some(k) = kernels
            && let Ok(is) = desk.describe(self.surface)
        {
            text.begin(is.size, &k.on_screen, |at| record(&self.ring, at));
        }
        self.text = Some(text);
        self.next = Some(0);
    }

    fn turn(&mut self, desk: &mut Desk<u16>, log: &Log) {
        let Some(text) = &mut self.text else {
            return;
        };
        self.next = match text.turn(now(), desk, |at| record(&self.ring, at)) {
            Next::At(t) => Some(t),
            Next::Woken => None,
        };
        if text.refused() > 0 && !core::mem::replace(&mut self.said, true) {
            fixed!(log, ERROR, "a batch of the console's text was refused");
        }
    }
}

/// The grants of the two display drivers, the better one first: that of a virtio
/// GPU, which a table may not have, and that of the firmware's framebuffer.
const DRIVERS: [&str; 2] = ["display", "display_boot"];

/// The first driver that has an output, and that. **It is chosen once in a run,**
/// since the buffer has the output's size. The other thread has it from then on.
///
/// Without an output it is the last driver that there is.
fn choose(p: &Process<'_, '_>) -> (CSlot, Option<Output>) {
    let there = DRIVERS.map(|name| p.start.cap(name).is_some().then(|| p.named(name)));
    let mut last = None;
    for grant in there.into_iter().flatten() {
        let answer = ask(p, grant, TRIES);
        if let Some(Some(output)) = answer {
            return (grant, Some(output));
        }
        last = Some((grant, answer));
    }
    match last {
        Some((grant, Some(_))) => (grant, None),
        // Another run may find one that answers.
        Some((_, None)) => panic!("the display's driver gives no answer"),
        None => panic!("no grant for a display's driver"),
    }
}

/// How high the kernel had the letters of its console. **It drew on the firmware's
/// framebuffer, whatever screen this one is,** and a virtio GPU's may be another
/// size. So each run asks that one's driver, once, and the letters are as high after
/// a restart as in the first run. If nobody answers, they go by this screen.
fn kernels_letters(p: &Process<'_, '_>, grant: CSlot, size: Size) -> u32 {
    let [_, firmwares] = DRIVERS;
    let firmwares = p.start.cap(firmwares).map(|_| p.named(firmwares));
    let of_firmware = firmwares
        .filter(|f| f.address != grant.address)
        .and_then(|f| ask(p, f, 1)?);
    cell_height(of_firmware.map_or(size, |o| o.size).width)
}

/// Asks a driver for its output, so many times at most. None if it gives no answer.
fn ask(p: &Process<'_, '_>, grant: CSlot, tries: u32) -> Option<Option<Output>> {
    for _ in 0..tries {
        let mut binder = Binder::new(p.caller, grant);
        let answer = Display::bind(p.caller, &mut binder).and_then(|mut d| d.output());
        match answer {
            Ok(output) => return Some(output),
            // It may have ended just now, and the next run be on its way.
            Err(_) => sleep_ms(TRY_MS),
        }
    }
    None
}

/// The buffer that the driver copies the pictures from.
fn buffer(p: &mut Process<'_, '_>, size: Size) -> (CSlot, Rw) {
    let octets = u64::from(size.width) * u64::from(size.height) * u64::from(PIXEL);
    let pages = octets.div_ceil(PAGE);
    let memory = p.slot();
    if let Err(e) = p.start.untyped.make_memory(pages, &memory) {
        panic!("no memory for the screen's buffer: {e:?}");
    }
    let area = p.addresses(pages);
    match Rw::map_in(area, Memory::from(Slot(memory.address)), 0) {
        Ok(window) => (memory, window),
        Err((_, e)) => panic!("can't map the screen's buffer: {e:?}"),
    }
}

/// Starts to serve, and hands the root server the session that mints grants.
// The stack that it needs is free again when it returns.
#[inline(never)]
fn sessions<'s>(p: &mut Process<'s, '_>) -> Box<Sessions<'s>> {
    let Some(room) = ROOM.take() else {
        panic!("another server has the room");
    };
    let parts = Parts {
        endpoint: p.named(ENDPOINT),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: SERVED,
        long: Some(LongParts {
            copier: Copier::new(p.addresses(REQUEST as u64 / PAGE + 1)),
            room,
            // No answer is long.
            buffers: &mut [],
            loans: &mut [],
            shares: Table {
                total: 0,
                floor: 0,
                max: 0,
            },
        }),
    };
    let mut server: Box<Sessions<'s>> = match Sessions::start(parts, p.caller, Bootstrap) {
        Ok(s) => Box::new(s),
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    offer_lifecycle(p, &mut server, SERVED);
    server
}

/// Makes the thread that fetches letters, if the node has a font service. Without
/// one the letters stay those that are in the program.
fn fetches(p: &mut Process<'_, '_>, log: Log, drawing: CSlot) -> Option<Fetches> {
    p.start.cap(fonts::GRANT)?;
    let (Some((to_fetch, wishes)), Some((came, from_there))) =
        (fonts::WISHED.split(), fonts::CAME.split())
    else {
        panic!("another thread has the rings for letters");
    };
    let bell = p.make(Object::Eventcount);
    let given = fonts::Given {
        log,
        grant: p.named(fonts::GRANT),
        wishes,
        came,
        bell,
        drawing,
    };
    let needs = Needs {
        does: "fetches letters",
        share: FONTS,
        stack: fonts::STACK,
        slots: fonts::SLOTS,
    };
    let made = threads::start(p, &needs, fonts::thread, &fonts::GIVEN, given);
    #[cfg(aspis_test_build)]
    crate::meter::fetching_thread(made);
    #[cfg(not(aspis_test_build))]
    let _ = made;
    Some(Fetches {
        wishes: to_fetch,
        came: from_there,
        bell,
    })
}

/// The worker's work, for good.
pub fn run(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    assert!(HEAP.inner().claim(KEYS_ARENA), "no heap to take keys with");
    let log = p.log();
    let (Some((mut to_drawing, from_keys)), Some((to_keys, mut from_drawing))) =
        (TO_DRAWING.split(), FROM_DRAWING.split())
    else {
        panic!("another thread has the rings");
    };
    let bells = Bells::make(p, bell);
    // As the root server says it, or a kernel argument in its place.
    let level = Level::from_name(p.text("level")).unwrap_or(Level::Info);

    let (grant, output) = choose(p);
    let mut desk: Box<Desk<u16>> = Box::new(Desk::new());
    let (mut surface, mut height) = (0, 0);
    if let Some(Output { size, .. }) = output {
        desk.set_screen(size);
        height = kernels_letters(p, grant, size);
        let cell = Cell::of(&letters(), height);
        match desk.make_console(cell.below(size, KERNELS_TOP)) {
            Ok(s) => surface = s,
            Err(e) => panic!("no surface for the console: {e:?}"),
        }
    }
    let fetches = fetches(p, log, bells.drawing);
    let given = drawing::Given {
        log,
        grant,
        output,
        buffer: output.map(|o| buffer(p, o.size)),
        from_keys,
        to_keys,
        bells,
        fetches,
    };
    let needs = Needs {
        does: "draws",
        share: DRAWING,
        stack: drawing::STACK,
        slots: drawing::SLOTS,
    };
    let made = threads::start(p, &needs, drawing::thread, &drawing::GIVEN, given);
    #[cfg(aspis_test_build)]
    crate::meter::drawing_thread(made);
    #[cfg(not(aspis_test_build))]
    let _ = made;

    let kernel = p.caller.kernel;
    let mut program = Program {
        log,
        bells,
        key: false,
        #[cfg(aspis_test_build)]
        inputs: Inputs::new(desk.screen()),
        screen: Screen::new(
            &mut desk,
            World {
                kernel,
                space: p.caller.space,
                bells: [(); SURFACES + 1].map(|()| p.make(Object::Eventcount)),
            },
        ),
    };
    let mut console = Console {
        ring: LogRing::from(Slot(p.named("log_read").address)),
        surface,
        text: None,
        next: None,
        said: false,
    };
    let mut server = sessions(p);
    p.ready();
    match output {
        Some(o) => fixed!(
            log,
            INFO,
            "ready, on a screen of {}x{}",
            o.size.width,
            o.size.height
        ),
        None => fixed!(log, NOTICE, "ready, and there is no screen"),
    }
    #[cfg(aspis_test_build)]
    fixed!(
        log,
        INFO,
        "ASPIS-TEST-SEAM!: it takes keys, as a test build alone does"
    );

    #[cfg(aspis_test_build)]
    let mut meter = crate::meter::Meter::new(p);
    let mut buf = [0; MAX_INLINE];
    let mut full = false;
    // When the sentence is due that stands for a window manager which doesn't
    // come back.
    let mut alone = None;
    loop {
        let again = full.then(|| now().saturating_add(AGAIN_NS));
        let due = program.next();
        let until = [again, console.next, due, alone]
            .into_iter()
            .flatten()
            .min();
        let until = until.map(|ns| p.caller.timing.counts(ns));
        let turn = server.turn_until(&mut program, &mut buf, until);
        #[cfg(aspis_test_build)]
        let from = now();
        let rung = match turn {
            Turn::Message | Turn::TimedOut => false,
            Turn::Advance(_) => true,
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        };

        let (core, port) = server.split();
        program.after(|badge| core.knows(badge));
        // A session's end is a message, and nothing else says it.
        let managed = program.screen.desk.manager().is_some();
        program.screen.after(core, port);
        if managed && program.screen.desk.manager().is_none() {
            fixed!(
                log,
                NOTICE,
                "its window manager is gone: the screen is locked and shows nothing"
            );
        }
        while let Some(m) = from_drawing.receive() {
            match m {
                FromDrawing::Studio(m) => {
                    program.screen.desk.take(m);
                    program.screen.after(core, port);
                }
                FromDrawing::Resized(size) => program.resized(size),
                FromDrawing::Claimed(kernels) => {
                    console.begin(program.screen.desk, kernels, (level, height));
                    waker::begin(p.named("log_read"), bell);
                }
            }
        }
        if rung || console.next.is_some_and(|at| at <= now()) {
            console.turn(program.screen.desk, &log);
        }

        alone = program.screen.desk.alone(now());

        let mut told = false;
        while to_drawing.has_room()
            && let Some(m) = program.screen.desk.next_message()
        {
            told |= to_drawing.send(m).is_ok();
        }
        full = !to_drawing.has_room();
        if told {
            ring(&kernel, bells.drawing);
        }
        if core::mem::take(&mut program.key) {
            wipe(&mut buf);
        }
        #[cfg(aspis_test_build)]
        crate::meter::keys_passed(from);
        #[cfg(aspis_test_build)]
        if meter.look() {
            // The driver says what its threads used whenever it is asked.
            let _ = ask(p, grant, TRIES);
        }
    }
}

/// Overwrites what a key was in.
fn wipe(buf: &mut [u8; MAX_INLINE]) {
    buf.zeroize();
    if let Some(page) = Page::current() {
        page.clear_message();
    }
    stack::wiped::<WIPED, _>(|| ());
}

/// The rows of the kernel's title and logo, above its text. Where they are
/// others the text begins with the ring's oldest record.
const KERNELS_TOP: u32 = 7;

impl Program<'_, '_> {
    /// When a key repeats, if one does.
    fn next(&self) -> Option<u64> {
        #[cfg(aspis_test_build)]
        return self.inputs.next();
        #[cfg(not(aspis_test_build))]
        None
    }

    /// Does what is due for the keys, and lets go of what a driver held whose
    /// session is over.
    fn after(&mut self, knows: impl Fn(u64) -> bool) {
        #[cfg(aspis_test_build)]
        {
            self.key |= self.inputs.after(self.screen.desk, knows);
        }
        #[cfg(not(aspis_test_build))]
        let _ = knows;
    }

    fn resized(&mut self, size: Size) {
        self.screen.desk.set_screen(size);
        #[cfg(aspis_test_build)]
        self.inputs.resize(self.screen.desk, size);
    }
}
