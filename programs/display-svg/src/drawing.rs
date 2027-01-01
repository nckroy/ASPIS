// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that draws. It has the documents and the pictures, and is the
//! only client of the display's driver. Its loop is the one that
//! `aspis-display-svg`'s docs have: after each turn it looks at its messages,
//! the time and the screen.
//!
//! **It claims the display with the first whole frame that shows a root
//! document.** Until then the kernel's console stays on the screen, and says
//! why if no window manager comes.
//!
//! **Without the driver it goes on** with all else, so that every client gets
//! its answers, and looks for the driver again ([`FIRST_PAUSE_NS`]). The
//! documents stay, so the next session begins with a whole frame. While nothing
//! on the screen changes it asks the driver now and then whether that is still
//! there ([`ASKS_NS`]).
//!
//! **The arrow** is drawn into the picture, or lies on a layer of the display's
//! own, if the driver has one ([`Layer`]). Then a movement is one short call, and
//! nothing is drawn for it.
//!
//! **It waits for no letter.** What isn't there yet it wishes for, and draws again
//! once the thread for that brought it ([`crate::fonts`]).
//!
//! **What was drawn before the attention key isn't put after it**
//! ([`Studio::may_put`]), whatever the glass lacks.

use aspis_display::{DARK_AFTER_MS, PAGE};
#[cfg(not(aspis_test_build))]
use aspis_display_svg::Svg;
use aspis_display_svg::arrivals::Arrivals;
use aspis_display_svg::layer::Layer;
use aspis_display_svg::{Glass, Pictures, Size, Studio, ToStudio, Turn};
use aspis_driver::Calls;
use aspis_driver::process::Log;
use aspis_log::fixed;
use aspis_raster::Format;
use aspis_rt::slots::CSlot;
use aspis_rt::window::Rw;
use aspis_session::{Binder, Kernel, Rt};
use aspis_svg::Tools;

use core::sync::atomic::Ordering::Acquire;

use crate::display::{Display, Output, PIXEL, Screen, Why};
use crate::fonts::{Came, Wishes};
use crate::letters::{Fonts, letters};
#[cfg(aspis_test_build)]
use crate::meter;
use crate::shared::{
    AGAIN_NS, Bells, DRAWING_ARENA, FromDrawing, HEAP, Receives, STOPS, Sends, now, ring, waits,
    works,
};
use crate::threads::{Place, begin};

/// The thread's stack: over twice the 59,136 octets that were seen in use, with
/// every limit reached too (`screen-times` and `screen-full`).
pub const STACK: u64 = 128 << 10;
/// For its session, a copy of the buffer's capability on its way, and what the
/// driver answers with.
pub const SLOTS: u64 = 32;

/// How long it waits before it looks for the driver again, and twice as long
/// each time, up to the second.
const FIRST_PAUSE_NS: u64 = 50_000_000;
const LONGEST_PAUSE_NS: u64 = 1_000_000_000;

/// How long after the driver's last answer it is asked whether it still has the
/// output. A new run of `bootfb` paints the screen dark once nobody has claimed
/// it for [`DARK_AFTER_MS`], and a picture that stays as it is needs no call that
/// would say that the run before is over.
const ASKS_NS: u64 = 5_000_000_000;
const _: () = assert!(4 * (ASKS_NS + LONGEST_PAUSE_NS) <= DARK_AFTER_MS * 1_000_000);

/// Letters that are taken between two turns of the studio, in at most so many
/// pieces, so that somebody who brings more and more of them doesn't hold it up.
const NEWS_A_TURN: usize = 2;

pub struct Given {
    pub log: Log,
    /// The grant of the display's driver that has the output.
    pub grant: CSlot,
    /// The screen at the start. None if there is none.
    pub output: Option<Output>,
    /// The buffer, and its memory.
    pub buffer: Option<(CSlot, Rw)>,
    pub from_keys: Receives<ToStudio>,
    pub to_keys: Sends<FromDrawing>,
    pub bells: Bells,
    /// None if there is no font service.
    pub fetches: Option<Fetches>,
}

/// The way to the thread that fetches letters.
pub struct Fetches {
    pub wishes: Wishes,
    pub came: Came,
    pub bell: CSlot,
}

pub static GIVEN: Place<Given> = Place::new();

pub extern "C" fn thread(_: u64) -> ! {
    begin(&GIVEN, run)
}

/// The buffer as the pictures are put into it.
struct Pane<'w> {
    window: &'w Rw,
    size: Size,
}

impl Glass for Pane<'_> {
    fn row(&mut self, x: u32, y: u32, pixels: &[u8]) {
        let place = u64::from(y) * u64::from(self.size.width) + u64::from(x);
        let written = self.window.write(place * u64::from(PIXEL), pixels);
        debug_assert!(written, "a row that isn't in the buffer");
    }
}

/// The way to the glass.
struct Way<'c> {
    calls: &'c Calls<'c>,
    binder: Binder<'c, Rt>,
    log: Log,
    memory: CSlot,
    window: Rw,
    format: Format,
    /// The output has this size.
    size: Size,
    screen: Option<Screen<'c>>,
    /// The pointer on the display's own layer.
    layer: Layer,
    /// The display is this program's to show something on.
    mine: bool,
    /// It has had the display.
    had: bool,
    /// When it looks for the driver again, in nanoseconds, and how long it
    /// waits after that.
    next: u64,
    pause: u64,
    /// When the driver is asked whether it is still there.
    asks: u64,
    /// What the thread that takes keys is to hear.
    news: Option<FromDrawing>,
}

#[cfg(not(aspis_test_build))]
type Document = Svg<Fonts>;
#[cfg(not(aspis_test_build))]
type Board = Pictures<Fonts>;
#[cfg(aspis_test_build)]
use crate::timed::{Board, Timed as Document};

impl<'c> Way<'c> {
    /// The driver is gone, or gives no output. It is asked again later. The log
    /// has the first time of several in a row.
    fn lost(&mut self, code: u32) {
        if self.pause == FIRST_PAUSE_NS {
            fixed!(
                self.log,
                WARNING,
                "the display's driver gives no output now, with its error {}",
                code
            );
        }
        if let Some(screen) = self.screen.take() {
            screen.end();
        }
        self.layer.ends();
        self.next = now().saturating_add(self.pause);
        self.pause = (2 * self.pause).min(LONGEST_PAUSE_NS);
    }

    /// Binds, claims and imports, if it is time for that.
    fn connect(&mut self, pictures: &mut Pictures<Fonts>) {
        if now() < self.next || self.news.is_some() {
            return;
        }
        if let Err(Why::Gone(code)) = self.try_connect(pictures) {
            self.lost(code);
        }
    }

    fn try_connect(&mut self, pictures: &mut Pictures<Fonts>) -> Result<(), Why> {
        let mut display = Display::bind(self.calls, &mut self.binder)?;
        let Some(output) = display.output()? else {
            return Err(Why::Gone(1));
        };
        let octets = u64::from(output.size.width) * u64::from(output.size.height);
        if output.format != self.format || octets * u64::from(PIXEL) > self.window.len() {
            return Err(Why::Gone(4));
        }
        if output.size != self.size {
            // The pictures get it from the desk, as every size.
            self.size = output.size;
            self.news = Some(FromDrawing::Resized(output.size));
        }
        if pictures.screen() != self.size {
            return Err(Why::Gone(0));
        }
        let (mut screen, console) = match display.take(output, &self.memory) {
            // A lost buffer comes only of a frame.
            Err(Why::BufferLost) => return Err(Why::Gone(10)),
            other => other?,
        };
        let arrow = pictures.arrow();
        let has_layer = match arrow.as_ref().map(|a| screen.takes_arrow(a)) {
            Some(Err(e)) => {
                screen.end();
                return Err(e);
            }
            Some(Ok(takes)) => takes,
            None => false,
        };
        self.layer.begins(has_layer);
        self.screen = Some(screen);
        self.heard();
        self.pause = FIRST_PAUSE_NS;
        pictures.again();
        let with = u32::from(console.is_some());
        fixed!(
            self.log,
            INFO,
            "it has the display, {}x{}, with the kernel's console: {}, a layer for the \
             pointer: {}",
            output.size.width,
            output.size.height,
            with,
            u32::from(has_layer)
        );
        if !core::mem::replace(&mut self.had, true) {
            self.news = Some(FromDrawing::Claimed(console));
        }
        Ok(())
    }

    /// Asks the driver whether it is still there, if it hasn't said anything for
    /// long. If it is gone, the next one gets the whole picture.
    fn ask(&mut self, pictures: &mut Pictures<Fonts>) {
        let Some(screen) = self.screen.as_mut().filter(|_| now() >= self.asks) else {
            return;
        };
        waits();
        let answer = screen.is_ours();
        works();
        match answer {
            // Only a frame can lose the buffer.
            Ok(()) | Err(Why::BufferLost) => self.heard(),
            Err(Why::Gone(code)) => {
                self.lost(code);
                pictures.again();
            }
        }
    }

    /// The driver has answered.
    fn heard(&mut self) {
        self.asks = now().saturating_add(ASKS_NS);
    }

    /// Whether the screen, with its layer, is another picture than the front with
    /// the arrow there.
    fn wants(&self, pictures: &Pictures<Fonts>, arrow: Option<(i32, i32)>) -> bool {
        pictures.wants_put(self.layer.drawn(arrow)) || self.layer.wants(arrow)
    }

    /// Whether there is something to do for [`Way::show`] now.
    fn is_due(&self, frame: bool, wants: bool) -> bool {
        (frame || (self.mine && wants))
            && (!self.mine || self.screen.is_some() || now() >= self.next)
    }

    /// Puts the front and the arrow on the glass. Whether they are there.
    fn show(&mut self, pictures: &mut Pictures<Fonts>, arrow: Option<(i32, i32)>) -> bool {
        let shown = self.try_show(pictures, arrow);
        works();
        match shown {
            Ok(shown) => shown,
            Err(Why::BufferLost) => {
                fixed!(self.log, WARNING, "the display's driver lost the buffer");
                pictures.again();
                false
            }
            Err(Why::Gone(code)) => {
                self.lost(code);
                pictures.again();
                false
            }
        }
    }

    /// The same. False without a display.
    fn try_show(
        &mut self,
        pictures: &mut Pictures<Fonts>,
        arrow: Option<(i32, i32)>,
    ) -> Result<bool, Why> {
        waits();
        if self.screen.is_none() {
            self.connect(pictures);
        }
        works();
        let Some(screen) = &mut self.screen else {
            return Ok(false);
        };
        let layer = &mut self.layer;
        if let Some(hides) = layer.before(arrow) {
            waits();
            in_a_call(|| screen.points(hides))?;
            works();
            layer.told(None);
        }
        let mut pane = Pane {
            window: &self.window,
            size: self.size,
        };
        #[cfg(aspis_test_build)]
        meter::begins(meter::Part::Glass);
        let damage = pictures.put(layer.drawn(arrow), &mut pane);
        #[cfg(aspis_test_build)]
        meter::begins(meter::Part::Rest);
        waits();
        if !damage.is_empty() {
            let mut shown = in_a_call(|| screen.present(damage.rects()));
            if shown == Err(Why::BufferLost) {
                // It gets the buffer again, and the next pass writes all of it.
                shown = screen.import(&self.memory).and(Err(Why::BufferLost));
            }
            shown?;
        }
        let moves = layer.after(arrow);
        if let Some(moves) = moves {
            in_a_call(|| screen.points(moves))?;
            layer.told(arrow);
            #[cfg(aspis_test_build)]
            meter::layered();
        }
        #[cfg(aspis_test_build)]
        if moves.is_some() || !damage.is_empty() {
            meter::on_the_glass(arrow);
        }
        self.heard();
        Ok(true)
    }

    /// The node shuts down, and the last picture stays. The arrow doesn't: nobody
    /// could move it any more.
    fn rests(&mut self) {
        if let Some(screen) = &mut self.screen
            && let Some(hides) = self.layer.before(None)
        {
            let _ = screen.points(hides);
        }
    }
}

/// Makes this call to the display's driver, whose time a test build measures.
fn in_a_call<R>(calls: impl FnOnce() -> R) -> R {
    #[cfg(aspis_test_build)]
    return meter::during(meter::Part::Driver, calls);
    #[cfg(not(aspis_test_build))]
    calls()
}

/// Writes to each page of the buffer once, so that all of it is there before a
/// driver gets it. A device reads it by itself, and the kernel then makes each page
/// that isn't there out of what the process has at that moment. It asks nobody for
/// more, as it does when a thread misses a page, and the driver hears `no_memory`.
fn has_its_pages(window: &Rw) {
    for at in (0..window.len()).step_by(PAGE as usize) {
        let written = window.write_word(at, 0);
        assert!(written, "the screen's buffer has no page at {at}");
    }
}

fn run(calls: &Calls<'_>, g: Given) {
    assert!(HEAP.inner().claim(DRAWING_ARENA), "no heap to draw with");
    let kernel = calls.kernel;
    #[cfg(aspis_test_build)]
    meter::draws(g.bells.drawing.address);
    let (mut from_keys, mut to_keys) = (g.from_keys, g.to_keys);
    let format = g.output.map_or(Format::Bgrx8888, |o| o.format);
    let tools = match Tools::new(Fonts::new(letters())) {
        Ok(t) => t,
        Err(e) => panic!("no memory to draw with: {e:?}"),
    };
    if let Some((_, window)) = &g.buffer {
        has_its_pages(window);
    }
    let mut pictures = Board::from(Pictures::new(tools, format));
    let mut studio: Studio<Document> = Studio::new();
    let (mut arrivals, mut fetches) = (Arrivals::default(), g.fetches);
    let mut way = g
        .output
        .zip(g.buffer)
        .map(|(output, (memory, window))| Way {
            calls,
            binder: Binder::new(calls, g.grant),
            log: g.log,
            memory,
            window,
            format,
            size: output.size,
            screen: None,
            layer: Layer::default(),
            mine: false,
            had: false,
            next: 0,
            pause: FIRST_PAUSE_NS,
            asks: 0,
            news: None,
        });

    // A whole frame waits for the glass.
    let mut frame = false;
    loop {
        // Before all that it looks at: what comes later rings again.
        let seen = match kernel.count(g.bells.drawing) {
            Some(n) => n,
            None => panic!("the kernel refuses an eventcount"),
        };
        works();
        if STOPS.load(Acquire) {
            waits();
            if let Some(way) = &mut way {
                way.rests();
            }
            ring(&kernel, g.bells.rests);
            aspis_driver::stay();
        }
        while let Some(m) = from_keys.receive() {
            studio.take(m, &mut pictures);
        }
        let mut wakes = studio.time(now());
        if let Some(fetches) = &mut fetches {
            let news = core::iter::from_fn(|| fetches.came.receive()).take(NEWS_A_TURN);
            let came = arrivals.take(&mut studio, &mut pictures, news);
            #[cfg(aspis_test_build)]
            meter::letters_came(came);
            #[cfg(not(aspis_test_build))]
            let _ = came;
            let room = arrivals.make_room(&mut studio, &mut pictures, now());
            wakes = earliest(wakes, room);
        }
        #[cfg(aspis_test_build)]
        meter::seen(studio.work());

        if !studio.may_put() {
            // The frame is from before the last word of who may be seen.
            studio.drop_frame();
            frame = false;
        }

        if let Some(way) = &mut way {
            way.ask(&mut pictures);
            let arrow = studio.arrow();
            let wants = studio.may_put() && way.wants(&pictures, arrow);
            // Before the first root, whole frames are nobody's to see.
            if way.is_due(frame, wants)
                && (!way.mine || way.show(&mut pictures, arrow))
                && core::mem::take(&mut frame)
            {
                studio.presented();
                #[cfg(aspis_test_build)]
                meter::presented(studio.work());
            }
        } else if core::mem::take(&mut frame) {
            studio.presented();
        }

        #[cfg(aspis_test_build)]
        let (from, before) = (now(), studio.work());
        let turn = studio.turn(&mut pictures);
        #[cfg(aspis_test_build)]
        if turn != Turn::Idle {
            let (all, frame) = (studio.work(), matches!(turn, Turn::Frame { .. }));
            meter::turned(from, all - before, all, frame);
        }
        if let Turn::Frame { .. } = turn {
            frame = true;
            if let Some(way) = &mut way {
                way.mine |= studio.front_has_root();
            }
        }

        if let Some(fetches) = &mut fetches {
            let mut wished = false;
            while fetches.wishes.has_room()
                && let Some(wish) = arrivals.wish(&mut pictures)
            {
                wished |= fetches.wishes.send(wish).is_ok();
            }
            if wished {
                ring(&kernel, fetches.bell);
            }
            if !fetches.wishes.has_room() {
                wakes = earliest(wakes, Some(now().saturating_add(AGAIN_NS)));
            }
        }
        let mut told = false;
        if let Some(way) = &mut way
            && to_keys.has_room()
            && let Some(news) = way.news.take()
        {
            told |= to_keys.send(news).is_ok();
        }
        while to_keys.has_room()
            && let Some(m) = studio.next_message()
        {
            told |= to_keys.send(FromDrawing::Studio(m)).is_ok();
        }
        if told {
            ring(&kernel, g.bells.keys);
        }

        if turn != Turn::Idle {
            continue;
        }
        let arrow = studio.arrow();
        let mut until = wakes;
        if !to_keys.has_room() {
            until = earliest(until, Some(now().saturating_add(AGAIN_NS)));
        }
        if let Some(way) = &way {
            let wants = studio.may_put() && way.wants(&pictures, arrow);
            if way.is_due(frame, wants) {
                continue;
            }
            if way.screen.is_some() {
                until = earliest(until, Some(way.asks));
            }
            if frame || (way.mine && wants) {
                until = earliest(until, Some(way.next));
            }
        }
        #[cfg(aspis_test_build)]
        if !frame && !arrivals.waits(&mut pictures) {
            meter::has_its_letters(&g.log);
        }
        waits();
        let until = until.map(|ns| calls.timing.counts(ns));
        #[cfg(aspis_test_build)]
        meter::begins(meter::Part::Idle);
        // It is rung, or its time has come.
        let _ = kernel.wait_count(g.bells.drawing, seen.saturating_add(1), until);
        #[cfg(aspis_test_build)]
        meter::begins(meter::Part::Rest);
    }
}

/// The earlier of the times that there are.
fn earliest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.into_iter().chain(b).min()
}
