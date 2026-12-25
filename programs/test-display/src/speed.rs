// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long a client waits for a frame, and what the parts of a copy take.
//!
//! **The numbers are for information.** Each is the middle of [`TIMES`], with
//! the largest beside it. The client sleeps before each frame until the
//! driver's budget is whole again, as it is for someone who types.
//!
//! **The limits are wide,** so that a slow host passes: 10 times what a laptop
//! takes, and more. A driver that has the kernel read each 512 octets, or
//! that asks whether it was retired before each row, doesn't pass.

use aspis_driver::{Process, say, sleep_ms};
use aspis_rt::interfaces::{
    address_space::v1::Calls as _, boot_framebuffer::v1::Calls as _, memory::v1 as memory,
    sched_context::v1::Calls as _,
};
use aspis_rt::kernel::{AddressSpace, BootFramebuffer, Memory, SchedContext};
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::window::{Rows, Rw};
use aspis_session::{Binder, Kernel};
use idl_rt::cap::Rights;
use idl_rt::kernel::Slot;

use crate::display::{Display, Rect, Why};
use crate::screen::{Canvas, Glass, PIXEL, pattern};

const TIMES: usize = 15;
/// The most rectangles of a frame (`aspis.display`'s `max_damage`).
const STRIPS: usize = 16;
/// Two of the driver's periods and more.
const PAUSE_MS: u64 = 30;

fn now() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The processor time of the calling thread.
struct Meter(SchedContext);

impl Meter {
    /// The nanoseconds since the last call. The kernel counts them when the
    /// thread leaves its core, so it does that first.
    fn used(&self) -> u64 {
        sleep_ms(1);
        match self.0.consumed().map(time::to_nanos) {
            Ok(Ok(ns)) => ns,
            other => panic!("the time used: {other:?}"),
        }
    }

    /// The nanoseconds of each of so many calls of `f`.
    fn each(&self, times: u64, mut f: impl FnMut()) -> u64 {
        self.used();
        let own = self.used();
        for _ in 0..times {
            f();
        }
        self.used().saturating_sub(own) / times
    }
}

/// The driver's side of a client: its one buffer, and whether each frame
/// comes from a new one.
struct Client<'d, 'c> {
    display: &'d mut Display<'c>,
    canvas: &'d Canvas,
    buffer: u32,
}

impl Client<'_, '_> {
    /// Has the driver take the buffer anew, through this capability.
    fn import(&mut self, memory: &CSlot) {
        assert_eq!(self.display.drop_buffer(self.buffer), Ok(()));
        self.buffer = self.canvas.import(self.display, memory);
    }

    /// The microseconds of a call for this damage, whose answer must be `Ok`
    /// if `shown`, and `buffer_lost` otherwise.
    fn waits(&mut self, damage: &Rect, shown: bool) -> u64 {
        self.waits_for(core::slice::from_ref(damage), shown)
    }

    fn waits_for(&mut self, damage: &[Rect], shown: bool) -> u64 {
        sleep_ms(PAUSE_MS);
        let from = now();
        let r = self.display.present(self.buffer, damage);
        let wait = now() - from;
        assert_eq!(r.err(), (!shown).then_some(Why::BufferLost));
        wait / 1_000
    }
}

/// Logs the middle and the largest of [`TIMES`] waits, after one that isn't
/// counted. The middle must be below `limit_ms`.
fn log(p: &Process<'_, '_>, what: &str, limit_ms: u64, mut wait: impl FnMut() -> u64) {
    wait();
    let mut all: [u64; TIMES] = core::array::from_fn(|_| wait());
    all.sort_unstable();
    let (middle, most) = (all[TIMES / 2], all[TIMES - 1]);
    say!(p, "{what}: {middle} us, at most {most}");
    assert!(middle < limit_ms * 1_000, "{what} takes {middle} us");
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let glass = Glass::open(p);
    let size = glass.size;
    let (width, height) = (size.width, size.height);
    let canvas = Canvas::make(p, size);
    let mut binder = Binder::new(p.caller, p.named("display"));
    let mut display = Display::open(&mut binder);
    if let Err(e) = display.claim() {
        panic!("no output: {e:?}");
    }
    let buffer = canvas.import(&mut display, &canvas.memory);
    let mut client = Client {
        display: &mut display,
        canvas: &canvas,
        buffer,
    };
    let whole = size.whole();
    // All of the screen but a few lines of text.
    let pad = size.top(height - height.min(68));
    let letter = Rect {
        x: 70,
        y: 160,
        width: 7,
        height: 16,
    };
    canvas.draw(height, |x, y| pattern(1, x, y));
    say!(p, "the screen is {width}x{height}");
    let first = client.waits(&whole, true);
    say!(p, "the first frame of the driver's life: {first} us");
    glass.shows("the first frame", 1, |x, y| pattern(1, x, y));

    canvas.draw(height, |x, y| pattern(2, x, y));
    for (what, damage, limit_ms) in [
        ("a letter", &letter, 100),
        ("a line of text", &size.top(16), 100),
        ("a pad", &pad, 1_000),
        ("the screen", &whole, 1_000),
    ] {
        log(p, what, limit_ms, || client.waits(damage, true));
    }
    log(p, "the screen from a new buffer", 5_000, || {
        client.import(&canvas.memory);
        client.waits(&whole, true)
    });
    glass.shows("the last frame", 1, |x, y| pattern(2, x, y));
    let lent = p.slot();
    if let Err(e) = p.caller.kernel.copy(canvas.memory, lent, Rights::READ) {
        panic!("no copy for the driver: {e:?}");
    }
    log(p, "a frame of a buffer that is gone", 100, || {
        client.import(&lent);
        assert!(p.caller.kernel.revoke(lent));
        client.waits(&whole, false)
    });
    // The longest that a client can keep the driver at work, by its size: the
    // whole screen in as many bands as there can be, from a new buffer, and an
    // object with a page missing that isn't under the damage. So the driver
    // asks for each other page.
    let last = Canvas::pages(&size) - 1;
    let object = Memory::from(Slot(canvas.memory.address));
    if let Err(e) = memory::Calls::decommit(&object, last, 1) {
        panic!("decommit: {e:?}");
    }
    let each = width / STRIPS as u32;
    let strips: [Rect; STRIPS] = core::array::from_fn(|n| Rect {
        x: n as u32 * each,
        y: 0,
        width: each,
        // The missing page may begin in the row before the last.
        height: height - 2,
    });
    log(p, "the longest frame", 5_000, || {
        client.import(&canvas.memory);
        client.waits_for(&strips, true)
    });
    parts(p, &canvas, &pad);
    assert!(display.close());
    say!(p, "measured");
    0
}

/// What this process can measure of a copy's parts, in its own time: the two
/// questions to the kernel, and the loads and stores alone, which no copy is
/// quicker than.
fn parts(p: &mut Process<'_, '_>, canvas: &Canvas, pad: &Rect) {
    let size = canvas.size;
    let meter = Meter(SchedContext::from(Slot(p.start.block.self_.main_sc)));
    let object = BootFramebuffer::from(Slot(p.named("boot_framebuffer").address));
    let state = meter.each(1_000, || assert!(object.state().is_ok()));
    let space = AddressSpace::from(Slot(p.start.block.self_.address_space));
    let at = canvas.address();
    let read = meter.each(1_000, || assert!(space.read_memory(at, 512).is_ok()));
    say!(p, "state: {state} ns, read_memory of 512 octets: {read} ns");
    // QEMU's translation cache keeps one of two pages that lie a multiple of
    // 256 pages apart, and a copy between such is 20 times slower.
    p.addresses(100);
    let memory = Memory::from(Slot(p.named("framebuffer").address));
    let screen = match Rw::map_in(p.addresses(size.pages()), memory, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("can't map the screen: {e:?}"),
    };
    let row = u64::from(size.width) * u64::from(PIXEL);
    let copy = |height: u32| {
        let rows = Rows {
            from_stride: row,
            to: size.offset,
            to_stride: size.stride,
            octets: row,
            count: height.into(),
            ..Rows::default()
        };
        assert!(canvas.copy_to(&screen, &rows));
    };
    // The first one takes a page fault for each page.
    copy(size.height);
    let [line, pad, whole] =
        [16, pad.height, size.height].map(|h| meter.each(TIMES as u64, || copy(h)));
    say!(
        p,
        "loads and stores alone: a line {line} ns, a pad {pad} ns, the screen {whole} ns"
    );
}
