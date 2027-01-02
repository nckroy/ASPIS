// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The window manager and its clients in one, for the boot test of Display SVG
//! (C45a, step D3). A surface reaches a program only by the window manager's
//! hand, and nobody hands one on yet. Each window has a client number of its
//! own, as another program's would.
//!
//! **The picture** ([`look`]) is one that `xtask` can check: a root document
//! with a bar and two frames, a window with text in each, and the console's
//! surface below the bar and behind the windows.
//!
//! The variable `does` says what it does:
//!
//! | `does` | What |
//! |---|---|
//! | `draw` | The picture, which then stays |
//! | `still` | The same, and it says when nothing has changed for longer than the display's driver waits before it paints a lost picture dark |
//! | `log` | The same picture, and once nothing happens any more the kernel writes a record |
//! | `wait` | Opens the screen and makes a window, but no root document |
//! | `busy` | The picture, then the whole screen in one color after the other without a pause, and then the kernel panics |
//! | `type` | The picture for a person with a keyboard and a mouse ([`typing`]) |
//! | `trick` | A window with the text `Passphrase:`, and nothing at all after F12 ([`trick`]) |
//! | `keys` | The picture, and then letters for the window and the pad ([`keys`]) |
//! | `flood` | The attention key 20 times, while three clients ask for as much as they can ([`flood`]) |
//! | `fill` | Every limit reached: all surfaces, pixels and memory ([`full`]) |
//! | `times` | Measures, and judges nothing ([`times`]) |
//! | `echo` | Measures how long a letter takes from a keyboard to the screen ([`echo`]) |
//! | `hold` | The picture, which it goes on changing, and draws again after its server's restart ([`hold`]) |
//! | `large` | The same picture, with a batch of exactly 64 KiB for the first window, and then one that is 64 octets longer |
//!
//! **It presses the attention key itself,** but for `type`, `trick` and `echo`, and
//! in a table where it has no grant for keys, through the endpoint that only a
//! test build of Display SVG has: the screen starts locked, and shows no
//! client's window and no console until a person has pressed that key.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!("test-screen is a test program: `cargo xtask boot-test` builds it");

extern crate alloc;

mod ears;
mod echo;
mod flood;
mod fonts;
mod full;
mod hold;
mod keys;
mod look;
mod ops;
mod pads;
mod picture;
mod screen;
mod surface;
mod threads;
mod times;
mod trick;
mod typing;

use alloc::vec;

use aspis_call::MAX_INLINE;
use aspis_display_svg::batch;
use aspis_display_svg::limits::BATCH;
use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_rt::heap::crossing::{Crossing, Sizes, total};
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_rt::start::Start;
use aspis_svg::{Kind as Element, Op};

use ops::{ink, into_root, rect, set};
use picture::{FREE, Picture, window};
use screen::{Kind, Screen};
use surface::{Got, Surface, fill};

/// The arenas of the heap: the main thread's, and those of the threads that
/// `flood` starts.
pub const MAIN_ARENA: usize = 0;
pub const PICTURES_ARENA: usize = 1;
pub const BATCHES_ARENA: usize = 2;
pub const TEXTS_ARENA: usize = 3;
const ARENAS: usize = 4;

struct Rooms;

impl Sizes<ARENAS> for Rooms {
    const OCTETS: [usize; ARENAS] = [1 << 20, 64 << 10, 1 << 20, 64 << 10];
    const TOUCHED: [bool; ARENAS] = [false; ARENAS];
}

#[global_allocator]
static HEAP: Clearing<Crossing<ThreadPointer, Rooms, ARENAS, { total::<Rooms, ARENAS>() }>> =
    Clearing::new(Crossing::new());

/// Room for the batches of the picture.
const ROOM: usize = 8 << 10;
/// For a page of output.
const PAGE_ROOM: usize = 24 << 10;
/// And for one of 64 KiB and more, with what is around it.
const WIDE: usize = BATCH + ROOM;

const _: () = assert!(ROOM > MAX_INLINE);

/// How long the console's text has to come, after the frame that shows its
/// surface.
const TEXT_MS: u64 = 3_000;

/// How long `still` changes nothing. The boot test starts the display's driver
/// again at its beginning. The driver has some 15 s for that, and paints the
/// screen dark 30 s later, unless the server has claimed it again.
const STILL_MS: u64 = 45_000;

/// How long the server draws without a rest before the panic.
const BUSY_MS: u64 = 2_000;

fn main(start: &mut Start<'_>) -> u64 {
    aspis_driver::with(start, "test-screen", run)
}

aspis_rt::entry!(main);

fn run(p: &mut Process<'_, '_>) -> u64 {
    assert!(HEAP.inner().claim(MAIN_ARENA), "no heap");
    match p.text("does") {
        "draw" => draw::<ROOM>(p, |_, w| w.draws(&window(0)).map(|_| ())),
        "still" => still(p),
        "log" => log(p),
        "busy" => busy(p),
        "flood" => flood::flood(p),
        "keys" => keys::keys(p),
        "type" => typing::typing(p),
        "trick" => trick::trick(p),
        "fill" => full::full(p),
        "times" => times::times(p),
        "echo" => echo::echo(p),
        "hold" => hold::hold(p),
        "fonts" => fonts::fonts(p),
        "large" => draw::<WIDE>(p, large),
        "wait" => wait(p),
        other => panic!("no such behavior: {other}"),
    }
}

/// The first window's document in a batch that is as long as one may be, and
/// then one that is longer.
fn large(p: &Process<'_, '_>, w: &mut Surface<'_, WIDE>) -> Got<()> {
    /// It shows nothing.
    const WORDS: u32 = 4;
    let mut ops = window(0);
    rect(&mut ops, 3, look::LARGE, look::LARGE_COLOR);
    ops.extend([
        Op::Create {
            element: WORDS,
            kind: Element::Desc,
        },
        into_root(WORDS),
    ]);
    let Some(mut octets) = batch::write(&ops) else {
        panic!("the interface has no form for a batch");
    };
    fill(&mut octets, WORDS, BATCH);
    w.changes(&octets)?;
    say!(p, "a batch of {} octets is taken", octets.len());
    fill(&mut octets, WORDS, BATCH + 64);
    let long = octets.len();
    say!(
        p,
        "one of {long} is refused by its server: {}",
        w.sends_unchecked(&octets)
    );
    say!(
        p,
        "one of {long} is refused by its client: {}",
        w.sends_too_long(&octets)
    );
    Ok(())
}

/// The picture, which then stays. `first` draws the first window.
#[inline(never)]
fn draw<const BUF: usize>(
    p: &mut Process<'_, '_>,
    first: impl FnOnce(&Process<'_, '_>, &mut Surface<'_, BUF>) -> Got<()>,
) -> u64 {
    let _picture = expected(Picture::draw(p, first, |_| ()));
    sleep_ms(TEXT_MS);
    say!(p, "its picture is on the screen");
    p.ready();
    stay()
}

/// The picture, which nobody changes for [`STILL_MS`].
#[inline(never)]
fn still(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| w.draws(&window(0)).map(|_| ());
    let _picture = expected(Picture::draw(p, first, |_| ()));
    sleep_ms(TEXT_MS);
    say!(p, "its picture is on the screen");
    p.ready();
    sleep_ms(STILL_MS);
    say!(p, "it has changed nothing for {} s", STILL_MS / 1_000);
    stay()
}

/// The picture, and then, when every program rests, one more record of the
/// kernel's. Nothing but that record tells the server to read the log.
#[inline(never)]
fn log(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| w.draws(&window(0)).map(|_| ());
    let _picture = expected(Picture::draw(p, first, |_| ()));
    sleep_ms(TEXT_MS);
    say!(p, "its picture is on the screen");
    // Time for a picture of it.
    sleep_ms(TEXT_MS);
    threads::faults(p);
    sleep_ms(TEXT_MS);
    say!(p, "the kernel has logged a fault");
    p.ready();
    stay()
}

/// Has the server draw without a rest, and then the kernel panic, while the last
/// of the frames is drawn or on its way.
#[inline(never)]
fn busy(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| w.draws(&window(0)).map(|_| ());
    let mut picture = expected(Picture::draw(p, first, |_| ()));
    let (width, height) = picture.screen.size;
    let mut ops = vec![];
    rect(&mut ops, FREE, [0, 0, width, height], look::LAPS[0]);
    let first = expected(picture.root.draws(&ops));
    p.ready();
    let until = now_ms() + BUSY_MS;
    let mut last = first;
    for color in look::LAPS.into_iter().cycle() {
        if now_ms() >= until {
            break;
        }
        last = expected(picture.root.draws(&[set(FREE, ink(color))]));
        // Among the frames the pointer moves, so it is there at the end.
        let place = (last % u64::from(width / 2)) as u32;
        expected(picture.keyboard.points((place, height / 2)));
    }
    say!(p, "after {} changes the kernel panics", last - first);
    aspis_rt::testing::panic_kernel();
    stay()
}

/// Shows nothing at all.
#[inline(never)]
fn wait(p: &mut Process<'_, '_>) -> u64 {
    let mut screen = Screen::open(p);
    let made = screen.make(p, 1, Kind::WINDOW, look::WINDOWS[0]);
    let mut a: Surface<'_, ROOM> = expected(made);
    expected(a.draws(&window(0)));
    say!(p, "it has the screen, and shows nothing");
    p.ready();
    stay()
}

/// For a run in which the server stays.
fn expected<T>(got: Got<T>) -> T {
    match got {
        Ok(t) => t,
        Err(e) => panic!("{e:?}: the server is gone"),
    }
}
