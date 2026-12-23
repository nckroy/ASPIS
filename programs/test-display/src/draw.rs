// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that has the driver to itself, and tries all of `aspis.display`:
//! what it may do before a claim and with less than every group, frames of
//! which it finds each pixel on the screen, every refusal, and who has the
//! output after whom.

use aspis_driver::{Process, say};
use aspis_rt::interfaces::{eventcount::v1 as eventcount, pager_object::v1 as pager_object};
use aspis_rt::kernel::{Eventcount, PagerObject};
use aspis_rt::untyped::Object;
use aspis_session::Binder;
use idl_rt::kernel::Slot;
use pager_object::types::Rights;

use crate::display::{Display, Points, Rect, Why};
use crate::screen::{Canvas, Glass, PIXEL, pattern};

/// The kernel's default time for a page to come. Nobody serves the pager
/// here, so no page ever does.
const DEFAULT: u64 = 0;

/// After a refusal, one row of so many is looked at.
const SOME: usize = 16;

fn count(of: &Eventcount) -> u64 {
    match eventcount::Calls::read(of) {
        Ok(n) => n,
        Err(e) => panic!("a point can't be read: {e:?}"),
    }
}

/// Both of the output's counts stand at the frame `n`.
fn stand_at(points: &Points, n: u64) {
    assert_eq!((count(&points.released), count(&points.presented)), (n, n));
    let forged = eventcount::Calls::advance(&points.presented);
    assert!(forged.is_err(), "a client advances the driver's count");
}

fn rect(x: u32, y: u32, width: u32, height: u32) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn inside(r: &Rect, x: u32, y: u32) -> bool {
    (r.x..r.x + r.width).contains(&x) && (r.y..r.y + r.height).contains(&y)
}

/// A session may do nothing with an output that it hasn't claimed, and one
/// that may only read can't claim it.
fn before_a_claim(
    p: &mut Process<'_, '_>,
    display: &mut Display<'_>,
    canvas: &Canvas,
    glass: &Glass,
) {
    let size = glass.size;
    let output = Ok((size.width, size.height, size.format));
    assert_eq!(display.output(), output);
    let import = |d: &mut Display<'_>| d.import(&canvas.memory, size.format, canvas.shape());
    assert_eq!(import(display), Err(Why::NotClaimed));
    assert_eq!(display.present(1, &[size.whole()]), Err(Why::NotClaimed));
    assert_eq!(display.drop_buffer(1), Err(Why::NoSuchBuffer));

    let mut look = Binder::new(p.caller, p.named("look"));
    for more in [&["draw"][..], &["read", "draw"], &["mode"]] {
        let bound = Display::bind(&mut look, Some(more));
        assert_eq!(bound.err(), Some(Why::NotGranted), "{more:?}");
    }
    let mut look = match Display::bind(&mut look, Some(&["read"])) {
        Ok(d) => d,
        Err(e) => panic!("no session to look: {e:?}"),
    };
    assert_eq!(look.output(), output);
    assert_eq!(look.claim(), Err(Why::NotGranted));
    assert_eq!(import(&mut look), Err(Why::NotGranted));
    let presented = look.present(1, &[size.whole()]);
    assert_eq!(presented, Err(Why::NotGranted));
    assert!(look.close());
}

/// Two frames: all of the screen, and then two corners of it. Each pixel is
/// what it must be. Returns the corners, for [`after`].
fn frames(display: &mut Display<'_>, canvas: &Canvas, glass: &Glass, buffer: u32) -> [Rect; 2] {
    let size = glass.size;
    let points = match display.points() {
        Ok(p) => p,
        Err(e) => panic!("points: {e:?}"),
    };
    stand_at(&points, 0);
    canvas.draw(size.height, |x, y| pattern(1, x, y));
    assert_eq!(display.present(buffer, &[size.whole()]), Ok(1));
    stand_at(&points, 1);
    glass.shows("the first frame", 1, |x, y| pattern(1, x, y));

    // All of the buffer changes, and only the damage is shown.
    canvas.draw(size.height, |x, y| pattern(2, x, y));
    let corners = [
        rect(0, 0, 37, 5),
        rect(size.width - 151, size.height - 7, 151, 7),
    ];
    assert_eq!(display.present(buffer, &corners), Ok(2));
    stand_at(&points, 2);
    glass.shows("two corners", 1, |x, y| after(&corners, x, y));
    // Nothing changed, and the frame counts.
    assert_eq!(display.present(buffer, &[]), Ok(3));
    stand_at(&points, 3);
    corners
}

/// What is on the screen after [`frames`].
fn after(corners: &[Rect; 2], x: u32, y: u32) -> [u8; 4] {
    let changed = corners.iter().any(|r| inside(r, x, y));
    pattern(1 + u8::from(changed), x, y)
}

/// Everything that the driver refuses its owner. Nothing of it changes the
/// screen, or counts as a frame.
fn refusals(p: &mut Process<'_, '_>, display: &mut Display<'_>, canvas: &Canvas, buffer: u32) {
    let size = canvas.size;
    let (width, height, stride) = canvas.shape();
    let one = [rect(0, 0, 1, 1)];
    let beyond = [rect(0, 0, 1, 1), rect(width - 1, 0, 2, 1)];
    let below = [rect(0, height, 1, 1)];
    let twice = [size.whole(), rect(0, 0, 1, 1)];
    for damage in [&beyond[..], &below, &twice] {
        let r = display.present(buffer, damage);
        assert_eq!(r, Err(Why::BadDamage), "{damage:?}");
    }
    let format = size.format;
    // More than the memory has, a stride below a row's, and no height.
    for shape in [
        (width, 2 * height, stride),
        (width, height, stride - PIXEL),
        (width, 0, stride),
    ] {
        let r = display.import(&canvas.memory, format, shape);
        assert_eq!(r, Err(Why::BadBuffer), "{shape:?}");
    }
    // Memory whose pages only its pager has.
    let (endpoint, pager, paged) = (p.make(Object::Endpoint), p.slot(), p.slot());
    let pages = Canvas::pages(&size);
    let made = p
        .start
        .untyped
        .make_pager(endpoint.address, pages, DEFAULT, &pager);
    if let Err(e) = made {
        panic!("no pager: {e:?}");
    }
    let of = PagerObject::from(Slot(pager.address));
    if let Err(e) = pager_object::Calls::derive(&of, paged.address, Rights::READ) {
        panic!("no memory with a pager: {e:?}");
    }
    let r = display.import(&paged, format, canvas.shape());
    assert_eq!(r, Err(Why::BadBuffer), "memory with a pager");

    // A buffer of another size than the screen's is one, for no output.
    let smaller = display.import(&canvas.memory, format, (width, height - 1, stride));
    let Ok(smaller) = smaller else {
        panic!("a smaller buffer: {smaller:?}");
    };
    assert_eq!(display.present(smaller, &one), Err(Why::BadDamage));
    // No page of this one was ever written.
    let untouched = p.slot();
    if let Err(e) = p.start.untyped.make_memory(pages, &untouched) {
        panic!("no memory: {e:?}");
    }
    let empty = canvas.import(display, &untouched);
    assert_eq!(display.present(empty, &one), Err(Why::BufferLost));
    let last = canvas.import(display, &canvas.memory);
    let r = display.import(&canvas.memory, format, canvas.shape());
    assert_eq!(r, Err(Why::TooManyBuffers(4)));
    for id in [smaller, empty, last] {
        assert_eq!(display.drop_buffer(id), Ok(()));
        assert_eq!(display.drop_buffer(id), Err(Why::NoSuchBuffer));
        assert_eq!(display.present(id, &one), Err(Why::NoSuchBuffer));
    }
    assert_ne!(canvas.import(display, &canvas.memory), last, "an ID again");
    // The firmware's framebuffer can do neither.
    assert_eq!(display.set_mode(width, height), Err(Why::NotSupported));
    assert_eq!(display.flip(buffer), Err(Why::NotSupported));
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let glass = Glass::open(p);
    let size = glass.size;
    let canvas = Canvas::make(p, size);
    let mut grant = Binder::new(p.caller, p.named("display"));
    let mut rival = Binder::new(p.caller, p.named("rival"));

    let mut display = Display::open(&mut grant);
    before_a_claim(p, &mut display, &canvas, &glass);

    // The kernel drew until now, on a screen of this size.
    let console = match display.claim() {
        Ok(Some(c)) => c,
        other => panic!("the first claim: {other:?}"),
    };
    let fits = console.columns * console.cell_width <= size.width
        && console.rows * console.cell_height <= size.height
        && console.first_row < console.rows
        && console.columns > 0;
    assert!(fits, "{console:?}");
    // It has the output already, and the kernel no longer draws.
    assert_eq!(display.claim(), Ok(None));
    say!(p, "has the output, and the kernel's console");

    let buffer = canvas.import(&mut display, &canvas.memory);
    let corners = frames(&mut display, &canvas, &glass, buffer);
    say!(p, "its frames are on the screen, every pixel");

    refusals(p, &mut display, &canvas, buffer);
    glass.shows("refusals", SOME, |x, y| after(&corners, x, y));
    let nothing = display.present(buffer, &[]);
    assert_eq!(nothing, Ok(4), "a refused frame counted");
    say!(p, "each refusal changes nothing");

    // Another grant gets nothing. A newer session of the same one takes the
    // output over, with none of the older one's buffers, and keeps it.
    let mut other = Display::open(&mut rival);
    assert_eq!(other.claim(), Err(Why::AlreadyClaimed));
    let mut newer = Display::open(&mut grant);
    assert_eq!(newer.claim(), Ok(None));
    assert_eq!(display.present(buffer, &[]), Err(Why::NotClaimed));
    assert_eq!(display.claim(), Err(Why::AlreadyClaimed));
    assert_eq!(newer.drop_buffer(buffer), Err(Why::NoSuchBuffer));
    assert_eq!(other.claim(), Err(Why::AlreadyClaimed));
    say!(p, "a newer session of its grant took the output over");

    // The claim ends with its session, and the picture stays.
    assert!(display.close());
    assert_eq!(other.claim(), Err(Why::AlreadyClaimed));
    assert!(newer.close());
    assert_eq!(other.claim(), Ok(None));
    glass.shows("the claims' end", SOME, |x, y| after(&corners, x, y));
    assert!(other.close());
    say!(p, "passed");
    0
}
