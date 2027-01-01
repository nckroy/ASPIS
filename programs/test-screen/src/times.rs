// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long things take: from a change to the frame that shows it, and from the
//! attention key to the pad, first while nothing else happens and then among the
//! floods. Each 20 times: the middle one and the worst, on the clock. And first,
//! what 100 places of the pointer cost. After each series the test build of
//! Display SVG says what its threads did meanwhile
//! (`programs/display-svg/src/meter.rs`), and the display's driver.
//! `xtask/src/letters.rs` puts the three together, with a line for each series.
//!
//! Text scrolls in both ways that programs have ([`crate::pads`]).
//!
//! Nothing here judges a number.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use aspis_driver::{Process, say, sleep_ms, stay};
use aspis_svg::{Attribute, Kind as Element, Op, ROOT};

use crate::flood::{Floods, done};
use crate::look::{self, Rect};
use crate::ops::{ink, into_root, place, px, rect, set, shows};
use crate::pads::{PAGE, Pad, Way};
use crate::picture::{FREE, Picture, now_us, window};
use crate::screen::{ASKS, Kind};
use crate::surface::{Got, Surface, Told};
use crate::{PAGE_ROOM, ROOM, expected};

const TIMES: usize = 20;
const PLACES: u32 = 100;
/// More than a frame with an arrow in it takes under emulation, so that no place
/// is left out.
const PLACE_MS: u64 = 40;

/// A window full of text, as a terminal has it: 43 rows of 128 letters.
pub const TERMINAL: Rect = [0, 34, 1024, 700];
pub const ROWS: u32 = 43;
pub const LETTERS: usize = 128;
/// Of each row, and of its letters.
const HEIGHT: u32 = 16;
const SIZE: u32 = 13;

/// The rest between two, so that no budget is spent and no rate reached.
const REST_MS: u64 = 100;
/// And around a question to the servers.
const QUIET_MS: u64 = 500;

/// How many lines come one after the other without a rest, for the frames in a
/// second.
const IN_A_ROW: usize = 10;

/// The element of the root document that shows the window which scrolls by its
/// group. The floods have some behind [`FREE`].
const BY_GROUP: u32 = FREE + 10;
/// The elements of the root document that are the two windows' frames. The window
/// itself has the next number.
const FRAMES: [u32; 2] = [10, 12];
/// Where the windows lie so that each covers a part of the other, and a place in
/// each that the other leaves free.
const OVERLAP: [Rect; 2] = [[440, 260, 340, 220], [560, 360, 340, 220]];
const FREE_IN: [(u32, u32); 2] = [(460, 280), (880, 560)];
/// How far a window goes in one step.
const STEP: (u32, u32) = (13, 5);

pub fn row_of(n: usize, letters: usize) -> String {
    let all = (0..letters).map(|i| char::from(b'!' + ((n * 7 + i) % 90) as u8));
    all.collect()
}

pub fn texts(rows: &[String]) -> Vec<Op<'_>> {
    let each = (1..).zip(rows);
    each.map(|(element, text)| Op::Text { element, text })
        .collect()
}

pub fn terminal<const BUF: usize>(w: &mut Surface<'_, BUF>) -> Got<()> {
    let [_, _, width, height] = TERMINAL;
    let mut ops = vec![];
    rect(
        &mut ops,
        FREE + ROWS,
        [0, 0, width, height],
        [0x10, 0x10, 0x18],
    );
    w.draws(&ops)?;
    for element in 1..=ROWS {
        w.draws(&[
            Op::Create {
                element,
                kind: Element::Text,
            },
            set(element, Attribute::Y(px(element * HEIGHT))),
            set(element, Attribute::FontSize(px(SIZE))),
            set(element, ink(look::TEXT)),
            into_root(element),
        ])?;
    }
    Ok(())
}

/// The time from a change to the frame that shows it.
pub fn change<const BUF: usize>(w: &mut Surface<'_, BUF>, ops: &[Op<'_>]) -> Got<u64> {
    let heard = w.listens()?;
    let from = now_us();
    let number = w.sends_once(ops)?;
    w.hears_on(
        heard,
        "a change",
        |t| matches!(t, Told::Shown(n) if n >= number),
    )?;
    Ok(now_us() - from)
}

/// The servers say what they did since they were asked last.
fn asks(picture: &mut Picture<'_, ROOM>) -> Got<()> {
    sleep_ms(QUIET_MS);
    picture.keyboard.press(ASKS)?;
    sleep_ms(QUIET_MS);
    Ok(())
}

fn series(
    p: &Process<'_, '_>,
    picture: &mut Picture<'_, ROOM>,
    what: &str,
    mut one: impl FnMut(&mut Picture<'_, ROOM>, usize) -> Got<u64>,
) {
    say!(p, "next: {what}");
    expected(asks(picture));
    let mut took = [0; TIMES];
    for (n, took) in took.iter_mut().enumerate() {
        *took = expected(one(picture, n));
        sleep_ms(REST_MS + 7 * n as u64);
    }
    expected(asks(picture));
    took.sort_unstable();
    let [median, worst] = [took[TIMES / 2], took[TIMES - 1]];
    let all: u64 = took.iter().sum();
    say!(
        p,
        "time: {what}: {median} us, {worst} us at the most, {all} us in all"
    );
}

/// The three series of a window that scrolls.
fn scrolls(
    p: &Process<'_, '_>,
    picture: &mut Picture<'_, ROOM>,
    [line, page, lines]: [&str; 3],
    w: &mut Surface<'_, PAGE_ROOM>,
    pad: &mut Pad,
) {
    series(p, picture, line, |_, _| {
        pad.scrolls(1, |ops| change(w, ops))
    });
    series(p, picture, page, |_, _| {
        pad.scrolls(PAGE, |ops| change(w, ops))
    });
    series(p, picture, lines, |_, _| {
        (0..IN_A_ROW).try_fold(0, |sum, _| Ok(sum + pad.scrolls(1, |ops| change(w, ops))?))
    });
}

/// A window that is moved, one that is raised by a click, and the pointer. The
/// two windows lie over the full one.
fn windows(p: &Process<'_, '_>, picture: &mut Picture<'_, ROOM>) {
    let below = Op::Insert {
        element: BY_GROUP,
        into: ROOT,
        before: Some(FRAMES[0]),
    };
    expected(change(&mut picture.root, &[below]));
    let [first, _] = FRAMES;
    series(p, picture, "a window that is moved", |picture, n| {
        let ([x, y, w, h], n) = (look::WINDOWS[0], n as u32 + 1);
        let at = [x - n * STEP.0, y + n * STEP.1, w, h];
        change(&mut picture.root, &stands(first, at))
    });
    let mut ops = vec![];
    for (frame, at) in FRAMES.into_iter().zip(OVERLAP) {
        ops.extend(stands(frame, at));
    }
    expected(change(&mut picture.root, &ops));
    // The first window has the focus.
    let mut heard = None;
    series(p, picture, "a click that raises a window", |picture, n| {
        let raised = 1 - n % 2;
        picture.keyboard.points(FREE_IN[raised])?;
        sleep_ms(REST_MS);
        let numbers = [picture.a.number, picture.b.number];
        let (l, shown) = (
            picture.screen.listens_after(heard)?,
            picture.root.listens()?,
        );
        let from = now_us();
        picture.keyboard.button(true)?;
        let (clicked, position) = picture.screen.hears_click(l)?;
        heard = Some(position);
        assert_eq!(clicked, numbers[raised], "another window was clicked");
        assert!(picture.screen.tries_focus(clicked)?, "no focus");
        let frame = FRAMES[raised];
        let number = picture
            .root
            .sends_once(&[into_root(frame), into_root(frame + 1)])?;
        picture.root.hears_on(
            shown,
            "the raised window",
            |t| matches!(t, Told::Shown(n) if n >= number),
        )?;
        let took = now_us() - from;
        picture.keyboard.button(false)?;
        Ok(took)
    });
    // Nobody says when that is on the screen but Display SVG's test build. This
    // is how long the driver's call takes.
    series(p, picture, "the pointer's movement", |picture, n| {
        let ((x, y), n) = (FREE_IN[0], n as u32 + 1);
        let from = now_us();
        picture.keyboard.points((x - 9 * n, y - 4 * n))?;
        Ok(now_us() - from)
    });
}

/// A window with its frame stands there.
fn stands(frame: u32, at: Rect) -> Vec<Op<'static>> {
    let [x, y, w, h] = at;
    let edge = look::EDGE;
    let around = [x - edge, y - edge, w + 2 * edge, h + 2 * edge];
    let mut ops = place(frame, around).to_vec();
    ops.extend(place(frame + 1, at));
    ops
}

/// A hundred places of the pointer, each on the screen before the next, and what
/// that takes: nothing tells a client of a pointer that moved, so it is in what the
/// servers say after it.
fn places(p: &Process<'_, '_>, picture: &mut Picture<'_, ROOM>) {
    say!(p, "next: {PLACES} places of the pointer");
    let (width, height) = picture.screen.size;
    // The first one brings the arrow, in a frame of its own if the display has no
    // layer for it.
    expected(picture.keyboard.points((0, 0)));
    expected(asks(picture));
    for n in 1..=PLACES {
        let place = (n * (width - 1) / PLACES, n * (height - 1) / PLACES);
        expected(picture.keyboard.points(place));
        sleep_ms(PLACE_MS);
    }
    expected(asks(picture));
    say!(
        p,
        "time: {PLACES} places of the pointer: what the servers say"
    );
}

#[inline(never)]
pub fn times(p: &mut Process<'_, '_>) -> u64 {
    let first = |_: &Process<'_, '_>, w: &mut Surface<'_, ROOM>| w.draws(&window(0)).map(|_| ());
    let mut picture = expected(Picture::<ROOM>::make(p, first));
    let made = picture.screen.make(p, 3, Kind::WINDOW, TERMINAL);
    let mut w: Surface<'_, PAGE_ROOM> = expected(made);
    let mut pad = expected(Pad::new(Way::Texts, &mut w));
    let number = w.number;
    expected(picture.shows(|ops| shows(ops, FREE, number, TERMINAL)));
    expected(picture.opens());
    p.ready();

    // Before the series, so that the servers' answers behind it are theirs
    // (`xtask/src/letters.rs`).
    places(p, &mut picture);
    let last = ROWS;
    series(p, &mut picture, "a letter in a full row", |_, n| {
        let text = row_of(99, LETTERS - TIMES + n);
        change(
            &mut w,
            &[Op::Text {
                element: last,
                text: &text,
            }],
        )
    });
    series(p, &mut picture, "a row of text", |_, n| {
        let text = row_of(n, LETTERS);
        change(
            &mut w,
            &[Op::Text {
                element: last,
                text: &text,
            }],
        )
    });
    let names = [
        "a new line, by its texts",
        "a page of output, by its texts",
        "ten lines without a rest, by their texts",
    ];
    scrolls(p, &mut picture, names, &mut w, &mut pad);

    let made = picture.screen.make(p, 4, Kind::WINDOW, TERMINAL);
    let mut w: Surface<'_, PAGE_ROOM> = expected(made);
    let mut pad = expected(Pad::new(Way::Group, &mut w));
    // It takes the other's place.
    let mut ops = vec![];
    shows(&mut ops, BY_GROUP, w.number, TERMINAL);
    ops.push(Op::Remove { element: FREE });
    expected(change(&mut picture.root, &ops));
    let names = [
        "a new line, by its group",
        "a page of output, by its group",
        "ten lines without a rest, by their group",
    ];
    scrolls(p, &mut picture, names, &mut w, &mut pad);
    windows(p, &mut picture);

    series(p, &mut picture, "the whole screen", |picture, n| {
        // The root's ground lies under all of it.
        change(&mut picture.root, &[set(1, ink([n as u8, 40, 90]))])
    });
    series(p, &mut picture, "the attention key", |picture, _| {
        let took = picture.attention()?;
        picture.leaves()?;
        Ok(took)
    });

    let mut floods = Floods::make(p, &mut picture);
    let mut ops = vec![];
    floods.shows(&mut ops);
    expected(picture.root.draws(&ops));
    floods.start(p);
    let before = done();
    series(
        p,
        &mut picture,
        "the attention key among floods",
        |picture, _| {
            let took = picture.attention()?;
            picture.leaves()?;
            Ok(took)
        },
    );
    let after = done();
    let [pictures, batches, texts] = [0, 1, 2].map(|i| after[i] - before[i]);
    say!(
        p,
        "the floods drew {pictures} pictures, had {batches} batches checked and {texts} texts measured"
    );
    say!(p, "all is measured");
    stay()
}
