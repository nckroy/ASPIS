// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The document of the whole screen: the bar, the windows' frames and titles,
//! the hollow rectangle, dm's three windows at the bottom, and the pad for
//! passphrases. What is inside of a window is a surface of its own.
//!
//! **No program's word is ever in the bar.** A title is a program's words behind
//! dm's own name for the window, and is cut before the mode letters.

use alloc::{format, string::String, vec::Vec};

use aspis_pad::pad::Pad;
use aspis_svg::{Handle, ROOT};
use zeroize::Zeroizing;

use crate::{
    look::{
        ALARM_WIDE, BAR, BELL, BELL_INK, BELL_SHAPE, BOTTOM, BOX_HIGH, BOX_TOP, BOX_WIDE, BOXES,
        HOLLOW, IN_BOX, INK, INSIDE_BOTTOM, INSIDE_LEFT, INSIDE_RIGHT, INSIDE_TOP, LETTERS,
        LINE_BOX, MARK_ABOVE, MARK_HIGH, NAME_LEFT, NAME_STAND, OF_ALARM, OF_BAR, OF_LINE,
        OF_OUTPUT, PAD_HIGH, PAD_LOW_BY, PAD_WIDE, Pair, SECOND_BELL, SIGN, SIGN_SHAPE, TEXT_TOP,
        TITLE_HIGH, TITLE_INK, TITLE_LEFT, TITLE_TOP, alarm_left,
    },
    paint::{cut, letters},
    scene::Scene,
    windows::{Area, Window},
};

// The numbers of the elements.
const OF_BAR_FROM: Handle = 1;
const HOLLOW_FROM: Handle = 20;
const ENTRY_FROM: Handle = 40;
const ALARM_FROM: Handle = 50;
const OUTPUT_FROM: Handle = 70;
const LINE_FROM: Handle = 100;
const WINDOWS_FROM: Handle = 1_024;
/// Each window has so many.
const OF_WINDOW: Handle = 16;
/// Windows are numbered on and on, and never so many are there.
const NUMBERED: u32 = 1 << 20;

fn cells(pixels: i32) -> usize {
    usize::try_from(pixels / LETTERS.width).unwrap_or(0)
}

/// How wide a text is that [`cut`] made: one cell for each code point.
fn wide(text: &str) -> i32 {
    i32::try_from(text.chars().count()).unwrap_or(0) * LETTERS.width
}

/// What the bar says beside the version.
#[derive(Clone, Copy, Default)]
pub struct Bar<'a> {
    /// The realm and the node.
    pub place: &'a str,
    /// That the pad below is no program's, while there is one.
    pub real: &'a str,
    /// The person and the time.
    pub right: &'a str,
    /// Which windows are hidden, by dm's own names for them.
    pub hidden: &'a str,
}

/// The bar at the top.
pub fn bar(scene: &mut Scene, screen: i32, bar: &Bar<'_>) {
    let at = Area::new(0, 0, screen, BAR);
    scene.rect(OF_BAR_FROM, ROOT, at, OF_BAR.pale);
    scene.frame(OF_BAR_FROM + 1, ROOT, at, OF_BAR.dark);
    let right = cut(bar.right, cells(screen / 3));
    let from = screen - NAME_LEFT - wide(&right);
    let version = aspis_version::NAME;
    let real = match bar.real {
        "" => String::from(version),
        real => format!("{version}   {real}"),
    };
    // Whoever is about to type a passphrase reads that in full, so the middle
    // gives way.
    let beside = screen - 2 * (NAME_LEFT + wide(&real) + 2 * LETTERS.width);
    let place = cut(bar.place, cells((screen / 3).min(beside)));
    let middle = (screen - wide(&place)) / 2;
    let left = if bar.hidden.is_empty() {
        real.into()
    } else {
        let room = cells(middle - NAME_LEFT - 2 * LETTERS.width);
        cut(&format!("{version}   Hidden: {}", bar.hidden), room)
    };
    let texts = [(NAME_LEFT, left), (middle, place), (from, right)];
    for ((x, text), number) in texts.iter().zip(OF_BAR_FROM + 5..) {
        scene.letters(number, ROOT, (*x, NAME_STAND), INK, text);
    }
}

/// The part of a window that has its own surface.
pub fn inside(area: &Area) -> Area {
    Area::new(
        INSIDE_LEFT,
        INSIDE_TOP,
        (area.wide - INSIDE_LEFT - INSIDE_RIGHT).max(1),
        (area.high - INSIDE_TOP - INSIDE_BOTTOM).max(1),
    )
}

/// What a window's frame says.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    pub title: &'a str,
    /// Whether it takes typing, `I`, or is only read, `R`.
    pub input: bool,
    /// `H`.
    pub held: bool,
    /// What is in it, once that is there.
    pub surface: Option<u64>,
    /// There are pixels for it. Else [`NO_ROOM`] stands in it.
    pub has_room: bool,
}

/// What stands in a window for which no pixels are left
/// ([`PIXELS`](crate::limits::PIXELS)). Each row fits into the narrowest window.
pub const NO_ROOM: [&str; 2] = ["No room for its text.", "Click here to show it."];

/// A window with its frame, all of which moves together.
pub fn window(scene: &mut Scene, window: &Window, frame: &Frame<'_>) {
    let first = WINDOWS_FROM + window.number % NUMBERED * OF_WINDOW;
    let (area, Pair { pale, dark }) = (window.area, window.pair);
    let (wide, high) = (area.wide, area.high);
    scene.group(first, ROOT, area.x, area.y);
    let mut rect = |nth, at, fill| scene.rect(first + nth, first, at, fill);
    rect(1, Area::new(0, 0, wide, high), pale);
    // There is none above.
    rect(2, Area::new(0, TITLE_TOP, 1, high - TITLE_TOP), dark);
    rect(3, Area::new(wide - 1, TITLE_TOP, 1, high - TITLE_TOP), dark);
    rect(4, Area::new(0, high - 1, wide, 1), dark);
    let title = Area::new(TITLE_LEFT, TITLE_TOP, wide - 2 * TITLE_LEFT, TITLE_HIGH);
    rect(5, title, dark);
    let places = BOXES.map(|from_right| wide - from_right);
    for (x, nth) in places.into_iter().zip(6..) {
        rect(nth, Area::new(x, BOX_TOP, BOX_WIDE, BOX_HIGH), pale);
    }
    let [mode, hold, _] = places;
    let room = cells(mode - NAME_LEFT - LETTERS.width);
    let name = cut(frame.title, room);
    scene.letters(first + 9, first, (NAME_LEFT, NAME_STAND), TITLE_INK, &name);
    let letter = if frame.input { "I" } else { "R" };
    let held = if frame.held { "H" } else { "" };
    scene.letters(first + 10, first, (mode + IN_BOX, NAME_STAND), INK, letter);
    scene.letters(first + 11, first, (hold + IN_BOX, NAME_STAND), INK, held);
    if let Some(surface) = frame.surface {
        scene.surface(first + 12, first, inside(&area), surface);
    }
    if !frame.has_room {
        for (nth, text) in (0..).zip(NO_ROOM) {
            let stand = TEXT_TOP + LETTERS.line * (nth + 1);
            let number = first + 14 + nth as Handle;
            scene.letters(number, first, (NAME_LEFT, stand), INK, text);
        }
    }
    // Over the surface, so no program can hide it, or draw one of its own there.
    let at = (wide - INSIDE_RIGHT - SIGN, high - INSIDE_BOTTOM - SIGN);
    scene.path(first + 13, first, at, &SIGN_SHAPE, dark);
}

/// The rectangle that follows while a window is moved or sized: a line of one
/// white pixel, and one of a black one inside of it.
pub fn hollow(scene: &mut Scene, area: Area) {
    let within = Area::new(area.x + 1, area.y + 1, area.wide - 2, area.high - 2);
    let [outer, inner] = HOLLOW;
    scene.frame(HOLLOW_FROM, ROOT, area, outer);
    scene.frame(HOLLOW_FROM + 4, ROOT, within, inner);
}

/// The room at the bottom for dm's line, the alarm and the output.
pub fn bottom(screen: (i32, i32)) -> [Area; 3] {
    let (wide, high) = screen;
    let (y, alarm) = (high - BOTTOM, alarm_left(wide));
    let output = alarm + ALARM_WIDE;
    [
        Area::new(0, y, alarm + 1, BOTTOM),
        Area::new(alarm, y, ALARM_WIDE + 1, BOTTOM),
        Area::new(output, y, (wide - output).max(1), BOTTOM),
    ]
}

/// The columns of dm's line, and those of its output.
pub fn bottom_columns(screen: (i32, i32)) -> (usize, usize) {
    let [line, _, output] = bottom(screen);
    let boxed = LINE_BOX.0 + LETTERS.width;
    (
        cells(line.wide - NAME_LEFT - boxed).max(1),
        cells(output.wide - 2 * NAME_LEFT).max(1),
    )
}

fn boxed(scene: &mut Scene, first: Handle, at: Area, pair: Pair) {
    scene.rect(first, ROOT, at, pair.pale);
    scene.frame(first + 1, ROOT, at, pair.dark);
}

/// dm's line, and where its cursor is.
pub fn line(scene: &mut Scene, screen: (i32, i32), pad: Option<&Pad>) -> Option<Area> {
    let [at, ..] = bottom(screen);
    boxed(scene, LINE_FROM, at, OF_LINE);
    let (right, down, wide, high, thick) = LINE_BOX;
    let field = Area::new(at.right() - right, at.y + down, wide, high);
    for nth in 0..thick {
        let area = Area::new(
            field.x + nth,
            field.y + nth,
            field.wide - 2 * nth,
            field.high - 2 * nth,
        );
        let first = LINE_FROM + 5 + 4 * nth as Handle;
        scene.frame(first, ROOT, area, OF_LINE.dark);
    }
    let letter = (field.x + (wide - LETTERS.width) / 2, at.y + NAME_STAND);
    scene.letters(LINE_FROM + 20, ROOT, letter, INK, "I");
    let picture = pad?.picture().ok()?;
    let (x, y) = (NAME_LEFT, at.y + NAME_STAND - LETTERS.stand);
    if let Some(row) = picture.input_row(0) {
        let marked = row.marked();
        let cell = |columns: usize| i32::try_from(columns).unwrap_or(0) * LETTERS.width;
        let ground = Area::new(
            x + cell(marked.start),
            y - MARK_ABOVE,
            cell(marked.len()),
            MARK_HIGH,
        );
        scene.rect(LINE_FROM + 21, ROOT, ground, OF_LINE.dark);
        letters(scene, (LINE_FROM + 22, ROOT), (x, y), INK, &row);
    }
    picture.cursor().map(|cursor| {
        let cell = |columns: usize| i32::try_from(columns).unwrap_or(0) * LETTERS.width;
        let high = crate::look::CURSOR_HIGH;
        Area::new(x + cell(cursor.column), y, cell(cursor.columns), high)
    })
}

/// The alarm's window, with its two bells while it is lit.
pub fn alarm(scene: &mut Scene, screen: (i32, i32), is_lit: bool) {
    let [_, at, _] = bottom(screen);
    boxed(scene, ALARM_FROM, at, OF_ALARM);
    if is_lit {
        let (x, y) = (at.x + BELL.0, at.y + BELL.1);
        for (x, number) in [x, x + SECOND_BELL].into_iter().zip(ALARM_FROM + 5..) {
            scene.path(number, ROOT, (x, y), &BELL_SHAPE, BELL_INK);
        }
    }
}

/// What dm says. With more than one row the window is higher, and lies over
/// what is above it.
pub fn output(scene: &mut Scene, screen: (i32, i32), rows: &[Zeroizing<String>]) {
    let [_, _, mut at] = bottom(screen);
    let more = i32::try_from(rows.len().saturating_sub(1)).unwrap_or(0) * LETTERS.line;
    (at.y, at.high) = (at.y - more, at.high + more);
    boxed(scene, OUTPUT_FROM, at, OF_OUTPUT);
    for (row, nth) in rows.iter().zip(0..) {
        let place = (at.x + NAME_LEFT, at.y + NAME_STAND + nth * LETTERS.line);
        let number = OUTPUT_FROM + 5 + nth as Handle;
        scene.letters(number, ROOT, place, INK, row);
    }
}

/// Where the pad for passphrases is: in the middle of the screen, and never above
/// the bar's lower edge. Without room for all of it, it is the one without a logo.
pub fn entry_area(screen: (i32, i32)) -> Area {
    let room = screen.1 - BAR;
    let high = match room >= PAD_HIGH {
        true => PAD_HIGH,
        false => PAD_HIGH - PAD_LOW_BY,
    };
    let (wide, high) = (PAD_WIDE.min(screen.0).max(1), high.min(room).max(1));
    let y = ((screen.1 - high) / 2).max(BAR);
    Area::new((screen.0 - wide) / 2, y, wide, high)
}

pub fn entry(scene: &mut Scene, screen: (i32, i32), surface: u64) {
    scene.surface(ENTRY_FROM, ROOT, entry_area(screen), surface);
}

/// Names after each other, with commas.
pub(crate) fn list(names: &[String]) -> String {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    names.join(", ")
}
