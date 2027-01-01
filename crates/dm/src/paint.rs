// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a pad's own surface shows: its text, what is marked, and its input line.
//! Its frame and its title are the root document's ([`root`](crate::root)).
//!
//! Only the rows in the window are there. Each keeps its number while it is
//! there, and all of them lie in one group. So a line of output is a new row
//! and a move, and not a page.
//!
//! **dm's own lines are white on the window's dark color** ([`taste::look`]),
//! which no program can ask for.

use alloc::{format, string::String};

use aspis_pad::{
    NoMemory,
    cluster::clusters,
    pad::Pad,
    picture::{Area as Part, Form, Piece, Row},
    shown::Shown,
    taste::{self, Look},
};
use aspis_raster::Color;
use aspis_svg::{Handle, ROOT};
use zeroize::Zeroizing;

use crate::{
    look::{INK, INSIDE_BOTTOM, INSIDE_LEFT, Pair, Sizes, TEXT_LEFT, TITLE_INK},
    scene::Scene,
    windows::Area,
};

/// The numbers of a pad's elements.
const GROUND: Handle = 1;
const RULE: Handle = 2;
const ROWS: Handle = 3;
/// Each row has so many numbers: its ground, what is marked, and its pieces.
const OF_ROW: Handle = 128;
/// How many rows have numbers. Far more than are ever seen at once.
const NUMBERED: i64 = 4_096;
const INPUT: Handle = OF_ROW * (NUMBERED as Handle + 1);

/// The first cell, from the surface's corner.
const LEFT: i32 = TEXT_LEFT - INSIDE_LEFT;
const fn top(sizes: &Sizes) -> i32 {
    sizes.text_top - sizes.inside_top
}

/// A number of cells, or of rows, in pixels.
fn wide(sizes: &Sizes, columns: usize) -> i32 {
    i32::try_from(columns).unwrap_or(0) * sizes.letters.width
}

fn high(sizes: &Sizes, rows: usize) -> i32 {
    i32::try_from(rows).unwrap_or(0) * sizes.letters.line
}

/// The line above the input, which has so many rows.
fn rule(sizes: &Sizes, size: (i32, i32), rows: usize) -> i32 {
    size.1 + INSIDE_BOTTOM - sizes.input_high - high(sizes, rows.saturating_sub(1))
}

/// The top of the input's first cell.
fn input_top(sizes: &Sizes, size: (i32, i32), rows: usize) -> i32 {
    rule(sizes, size, rows) + sizes.input_stand - sizes.letters.stand
}

/// The words of a piece, in memory that is taken once.
fn words<'a>(
    pieces: impl Iterator<Item = Piece<'a>> + Clone,
) -> Result<aspis_pad::wiped::Wiped, NoMemory> {
    let letters = pieces.flat_map(|piece| {
        let (run, one) = match piece.form {
            Form::Run(letters) => (Some(letters), None),
            Form::One(text) => (None, Some(text.chars())),
        };
        run.into_iter().flatten().chain(one.into_iter().flatten())
    });
    let mut text = String::new();
    text.try_reserve_exact(letters.clone().map(char::len_utf8).sum())?;
    text.extend(letters);
    Ok(text.into())
}

fn is_blank(piece: &Piece<'_>) -> bool {
    match &piece.form {
        Form::Run(letters) => letters.clone().all(|c| c == ' '),
        Form::One(_) => false,
    }
}

/// Puts a row's letters into `scene`, with the numbers from `first` on. `x` and
/// `y` are the corner of its first cell. Runs that look alike and follow each
/// other are one text.
pub(crate) fn letters(
    scene: &mut Scene,
    sizes: &Sizes,
    (first, into): (Handle, Handle),
    (x, y): (i32, i32),
    color: Color,
    row: &Row<'_>,
) {
    let is_run = |p: &Piece<'_>| matches!(p.form, Form::Run(_));
    let mut pieces = row.pieces();
    let mut number = first;
    while let Some(begin) = {
        let mut rest = pieces.clone();
        let next = rest.next();
        next.map(|p| (p, rest))
    } {
        let (piece, mut rest) = begin;
        let bold = taste::is_bold(piece.kind);
        let mut count = 1;
        let mut end = piece.column + piece.columns;
        if is_run(&piece) {
            let mut look = rest.clone();
            while let Some(more) = look.next()
                && is_run(&more)
                && taste::is_bold(more.kind) == bold
                && more.column == end
            {
                end += more.columns;
                count += 1;
                rest = look.clone();
            }
        }
        if count > 1 || !is_blank(&piece) {
            let at = (x + wide(sizes, piece.column), y + sizes.letters.stand);
            match words(pieces.clone().take(count)) {
                Ok(text) => scene.text(number, into, at, (color, bold), text),
                Err(NoMemory) => scene.lack(),
            }
        }
        number += 1;
        pieces = rest;
    }
}

/// One row with its ground. `y` is the top of its cells.
fn row(
    scene: &mut Scene,
    sizes: &Sizes,
    (first, into): (Handle, Handle),
    (x, y, right): (i32, i32, i32),
    pair: Pair,
    row: &Row<'_>,
) {
    let marked = row.marked();
    // What is marked in a line of dm's own is to be seen too.
    let is_dms = taste::look(row.who()) == Look::Title && marked.is_empty();
    let color = if is_dms {
        scene.rect(first, into, sizes.ground((0, y), right), pair.dark);
        TITLE_INK
    } else {
        INK
    };
    let marks = sizes.ground(
        (x + wide(sizes, marked.start), y),
        wide(sizes, marked.len()),
    );
    scene.rect(first + 1, into, marks, pair.dark);
    match row.gone() {
        Some(lines) => {
            let says = format!("{lines} lines before this one are gone.");
            scene.letters(first + 2, into, (x, y + sizes.letters.stand), color, &says);
        }
        None => letters(scene, sizes, (first + 2, into), (x, y), color, row),
    }
}

/// All that a pad's surface of this size shows, and where its cursor is.
pub fn pad(
    pad: &Pad,
    shown: &mut Shown,
    sizes: &Sizes,
    size: (i32, i32),
    pair: Pair,
) -> Result<(Scene, Option<Area>), NoMemory> {
    let picture = pad.picture()?;
    let change = shown.tell(&picture)?;
    let mut scene = Scene::of(&sizes.letters);
    scene.rect(GROUND, ROOT, Area::new(0, 0, size.0, size.1), pair.pale);
    let place = |number: i64| i32::try_from(number).unwrap_or(0) * sizes.letters.line;
    scene.group(ROWS, ROOT, 0, top(sizes) - place(change.top));
    for nth in picture.window() {
        let Some(this) = picture.row(nth) else {
            continue;
        };
        let number = change.number + nth as i64;
        let first = OF_ROW * (1 + number.rem_euclid(NUMBERED) as Handle);
        let at = (LEFT, place(number), size.0);
        row(&mut scene, sizes, (first, ROWS), at, pair, &this);
    }
    let count = picture.input_height();
    if count > 0 {
        let line = Area::new(0, rule(sizes, size, count), size.0, 1);
        scene.rect(RULE, ROOT, line, pair.dark);
        let top = input_top(sizes, size, count);
        for nth in 0..count {
            if let Some(this) = picture.input_row(nth) {
                let first = INPUT + OF_ROW * nth as Handle;
                let at = (LEFT, top + high(sizes, nth), size.0);
                row(&mut scene, sizes, (first, ROOT), at, pair, &this);
            }
        }
    }
    let cursor = picture.cursor().map(|cell| {
        let top = match cell.area {
            Part::Transcript => top(sizes),
            Part::Input => input_top(sizes, size, count),
        };
        let at = (LEFT + wide(sizes, cell.column), top + high(sizes, cell.row));
        sizes.cursor(at, cell.columns)
    });
    Ok((scene, cursor))
}

/// Where the input line is in a pad's surface, with the line above it.
pub fn input(sizes: &Sizes, size: (i32, i32), rows: usize) -> Area {
    let top = rule(sizes, size, rows).max(0);
    Area::new(0, top, size.0, size.1 - top)
}

/// The cell at a place of a pad's surface, or the nearest one.
pub fn cell(
    pad: &Pad,
    sizes: &Sizes,
    size: (i32, i32),
    (x, y): (i32, i32),
) -> (Part, usize, usize) {
    let count = pad.picture().map_or(0, |p| p.input_height());
    let nth = |y: i32, line: i32| usize::try_from(y / line).unwrap_or(0);
    let column = nth((x - LEFT).max(0), sizes.letters.width);
    if count > 0 && y >= rule(sizes, size, count) {
        let row = nth(
            (y - input_top(sizes, size, count)).max(0),
            sizes.letters.line,
        );
        return (Part::Input, row.min(count - 1), column);
    }
    (
        Part::Transcript,
        nth((y - top(sizes)).max(0), sizes.letters.line),
        column,
    )
}

/// As much of a text as fits into so many cells, with a mark if that isn't all.
/// Each code point counts as one cell at least, since the letters that stand
/// alone in a text have that.
pub(crate) fn cut(text: &str, columns: usize) -> Zeroizing<String> {
    // It never grows, so nothing stays behind.
    let mut cut = Zeroizing::new(String::with_capacity(text.len() + '…'.len_utf8()));
    let cells = |c: &aspis_pad::cluster::Cluster<'_>| c.columns.max(c.text.chars().count());
    let all: usize = clusters(text, 0).map(|c| cells(&c)).sum();
    if all <= columns {
        cut.push_str(text);
        return cut;
    }
    let mut taken = 1;
    for c in clusters(text, 0) {
        taken += cells(&c);
        if taken > columns {
            break;
        }
        cut.push_str(c.text);
    }
    if columns > 0 {
        cut.push('…');
    }
    cut
}
