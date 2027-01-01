// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The text of the console's surface: the kernel's log, as the kernel drew it.
//!
//! [`ConsoleText`] is beside the [`Desk`], on the thread that takes keys. It
//! reads the log ring's records through whatever the program hands it, keeps
//! the rows of letters, and changes the surface's document by batches as any
//! client does.
//!
//! - **The first text is the kernel's own** ([`ConsoleText::begin`]): what was
//!   on the screen when the kernel stopped to draw, laid out by
//!   [`klog::screen::replay`]. The picture is then the kernel's from its first
//!   text row down, pixel for pixel. The kernel's title and logo aren't there.
//! - **What follows keeps the same rule:** no server's record, and none below
//!   the console's level.
//! - **However many records come, one turn sends one batch at most,** and it has
//!   only the rows that are different. The next waits for its answer.
//! - **No text is too much to draw.** If the rows together were more work than a
//!   document may be ([`WORK`]), which only a screen far larger than today's
//!   has room for, the oldest are left empty until those below have less.
//! - **A new size begins with empty rows,** and the ring is read again from its
//!   oldest record. Nothing is sent before all of it is read, so nobody sees
//!   the old text run by.

use alloc::{string::String, vec::Vec};

use aspis_raster::{Color, Num, PixelRect};
use aspis_svg::{
    Ask, Attribute, FontFamily, Generic, Handle, Ink, Kind, Letters, Op, ROOT, Style, WhiteSpace,
    limits::{TEXT_OF_ONE, WORK},
    work::{plain, text},
};
use idl_rt::wire::is_noncharacter;
use klog::{
    Level, USER_TAG,
    screen::{Item, Layout, MAX_RECORDS, OnScreen, Put, replay},
};

use crate::{
    Desk, Refusal, Size, batch,
    limits::{BATCH, CONSOLE_RECORDS},
    look,
};

/// The ground's element. The rows' are those after it.
const GROUND: Handle = 1;
const FIRST_ROW: Handle = 2;
/// Most letters of a row: a text of so many fits an element, whatever they are.
const COLUMNS: u32 = (TEXT_OF_ONE / char::MAX_LEN_UTF8) as u32;
/// Most rows, as the kernel has it. The largest side has 256 of the lowest.
const ROWS: u32 = 512;

/// A letter's cell, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub width: u32,
    pub height: u32,
    /// How far the line that letters stand on is below the cell's top.
    pub baseline: u32,
}

impl Cell {
    /// The cell of the console's letters whose height is nearest to this.
    pub fn of(letters: &impl Letters, height: u32) -> Self {
        let ask = Ask::generic(Generic::Console, whole(height), Style::INITIAL.font_weight);
        let face = letters.face(&ask);
        let line = letters.line(face);
        let pixels = |length: Num| length.raw().unsigned_abs() / Num::ONE.raw().unsigned_abs();
        Self {
            width: pixels(letters.letter(face, ' ').advance).max(1),
            height: (pixels(line.ascent) + pixels(line.descent)).max(1),
            baseline: pixels(line.ascent),
        }
    }

    /// The part of the screen from this row of cells down, which is the
    /// console's surface before a window manager gives it another size: with
    /// the kernel's first text row, that is where the kernel's text was.
    pub fn below(&self, screen: Size, first_row: u32) -> Size {
        let above = first_row.saturating_mul(self.height);
        Size {
            width: screen.width.max(1),
            height: screen.height.saturating_sub(above).max(1),
        }
    }
}

/// How high the kernel's console has its cells on a screen of this width (ADR
/// 0034, rule 4), which is the firmware's framebuffer. For a run of the server that
/// isn't the first: the kernel drew nothing any more when that began, so no claim
/// says it.
pub const fn cell_height(width: u32) -> u32 {
    match width {
        0..1280 => 16,
        1280..2560 => 24,
        _ => 32,
    }
}

/// When [`ConsoleText::turn`] wants to be called next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// At this time at the latest. Now, if more records wait.
    At(u64),
    /// Once the ring has a new record, or the studio has said something.
    Woken,
}

/// What is on a row. All of a row is one record's, so it has one color.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    letters: Vec<char>,
    color: Color,
}

impl Row {
    const EMPTY: Self = Self {
        letters: Vec::new(),
        color: look::CONSOLE_TEXT,
    };
}

/// What the document has.
#[derive(Debug, Default)]
struct There {
    ground: Option<Size>,
    rows: Vec<Row>,
}

/// A batch without an answer, and what the document has if it is kept.
#[derive(Debug)]
struct Asked {
    number: u64,
    ground: Option<Size>,
    /// How many rows there are then, and those that are different.
    count: usize,
    rows: Vec<(usize, Row)>,
}

/// The console's text (module docs).
#[derive(Debug)]
pub struct ConsoleText {
    surface: u64,
    cell: Cell,
    level: Level,
    /// The size that the rows are for. None before the first.
    size: Option<Size>,
    layout: Layout,
    /// Where the ring's next record is.
    position: u64,
    /// How many records may still be read before the rows of a new size are
    /// shown, though there are more. 0 once the ring's head was reached.
    behind: usize,
    rows: Vec<Row>,
    /// A row may differ from what the document has.
    dirty: bool,
    there: There,
    asked: Option<Asked>,
    refused: u64,
}

impl ConsoleText {
    /// For the surface that [`Desk::make_console`] made. It shows the kernel's
    /// records from `level` on.
    pub fn new(surface: u64, cell: Cell, level: Level) -> Self {
        Self {
            surface,
            cell,
            level,
            size: None,
            layout: Layout::default(),
            position: 0,
            behind: 0,
            rows: Vec::new(),
            dirty: false,
            there: There::default(),
            asked: None,
            refused: 0,
        }
    }

    /// Takes over what the kernel had on the screen, as the display's claim
    /// says it. It reads all records from there to the ring's head in one go, so
    /// it is for the start, when nobody types yet. If the surface hasn't the
    /// kernel's rows and columns, it does nothing, and the first
    /// [`ConsoleText::turn`] begins with the ring's oldest record.
    ///
    /// `next(p)` is as [`replay`] has it: the record at `p`, or the oldest one
    /// if the ring has dropped that, and none at the head.
    pub fn begin<G: AsRef<str>, T: AsRef<str>>(
        &mut self,
        size: Size,
        kernels: &OnScreen,
        mut next: impl FnMut(u64) -> Option<Item<G, T>>,
    ) {
        let on_screen = OnScreen {
            rows: kernels.rows.saturating_sub(kernels.first_row),
            first_row: 0,
            ..*kernels
        };
        if self.grid(size) != (on_screen.columns, on_screen.rows) {
            return;
        }
        self.anew(size);
        let color = core::cell::Cell::new(look::CONSOLE_TEXT);
        let rows = &mut self.rows;
        let end = replay(
            &on_screen,
            self.level,
            |position| {
                let item = next(position)?;
                color.set(look::console(item.level));
                Some(item)
            },
            |put, letter| draw(rows, put, letter, color.get()),
        );
        self.position = end.position;
        self.layout = end.layout;
        self.behind = 0;
    }

    /// Reads what is new in the ring, [`CONSOLE_RECORDS`] records at most, and
    /// sends the rows that are different. The program calls it once it is woken
    /// ([`Next`]). `now` is the desk's time.
    pub fn turn<W: Copy + Eq, G: AsRef<str>, T: AsRef<str>>(
        &mut self,
        now: u64,
        desk: &mut Desk<W>,
        mut next: impl FnMut(u64) -> Option<Item<G, T>>,
    ) -> Next {
        // It is there as long as the server runs.
        let Ok(described) = desk.describe(self.surface) else {
            return Next::Woken;
        };
        if self.size != Some(described.size) {
            self.anew(described.size);
        }
        let mut more = true;
        for _ in 0..CONSOLE_RECORDS {
            let item = next(self.position);
            let Some(item) = item.filter(|i| i.position > self.position) else {
                self.behind = 0;
                more = false;
                break;
            };
            self.position = item.position;
            self.behind = self.behind.saturating_sub(1);
            self.record(&item);
        }
        let wait = self.send(now, desk);
        if more { Next::At(now) } else { wait }
    }

    /// How many batches were refused. None should be: the console's text stays
    /// within every limit. The program says it in the log, once.
    pub const fn refused(&self) -> u64 {
        self.refused
    }

    /// Columns and rows of a surface.
    fn grid(&self, size: Size) -> (u32, u32) {
        let count = |side: u32, cell: u32, most| (side / cell.max(1)).clamp(1, most);
        let columns = count(size.width, self.cell.width, COLUMNS);
        (columns, count(size.height, self.cell.height, ROWS))
    }

    /// Empty rows for a surface of this size.
    fn anew(&mut self, size: Size) {
        let (columns, rows) = self.grid(size);
        self.size = Some(size);
        self.layout = Layout::new(columns, rows, 0);
        self.position = 0;
        self.behind = MAX_RECORDS;
        self.rows.clear();
        self.rows.resize(rows as usize, Row::EMPTY);
        self.dirty = true;
    }

    /// One more record, if the kernel would draw it.
    fn record<G: AsRef<str>, T: AsRef<str>>(&mut self, item: &Item<G, T>) {
        if item.level < self.level || item.tag.as_ref().starts_with(USER_TAG) {
            return;
        }
        let color = look::console(item.level);
        for letter in item.text.as_ref().chars().chain(['\n']) {
            draw(&mut self.rows, self.layout.put(letter), letter, color);
        }
        self.dirty = true;
    }

    /// Takes the last batch's answer, and sends the next if there is something
    /// to say.
    fn send<W: Copy + Eq>(&mut self, now: u64, desk: &mut Desk<W>) -> Next {
        if let Some(asked) = self.asked.take() {
            match desk.change(now, self.surface, asked.number, &[]) {
                Err(Refusal::Checking) => {
                    self.asked = Some(asked);
                    return Next::Woken;
                }
                Ok(()) => self.has(asked),
                // It would be refused again, so it waits for other rows.
                Err(_) => {
                    self.refused = self.refused.saturating_add(1);
                    self.dirty = false;
                }
            }
        }
        let Some(size) = self.size.filter(|_| self.dirty && self.behind == 0) else {
            return Next::Woken;
        };
        let last = desk.describe(self.surface).map_or(0, |d| d.last_change);
        let (batch, asked, whole) = self.batch(size, last.saturating_add(1));
        if batch.is_empty() {
            self.dirty = false;
            return Next::Woken;
        }
        match desk.change(now, self.surface, asked.number, &batch) {
            Err(Refusal::Checking) => {
                self.asked = Some(asked);
                self.dirty = !whole;
                Next::Woken
            }
            Err(Refusal::Later { after }) => Next::At(now.saturating_add(after.max(1))),
            _ => Next::Woken,
        }
    }

    /// The document has these rows now.
    fn has(&mut self, asked: Asked) {
        self.there.ground = asked.ground;
        self.there.rows.resize(asked.count, Row::EMPTY);
        for (at, row) in asked.rows {
            if let Some(place) = self.there.rows.get_mut(at) {
                *place = row;
            }
        }
    }

    /// The most units that this row takes beyond an empty one.
    fn work(&self, row: &Row) -> u64 {
        let octets: usize = row.letters.iter().map(|l| l.len_utf8()).sum();
        let cell = u64::from(self.cell.width) * u64::from(self.cell.height);
        text(row.letters.len() as u64, octets as u64, cell).saturating_sub(text(0, 0, cell))
    }

    /// The first of the rows that are shown on this ground: all, or as many of
    /// the last ones as a document may have.
    fn first(&self, size: Size) -> usize {
        // The document's own, and the rectangle's in the console's color.
        let ground = 2 * plain(&PixelRect::sized(0, 0, size.width, size.height));
        let empty = text(0, 0, 0).saturating_mul(self.rows.len() as u64);
        let mut left = WORK.saturating_sub(ground.saturating_add(empty));
        for (at, row) in self.rows.iter().enumerate().rev() {
            let Some(rest) = left.checked_sub(self.work(row)) else {
                return at + 1;
            };
            left = rest;
        }
        0
    }

    /// All that is different, as far as a batch has room for it, and whether
    /// that is all. With letters of four octets, only a screen far larger than
    /// today's has too much for one.
    ///
    /// Rows that get less to draw come first, and then the ground and the
    /// others. So the document isn't too much work after a part of it either.
    fn batch(&self, size: Size, number: u64) -> (Vec<u8>, Asked, bool) {
        let mut octets = Vec::new();
        let mut asked = Asked {
            number,
            ground: self.there.ground,
            count: self.there.rows.len(),
            rows: Vec::new(),
        };
        while asked.count > self.rows.len() {
            asked.count -= 1;
            let element = element(asked.count);
            octets.extend(octets_of(&[Op::Remove { element }]));
        }
        let (first, none) = (self.first(size), Row::EMPTY);
        let shown = || {
            let rows = self.rows.iter().enumerate();
            rows.map(|(at, row)| (at, if at < first { &none } else { row }))
        };
        for (at, row) in shown() {
            if let Some(there) = self.there.rows.get(at)
                && self.work(row) < self.work(there)
                && !self.row(&mut octets, &mut asked, at, row)
            {
                return (octets, asked, false);
            }
        }
        if self.there.ground.is_none() {
            octets.extend(octets_of(&[
                set(ROOT, Attribute::WhiteSpace(WhiteSpace::Pre)),
                set(ROOT, Attribute::FontFamily(FontFamily::Console)),
                set(ROOT, Attribute::FontSize(whole(self.cell.height))),
                Op::Create {
                    element: GROUND,
                    kind: Kind::Rect,
                },
                set(GROUND, Attribute::Fill(Ink::Color(look::CONSOLE_GROUND))),
                insert(GROUND),
            ]));
        }
        if self.there.ground != Some(size) {
            octets.extend(octets_of(&[
                set(GROUND, Attribute::Width(whole(size.width))),
                set(GROUND, Attribute::Height(whole(size.height))),
            ]));
            asked.ground = Some(size);
        }
        for (at, row) in shown() {
            let there = self.there.rows.get(at);
            let is_done = there.is_some_and(|t| t == row || self.work(row) < self.work(t));
            if !is_done && !self.row(&mut octets, &mut asked, at, row) {
                return (octets, asked, false);
            }
        }
        (octets, asked, true)
    }

    /// Adds what makes this row's element so, unless the batch has no room left
    /// for that.
    fn row(&self, octets: &mut Vec<u8>, asked: &mut Asked, at: usize, row: &Row) -> bool {
        let there = self.there.rows.get(at);
        let element = element(at);
        let text: String = row.letters.iter().collect();
        let mut ops = Vec::with_capacity(5);
        if there.is_none() {
            let top = (at as u32).saturating_mul(self.cell.height);
            let line = whole(top.saturating_add(self.cell.baseline));
            let kind = Kind::Text;
            ops.extend([
                Op::Create { element, kind },
                set(element, Attribute::Y(line)),
            ]);
        }
        if there.is_none_or(|t| t.color != row.color) {
            ops.push(set(element, Attribute::Fill(Ink::Color(row.color))));
        }
        ops.push(Op::Text {
            element,
            text: &text,
        });
        if there.is_none() {
            ops.push(insert(element));
        }
        let more = octets_of(&ops);
        if octets.len() + more.len() > BATCH {
            return false;
        }
        octets.extend(more);
        asked.count = asked.count.max(at + 1);
        asked.rows.push((at, row.clone()));
        true
    }
}

/// The octets of operations of the console's own. The interface has a form for
/// each: [`draw`] keeps no letter that a string may not have, and a row has at
/// most [`COLUMNS`] of them.
fn octets_of(ops: &[Op<'_>]) -> Vec<u8> {
    let octets = batch::write(ops);
    debug_assert!(octets.is_some(), "the interface has no form for it");
    octets.unwrap_or_default()
}

/// Does what the console's drawing does with one letter.
fn draw(rows: &mut [Row], put: Put, letter: char, color: Color) {
    if put.scroll {
        // Its memory is used again.
        rows.rotate_left(1);
        if let Some(last) = rows.last_mut() {
            last.letters.clear();
            last.color = look::CONSOLE_TEXT;
        }
    }
    let Some((column, row)) = put.at else { return };
    let Some(row) = rows.get_mut(row as usize) else {
        return;
    };
    // The kernel's letters have a picture for none of these, and the document
    // would take some for spaces. A noncharacter may be in no string of an
    // interface (ADR 0062, rule 4).
    let letter = if letter.is_control() || is_noncharacter(letter) {
        char::REPLACEMENT_CHARACTER
    } else {
        letter
    };
    row.color = color;
    match row.letters.get_mut(column as usize) {
        Some(place) => *place = letter,
        // Letters come one after the other, from a row's start.
        None => row.letters.push(letter),
    }
}

/// A row's element. There are at most [`ROWS`].
fn element(row: usize) -> Handle {
    FIRST_ROW + row as Handle
}

fn set(element: Handle, value: Attribute<'_>) -> Op<'_> {
    Op::Set { element, value }
}

fn insert(element: Handle) -> Op<'static> {
    Op::Insert {
        element,
        into: ROOT,
        before: None,
    }
}

/// So many pixels. No side has more than [`SIDE`](crate::limits::SIDE).
fn whole(pixels: u32) -> Num {
    let raw = i64::from(pixels) * i64::from(Num::ONE.raw());
    Num::from_raw(i32::try_from(raw).unwrap_or(i32::MAX))
}
