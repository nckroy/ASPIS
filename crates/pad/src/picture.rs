// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a window shows, in cells: rows, and in each row its letters.
//!
//! **A row says who wrote it,** and no text can change that. It says where its
//! letters are, column by column, so a wide or a joined character never pushes
//! what comes after it, whatever font there is. A character that would be cut
//! at the window's edge isn't shown, and nothing ever lies outside of the row.
//!
//! **A [`Piece`] of a row** is a run, in which each letter takes one column, or
//! one character by itself with its columns.

use alloc::vec::Vec;
use core::{fmt, ops::Range};

use crate::{
    NoMemory,
    cluster::Cluster,
    input::Input,
    limits::{BEYOND, ROW_PIECES},
    rows::{self, Characters, Layout, rows},
    taste::MARK,
    transcript::{Kind, Parts, Place, Transcript, Who},
    view::{At, Marked, View},
};

/// Which row of the transcript it is. It stays the same as long as the row
/// says the same, and later rows are greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RowId {
    /// The one before the first line, and how many lines are gone.
    Gone(u64),
    /// The key of its line, and the octet that it begins with.
    Line { key: u64, at: usize },
}

/// Which octets of a row are marked, and whether the line's end is too.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ground {
    text: Range<usize>,
    end: bool,
}

struct Laid {
    id: RowId,
    line: u64,
    row: rows::Row,
    marked: Ground,
}

/// A row of the input.
struct InputRow {
    /// A line that waits, by its place among them. Otherwise it is of the text.
    waiting: Option<usize>,
    /// Whether the prompt is before it.
    first: bool,
    row: rows::Row,
    marked: Ground,
}

/// Which part of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Area {
    Transcript,
    Input,
}

/// A cell, or two for a wide character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub area: Area,
    /// Counted from the first row that this part shows.
    pub row: usize,
    pub column: usize,
    pub columns: usize,
}

/// What the title says beside the name: Apollo's mode letters, the first line
/// and the offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Modes {
    /// `I`: the pad takes typing. Otherwise it is only read, `R`.
    pub input: bool,
    /// `H`.
    pub held: bool,
    /// The number of the first line that is shown, counted from 0.
    pub line: u64,
    /// How many columns are to the left of the window.
    pub left: usize,
}

/// What a window shows of a pad. See the [module](self).
pub struct Picture<'a> {
    transcript: &'a Transcript,
    input: Option<&'a Input>,
    layout: Layout,
    input_layout: Layout,
    left: usize,
    input_left: usize,
    /// The transcript's rows in the window, and up to [`BEYOND`] before and
    /// after them.
    rows: Vec<Laid>,
    /// How many of them are before the window.
    above: usize,
    height: usize,
    input_rows: Vec<InputRow>,
    input_frame: InputFrame,
    cursor: Option<Cell>,
    modes: Modes,
}

/// What decides how the input's rows look. None of what was typed is in it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InputFrame {
    changes: u64,
    /// The window's first row of the input: a line that waits, or where it
    /// begins in the text.
    first: (Option<usize>, usize),
    rows: usize,
    left: usize,
    marked: Option<Range<usize>>,
}

impl<'a> Picture<'a> {
    /// `view` is of this transcript and this input.
    pub fn new(
        transcript: &'a Transcript,
        input: Option<&'a Input>,
        view: &View,
    ) -> Result<Self, NoMemory> {
        let paper = view.paper(transcript);
        let height = view.height();
        let marked = view.marked(input);
        let top = view.top(transcript);
        let columns = view.size().columns;
        let input_layout = input.map_or(Layout::new(columns, 0, true), |input| {
            input.layout(columns, view.wraps().input)
        });
        let mut picture = Self {
            transcript,
            input,
            layout: paper.layout,
            input_layout,
            left: view.left(),
            input_left: view.input_left(),
            rows: Vec::new(),
            above: 0,
            height,
            input_rows: Vec::new(),
            input_frame: InputFrame::default(),
            cursor: None,
            modes: Modes {
                input: input.is_some(),
                held: view.is_held(),
                line: top.line.max(transcript.gone()),
                left: view.left(),
            },
        };
        picture.rows.try_reserve_exact(height + 2 * BEYOND)?;
        let range = match &marked {
            Some(Marked::Transcript(range)) => Some(range),
            _ => None,
        };
        let from = paper.above(top, BEYOND);
        'lines: for number in from.line..transcript.end() {
            let line = transcript.line(number);
            let id = |at| match line {
                Some(line) => RowId::Line {
                    key: line.key(),
                    at,
                },
                None => RowId::Gone(transcript.gone()),
            };
            for row in paper.rows_of(number) {
                let here = Place {
                    line: number,
                    at: row.text.start,
                };
                if here < from {
                    continue;
                }
                if here < top {
                    picture.above += 1;
                } else if picture.rows.len() >= picture.above + height + BEYOND {
                    break 'lines;
                }
                let end = line.is_some_and(|l| !l.goes_on());
                picture.rows.push(Laid {
                    id: id(here.at),
                    line: number,
                    marked: range.map_or(Ground::default(), |range| {
                        // Before the first line there is no text.
                        let line = |p: Place| match p.line.cmp(&number) {
                            core::cmp::Ordering::Less => Some(0),
                            core::cmp::Ordering::Equal => Some(p.at),
                            core::cmp::Ordering::Greater => None,
                        };
                        ground(&row, line(range.start), line(range.end), end)
                    }),
                    row,
                });
            }
        }
        if let Some(input) = input {
            picture.lay_input(input, view, &marked)?;
        }
        if let At::Transcript(place) = view.at() {
            picture.cursor = picture.cell_of(place);
        }
        Ok(picture)
    }

    fn lay_input(
        &mut self,
        input: &Input,
        view: &View,
        marked: &Option<Marked>,
    ) -> Result<(), NoMemory> {
        let text = input.edit().text();
        let cursor = input.edit().cursor();
        let count = view.input_rows();
        self.input_rows.try_reserve_exact(count)?;
        let waiting = input
            .waiting()
            .enumerate()
            .map(|(nth, line)| InputRow {
                waiting: Some(nth),
                first: false,
                row: rows::Row {
                    text: 0..line.len(),
                    column: 0,
                    ends: true,
                },
                marked: Ground::default(),
            })
            .take(view.input_first() + count);
        let range = match marked {
            Some(Marked::Input(range)) => Some(range),
            _ => None,
        };
        let own = rows(text, self.input_layout)
            .enumerate()
            .map(|(nth, row)| InputRow {
                waiting: None,
                first: nth == 0,
                marked: range.map_or(Ground::default(), |range| {
                    ground(&row, Some(range.start), Some(range.end), true)
                }),
                row,
            });
        for row in waiting.chain(own).skip(view.input_first()).take(count) {
            if view.at() == At::Input && row.waiting.is_none() && row.row.holds(cursor) {
                let column = row.row.column_of(text, &self.input_layout, cursor);
                self.cursor = Some(Cell {
                    area: Area::Input,
                    row: self.input_rows.len(),
                    // The view keeps it in the window.
                    column: column.saturating_sub(self.input_left),
                    columns: wide_at(&row.row, text, &self.input_layout, cursor)
                        .min(self.input_layout.columns() - column.saturating_sub(self.input_left)),
                });
            }
            self.input_rows.push(row);
        }
        self.input_frame = InputFrame {
            changes: input.changes(),
            first: self
                .input_rows
                .first()
                .map_or((None, 0), |r| (r.waiting, r.row.text.start)),
            rows: self.input_rows.len(),
            left: self.input_left,
            marked: range.cloned(),
        };
        Ok(())
    }

    /// The cell of a place in the transcript, if it is shown.
    fn cell_of(&self, place: Place) -> Option<Cell> {
        let text = self.transcript.line(place.line)?.text();
        let shown = self.window();
        let nth = shown.clone().find(|n| {
            self.rows
                .get(*n)
                .is_some_and(|laid| laid.line == place.line && laid.row.holds(place.at))
        })?;
        let row = &self.rows.get(nth)?.row;
        let column = row
            .column_of(text, &self.layout, place.at)
            .checked_sub(self.left)
            .filter(|column| *column < self.layout.columns())?;
        let wide = wide_at(row, text, &self.layout, place.at);
        Some(Cell {
            area: Area::Transcript,
            row: nth - shown.start,
            column,
            columns: wide.min(self.layout.columns() - column),
        })
    }

    /// How much memory it has beside itself.
    pub fn memory(&self) -> usize {
        self.rows.capacity() * size_of::<Laid>()
            + self.input_rows.capacity() * size_of::<InputRow>()
    }

    pub fn columns(&self) -> usize {
        self.layout.columns()
    }

    /// The transcript's rows that there are here: those in the window and a few
    /// more on both sides.
    pub fn rows(&self) -> Range<usize> {
        0..self.rows.len()
    }

    /// Those that are in the window. Below them it is empty, if they are fewer
    /// than [`height`](Self::height).
    pub fn window(&self) -> Range<usize> {
        self.above..self.rows.len().min(self.above + self.height)
    }

    /// How many rows the transcript has in the window.
    pub fn height(&self) -> usize {
        self.height
    }

    pub fn row(&self, nth: usize) -> Option<Row<'a>> {
        let laid = self.rows.get(nth)?;
        let line = self.transcript.line(laid.line);
        Some(Row {
            id: Some(laid.id),
            who: line.map_or(Who::Dm, |l| l.who()),
            prompt: None,
            text: line.map_or("", |l| l.text()),
            parts: line.map(|l| l.parts()),
            row: laid.row.clone(),
            layout: self.layout,
            left: self.left,
            marked: laid.marked.clone(),
        })
    }

    pub(crate) fn told(&self, nth: usize) -> Option<(RowId, &Ground)> {
        self.rows.get(nth).map(|laid| (laid.id, &laid.marked))
    }

    /// How many rows the input has in the window. 0 if there is none.
    pub fn input_height(&self) -> usize {
        self.input_rows.len()
    }

    /// Lines that wait for the program come first.
    pub fn input_row(&self, nth: usize) -> Option<Row<'a>> {
        let input = self.input?;
        let row = self.input_rows.get(nth)?;
        let prompt = input.prompt();
        let own = rows::Row {
            text: 0..prompt.len(),
            column: 0,
            ends: true,
        };
        let (text, layout, left) = match row.waiting {
            Some(nth) => (input.waiting().nth(nth)?, self.layout.unwrapped(), 0),
            None => (input.edit().text(), self.input_layout, self.input_left),
        };
        Some(Row {
            id: None,
            who: Who::Person,
            prompt: row.first.then_some((prompt, own)),
            text,
            parts: None,
            row: row.row.clone(),
            layout,
            left,
            marked: row.marked.clone(),
        })
    }

    /// Whether a row of the input is a line that waits.
    pub fn is_waiting(&self, nth: usize) -> bool {
        self.input_rows
            .get(nth)
            .is_some_and(|row| row.waiting.is_some())
    }

    /// Where the text cursor is, if it is in the window.
    pub fn cursor(&self) -> Option<Cell> {
        self.cursor
    }

    pub fn modes(&self) -> Modes {
        self.modes
    }

    pub(crate) fn input_frame(&self) -> &InputFrame {
        &self.input_frame
    }
}

/// Says how much there is, and not what.
impl fmt::Debug for Picture<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Picture")
            .field("columns", &self.columns())
            .field("rows", &self.rows.len())
            .field("window", &self.window())
            .field("input", &self.input_frame)
            .field("cursor", &self.cursor)
            .field("modes", &self.modes)
            .finish()
    }
}

/// What is marked of a row. `from` is none if the mark begins after its line,
/// and `to` is none if it ends after it. `line_end` says whether a line end is
/// there to be marked.
fn ground(row: &rows::Row, from: Option<usize>, to: Option<usize>, line_end: bool) -> Ground {
    let Some(from) = from else {
        return Ground::default();
    };
    let start = from.clamp(row.text.start, row.text.end);
    let stop = to.unwrap_or(usize::MAX).min(row.text.end).max(start);
    let past = to.is_none_or(|to| to > row.text.end);
    let end = past && line_end && row.ends && from <= row.text.end;
    if start == stop && !end {
        return Ground::default();
    }
    Ground {
        text: start..stop,
        end,
    }
}

/// How wide the text cursor is at a place of a row: as its character, but one
/// cell on a tab and at a line's end.
fn wide_at(row: &rows::Row, text: &str, layout: &Layout, at: usize) -> usize {
    row.characters(text, layout)
        .find(|c| c.at >= at)
        .filter(|c| c.text != "\t")
        .map_or(1, |c| c.columns)
}

/// A row of a window.
#[derive(Clone)]
pub struct Row<'a> {
    id: Option<RowId>,
    who: Who,
    /// The prompt before the text, in a row of its own.
    prompt: Option<(&'a str, rows::Row)>,
    text: &'a str,
    parts: Option<Parts<'a>>,
    row: rows::Row,
    layout: Layout,
    left: usize,
    marked: Ground,
}

impl<'a> Row<'a> {
    /// What it is. None for one of the input.
    pub fn id(&self) -> Option<RowId> {
        self.id
    }

    pub fn who(&self) -> Who {
        self.who
    }

    /// How many lines are gone, if this is the row that says so. It has no
    /// pieces: the words are dm's.
    pub fn gone(&self) -> Option<u64> {
        match self.id {
            Some(RowId::Gone(lines)) => Some(lines),
            _ => None,
        }
    }

    /// The columns that are marked. A line whose end is marked has one more
    /// behind its last letter, as on Apollo.
    pub fn marked(&self) -> Range<usize> {
        if self.marked.text.is_empty() && !self.marked.end {
            return 0..0;
        }
        let column = |at| self.row.columns_to(self.text, &self.layout, at);
        let end = column(self.marked.text.end) + usize::from(self.marked.end);
        let inside = |column: usize| column.saturating_sub(self.left).min(self.layout.columns());
        inside(column(self.marked.text.start))..inside(end)
    }

    /// Whether text goes on to the left of the window.
    pub fn more_left(&self) -> bool {
        self.left > 0 && self.cells(0..usize::MAX).next().is_some()
    }

    /// Whether text goes on to the right of it.
    pub fn more_right(&self) -> bool {
        let right = self.left + self.layout.columns();
        self.cells(0..usize::MAX)
            .any(|c| c.column + c.columns > right)
    }

    /// What is to be drawn, from left to right: at most [`ROW_PIECES`].
    pub fn pieces(&self) -> Pieces<'a> {
        Pieces {
            cells: self.cells(self.left..self.left + self.layout.columns()),
            next: None,
            left: self.left,
            given: 0,
        }
    }

    fn cells(&self, window: Range<usize>) -> Cells<'a> {
        Cells {
            prompt: self
                .prompt
                .as_ref()
                .map(|(text, row)| row.characters(text, &self.layout.unwrapped())),
            indent: self.layout.indent(),
            text: self.row.characters(self.text, &self.layout),
            parts: self.parts.clone(),
            kind: (0, Kind::Plain),
            window,
        }
    }
}

/// Says where, and not what.
impl fmt::Debug for Row<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Row")
            .field("id", &self.id)
            .field("who", &self.who)
            .field("octets", &self.row.text.len())
            .finish()
    }
}

/// A character of a row that is whole in the window.
#[derive(Clone, Copy)]
struct Letter<'a> {
    text: &'a str,
    column: usize,
    columns: usize,
    unseen: bool,
    kind: Kind,
}

impl Letter<'_> {
    /// What takes its place in a run, where each letter has one column. The
    /// columns after the first are blank.
    fn in_run(&self) -> char {
        let mut chars = self.text.chars();
        match (chars.next(), chars.next()) {
            (Some('\t'), _) => ' ',
            (Some(c), None) if self.columns == 1 && !self.unseen => c,
            _ => MARK,
        }
    }

    /// Whether nothing is lost by that.
    fn fits_run(&self) -> bool {
        self.unseen || self.in_run() != MARK || self.text.chars().eq([MARK])
    }
}

/// The characters of a row in a part of its columns.
#[derive(Clone)]
struct Cells<'a> {
    prompt: Option<Characters<'a>>,
    /// The columns that the prompt may have.
    indent: usize,
    text: Characters<'a>,
    parts: Option<Parts<'a>>,
    /// What the text up to this octet means.
    kind: (usize, Kind),
    window: Range<usize>,
}

impl<'a> Iterator for Cells<'a> {
    type Item = Letter<'a>;

    fn next(&mut self) -> Option<Letter<'a>> {
        loop {
            let of_prompt = self
                .prompt
                .as_mut()
                .and_then(Iterator::next)
                .filter(|c| c.column + c.columns <= self.indent);
            let (c, kind): (Cluster<'a>, Kind) = match of_prompt {
                Some(c) => (c, Kind::Plain),
                None => {
                    self.prompt = None;
                    let c = self.text.next()?;
                    while self.kind.0 <= c.at {
                        let Some(part) = self.parts.as_mut().and_then(Iterator::next) else {
                            break;
                        };
                        self.kind = (part.at + part.text.len(), part.kind);
                    }
                    (c, self.kind.1)
                }
            };
            if c.column < self.window.start {
                continue;
            }
            if c.column + c.columns > self.window.end {
                return None;
            }
            return Some(Letter {
                text: c.text,
                column: c.column,
                columns: c.columns,
                unseen: c.unseen,
                kind,
            });
        }
    }
}

/// A part of a row that is drawn at one place.
#[derive(Clone)]
pub struct Piece<'a> {
    /// The window's column that it begins in.
    pub column: usize,
    pub columns: usize,
    pub kind: Kind,
    pub form: Form<'a>,
}

#[derive(Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "it lives while one piece is drawn, and a box can lack memory"
)]
pub enum Form<'a> {
    /// As many letters as there are columns, one for each.
    Run(Letters<'a>),
    /// One character of one or several code points, which takes all the columns.
    One(&'a str),
}

/// Says where, and not what.
impl fmt::Debug for Piece<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Piece")
            .field("column", &self.column)
            .field("columns", &self.columns)
            .field("kind", &self.kind)
            .field("run", &matches!(self.form, Form::Run(_)))
            .finish()
    }
}

/// The letters of a run.
#[derive(Clone)]
pub struct Letters<'a> {
    cells: Cells<'a>,
    next: Option<Letter<'a>>,
    column: usize,
    end: usize,
}

impl Iterator for Letters<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        if self.column >= self.end {
            return None;
        }
        let here = self.column;
        self.column += 1;
        while self.next.is_none_or(|c| c.column + c.columns <= here) {
            self.next = Some(self.cells.next()?);
        }
        let letter = self.next.filter(|c| c.column == here);
        Some(letter.map_or(' ', |c| c.in_run()))
    }
}

/// See [`Row::pieces`].
#[derive(Clone)]
pub struct Pieces<'a> {
    cells: Cells<'a>,
    /// The character that the next piece begins with, if it was looked at.
    next: Option<Letter<'a>>,
    left: usize,
    given: usize,
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        let first = self.next.take().or_else(|| self.cells.next())?;
        let after = self.cells.clone();
        let run = |end| Letters {
            cells: after.clone(),
            next: Some(first),
            column: first.column,
            end,
        };
        let mut end = first.column + first.columns;
        self.next = self.cells.next();
        let mut kind = first.kind;
        let mut form = Form::One(first.text);
        if first.fits_run() {
            while let Some(c) = self
                .next
                .filter(|c| c.fits_run() && c.kind == kind && c.column == end)
            {
                end += c.columns;
                self.next = self.cells.next();
            }
            form = Form::Run(run(end));
        }
        self.given += 1;
        if self.given >= ROW_PIECES
            && let Some(next) = self.next.take()
        {
            // It is the last one, so it has all that is left.
            let last = self.cells.by_ref().last().unwrap_or(next);
            end = last.column + last.columns;
            kind = Kind::Plain;
            form = Form::Run(run(end));
        }
        Some(Piece {
            column: first.column - self.left,
            columns: end - first.column,
            kind,
            form,
        })
    }
}
