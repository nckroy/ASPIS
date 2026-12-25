// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One window on a pad: its size, how far it is scrolled, the cursor and the
//! mark. It is apart from the text, since a pad can have several.
//!
//! **The window.** The transcript's rows are above, the input's below. The
//! input has one row at least and takes more from the transcript, up to half of
//! them. Then it scrolls by itself. Lines that wait for the program stand above
//! what is being typed.
//!
//! **Output.** The window goes to the end when something is written, as on
//! Apollo, and to the first column. While it is [held](View::hold), or while
//! the cursor is in the transcript, it stands. Letting go goes to the end at
//! once, and so does leaving the transcript.
//!
//! **What is gone.** Once old lines were dropped, there is one row before the
//! first line, which says how many. It is no text: the cursor can't go there,
//! and nothing of it is marked, copied or found.
//!
//! **Places.** A place whose line was dropped moves to the first line that is
//! left. So does the mark. If a program puts other lines in the place of some
//! that are marked, the mark goes, since nobody marked those
//! ([`View::replaced`]). The cursor stays.
//!
//! Whoever changes the text tells the view: [`View::before`] and
//! [`View::after`] for the transcript, with [`View::replaced`] between them if
//! lines were replaced, and [`View::fit`] for the input.
//! [`Pad`](crate::pad::Pad) does.

use core::ops::Range;

use crate::{
    cluster,
    edit::{Motion, words},
    input::Input,
    limits::{LEAST_COLUMNS, MOST_COLUMNS, MOST_ROWS},
    rows::{Layout, Row, rows},
    taste::{INPUT_WRAPS, OUTPUT_MOVES_VIEW, TRANSCRIPT_WRAPS},
    transcript::{Line, Place, Transcript},
};

/// A window's size in cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    pub columns: usize,
    /// The transcript's rows while the input has one. A pad without an input
    /// has as many.
    pub rows: usize,
}

impl Size {
    fn bounded(self) -> Self {
        Self {
            columns: self.columns.clamp(LEAST_COLUMNS, MOST_COLUMNS),
            rows: self.rows.clamp(1, MOST_ROWS),
        }
    }

    /// Most rows of the input.
    pub fn most_input(&self) -> usize {
        1 + self.rows / 2
    }
}

/// Which long lines go on in a new row at the edge. The others run on past it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wraps {
    pub transcript: bool,
    pub input: bool,
}

impl Wraps {
    /// As [`taste`](crate::taste) has it.
    pub const PAD: Self = Self {
        transcript: TRANSCRIPT_WRAPS,
        input: INPUT_WRAPS,
    };
}

/// Where the cursor is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    /// In the input line, which knows the place. In a pad without one it is
    /// nowhere.
    Input,
    Transcript(Place),
}

/// Text between the mark and the cursor. The character at its end isn't part
/// of it, as on Apollo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Marked {
    Transcript(Range<Place>),
    /// Octets of the input's text.
    Input(Range<usize>),
}

/// The first row of the transcript that is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Top {
    /// So far down that the last row is the lowest.
    End,
    /// The place that this row begins with.
    Row(Place),
}

/// The transcript in rows. The one that says what is gone counts as the line
/// before the first.
#[derive(Clone, Copy)]
pub(crate) struct Paper<'a> {
    pub transcript: &'a Transcript,
    pub layout: Layout,
    wraps: bool,
}

/// The rows of one line of the transcript.
pub(crate) enum LineRows<'a> {
    One(Option<Row>),
    Many(crate::rows::Rows<'a>),
}

impl Iterator for LineRows<'_> {
    type Item = Row;

    fn next(&mut self) -> Option<Row> {
        match self {
            LineRows::One(row) => row.take(),
            LineRows::Many(rows) => rows.next(),
        }
    }
}

impl<'a> Paper<'a> {
    fn new(transcript: &'a Transcript, columns: usize, wraps: bool) -> Self {
        Self {
            transcript,
            layout: Layout::new(columns, 0, wraps),
            wraps,
        }
    }

    pub(crate) fn first(&self) -> Place {
        Place {
            line: self.transcript.gone().saturating_sub(1),
            at: 0,
        }
    }

    /// The rows of a line, at least one, also of a line that isn't there.
    pub(crate) fn rows_of(&self, line: u64) -> LineRows<'a> {
        let text = self.transcript.line(line).map_or("", |l| l.text());
        if self.wraps {
            LineRows::Many(rows(text, self.layout))
        } else {
            LineRows::One(Some(Row::of_line(text.len())))
        }
    }

    /// The row that has the place's cell.
    pub(crate) fn row_at(&self, place: Place) -> Row {
        let mut last = None;
        for row in self.rows_of(place.line) {
            let here = row.holds(place.at);
            last = Some(row);
            if here {
                break;
            }
        }
        last.unwrap_or(Row::of_line(0))
    }

    /// The beginning of the row that has the place's cell.
    pub(crate) fn floor(&self, place: Place) -> Place {
        Place {
            line: place.line,
            at: self.row_at(place).text.start,
        }
    }

    /// `n` rows above the one that begins at `row`, or the first.
    pub(crate) fn above(&self, row: Place, mut n: usize) -> Place {
        let first = self.first();
        if !self.wraps {
            let line = row.line.saturating_sub(n as u64).max(first.line);
            return Place { line, at: 0 };
        }
        let mut line = row.line;
        let mut before = self
            .rows_of(line)
            .take_while(|r| r.text.start < row.at)
            .count();
        while n > before && line > first.line {
            n -= before;
            line -= 1;
            before = self.rows_of(line).count();
        }
        let nth = before.saturating_sub(n);
        let at = self.rows_of(line).nth(nth).map_or(0, |r| r.text.start);
        Place { line, at }
    }

    /// `n` rows below the one that begins at `row`, or the last.
    pub(crate) fn below(&self, row: Place, n: usize) -> Place {
        let last = self.transcript.end().saturating_sub(1);
        if !self.wraps {
            let line = row.line.saturating_add(n as u64).min(last.max(row.line));
            return Place { line, at: 0 };
        }
        let mut to = row;
        let mut left = n;
        for line in row.line..=last {
            for r in self.rows_of(line) {
                let here = Place {
                    line,
                    at: r.text.start,
                };
                if here <= row {
                    continue;
                }
                if left == 0 {
                    return to;
                }
                left -= 1;
                to = here;
            }
        }
        to
    }

    /// The first row of a window of `height` rows that shows the end.
    pub(crate) fn bottom(&self, height: usize) -> Place {
        let last = self.transcript.end().saturating_sub(1);
        if last < self.first().line {
            return self.first();
        }
        let text = self.transcript.line(last).map_or(0, |l| l.text().len());
        let last = self.floor(Place {
            line: last,
            at: text,
        });
        self.above(last, height.saturating_sub(1))
    }
}

/// See the [module](self).
#[derive(Debug)]
pub struct View {
    size: Size,
    wraps: Wraps,
    top: Top,
    /// Columns of the transcript to the left of the window.
    left: usize,
    held: bool,
    at: At,
    /// The column that the cursor goes for while it moves from row to row.
    goal: Option<usize>,
    /// It is always in the part that has the cursor.
    mark: Option<At>,
    /// Whether a program took the mark away, and the person did nothing since
    /// that says that they know.
    mark_lost: bool,
    /// Where the input's mark is.
    input_mark: usize,
    /// The input's rows that are shown, none if there is no input.
    input_rows: usize,
    /// How many of its rows are above them, and columns to the left.
    input_first: usize,
    input_left: usize,
}

impl View {
    pub fn new(size: Size, wraps: Wraps) -> Self {
        Self {
            size: size.bounded(),
            wraps,
            top: Top::End,
            left: 0,
            held: false,
            at: At::Input,
            goal: None,
            mark: None,
            mark_lost: false,
            input_mark: 0,
            input_rows: 0,
            input_first: 0,
            input_left: 0,
        }
    }

    pub fn size(&self) -> Size {
        self.size
    }

    pub fn wraps(&self) -> Wraps {
        self.wraps
    }

    /// How many rows of the transcript are shown.
    pub fn height(&self) -> usize {
        self.size.rows - self.input_rows.saturating_sub(1)
    }

    /// How many rows of the input are shown.
    pub fn input_rows(&self) -> usize {
        self.input_rows
    }

    pub(crate) fn input_first(&self) -> usize {
        self.input_first
    }

    pub(crate) fn input_left(&self) -> usize {
        self.input_left
    }

    pub fn is_held(&self) -> bool {
        self.held
    }

    pub fn at(&self) -> At {
        self.at
    }

    /// How many columns of the transcript are to the left of the window.
    pub fn left(&self) -> usize {
        self.left
    }

    pub(crate) fn paper<'a>(&self, transcript: &'a Transcript) -> Paper<'a> {
        Paper::new(transcript, self.size.columns, self.wraps.transcript)
    }

    /// The place that the first row of the transcript begins with. If its line
    /// is before the first that is kept, that row says what is gone.
    pub fn top(&self, transcript: &Transcript) -> Place {
        match self.top {
            Top::End => self.paper(transcript).bottom(self.height()),
            Top::Row(place) => place,
        }
    }

    /// Puts the row of this place at the top, as far as there are rows.
    fn set_top(&mut self, transcript: &Transcript, to: Place) {
        let paper = self.paper(transcript);
        let to = to.max(paper.first());
        // Each line has a row at least.
        let far = transcript.end().saturating_sub(to.line) > self.height() as u64;
        self.top = if !far && to >= paper.bottom(self.height()) {
            Top::End
        } else {
            Top::Row(paper.floor(to))
        };
    }

    /// Before something is written. What it says is for [`after`](Self::after).
    pub fn before(&self, transcript: &Transcript) -> Option<Place> {
        let stands = self.held
            || self.at != At::Input
            || !OUTPUT_MOVES_VIEW && matches!(self.top, Top::Row(_));
        stands.then(|| self.top(transcript))
    }

    /// Something was written.
    pub fn after(&mut self, transcript: &Transcript, before: Option<Place>) {
        match before {
            None => self.to_bottom(),
            Some(top) => self.set_top(transcript, top),
        }
        if let At::Transcript(place) = self.at {
            let now = transcript.settle(place);
            if now != place {
                self.goal = None;
            }
            self.at = At::Transcript(now);
            if transcript.is_empty() {
                self.leave_transcript();
            }
        }
        if let Some(At::Transcript(place)) = &mut self.mark {
            *place = transcript.settle(*place);
        }
    }

    /// A program put other lines in the place of those from `from` on. A mark
    /// that reaches one of them goes.
    pub fn replaced(&mut self, from: u64) {
        if let (Some(At::Transcript(mark)), At::Transcript(at)) = (self.mark, self.at)
            && mark.max(at).line >= from
        {
            self.mark = None;
            self.mark_lost = true;
        }
    }

    /// The input changed, or its cursor. This works out again how many rows it
    /// has and which are shown.
    pub fn fit(&mut self, transcript: &Transcript, input: Option<&Input>) {
        if let Some(input) = input {
            let layout = input.layout(self.size.columns, self.wraps.input);
            let text = input.edit().text();
            let cursor = input.edit().cursor();
            let waiting = input.waiting().len();
            let (mut all, mut at) = (waiting, waiting);
            let (mut column, mut right, mut wide) = (0, 1, 0);
            for row in rows(text, layout) {
                if row.holds(cursor) {
                    at = all;
                    column = row.column_of(text, &layout, cursor);
                    right = column + row.cursor_columns(text, &layout, cursor);
                    wide = row.columns_to(text, &layout, row.text.end);
                }
                all += 1;
            }
            self.input_rows = all.min(self.size.most_input());
            self.input_first = self
                .input_first
                .max((at + 1).saturating_sub(self.input_rows))
                .min(at)
                .min(all - self.input_rows);
            self.input_left = self
                .input_left
                .max(right.saturating_sub(self.size.columns))
                .min(column)
                .min((wide + 1).saturating_sub(self.size.columns));
        }
        if let Top::Row(top) = self.top {
            self.set_top(transcript, top);
        }
    }

    pub fn resize(&mut self, size: Size, transcript: &Transcript, input: Option<&Input>) {
        self.size = size.bounded();
        self.fit(transcript, input);
        self.left = self.left.min(self.most_left(transcript));
    }

    /// Holds the window, or lets it go, which goes to the end at once.
    pub fn hold(&mut self, held: bool) {
        self.held = held;
        if !held {
            self.to_bottom();
        }
    }

    /// Moves the window down by `rows`, or up, and says whether it moved. The
    /// cursor stays where it is.
    pub fn scroll(&mut self, transcript: &Transcript, rows: i64) -> bool {
        let paper = self.paper(transcript);
        let before = self.top(transcript);
        let n = usize::try_from(rows.unsigned_abs()).unwrap_or(usize::MAX);
        let to = if rows < 0 {
            paper.above(before, n)
        } else {
            paper.below(before, n)
        };
        self.set_top(transcript, to);
        self.top(transcript) != before
    }

    /// Shows the transcript's beginning, with what is gone.
    pub fn to_top(&mut self, transcript: &Transcript) {
        self.set_top(transcript, self.paper(transcript).first());
    }

    /// Shows the transcript's end, where lines begin. So a new line is always
    /// seen, however far the window was moved to the right.
    pub fn to_bottom(&mut self) {
        self.top = Top::End;
        self.left = 0;
    }

    /// So far to the right that the end of the longest line shown is the last
    /// column. A line's end needs a cell too.
    fn most_left(&self, transcript: &Transcript) -> usize {
        if self.wraps.transcript {
            return 0;
        }
        let top = self.top(transcript).line;
        let lines = top..top.saturating_add(self.height() as u64);
        let longest = lines
            .filter_map(|n| transcript.line(n))
            .map(|line| cluster::width(line.text(), 0))
            .max();
        (longest.unwrap_or(0) + 1).saturating_sub(self.size.columns)
    }

    /// Moves the window to the right by `columns`, or to the left, and says
    /// whether it moved.
    pub fn scroll_sideways(&mut self, transcript: &Transcript, columns: i64) -> bool {
        let before = self.left;
        let n = usize::try_from(columns.unsigned_abs()).unwrap_or(usize::MAX);
        self.left = if columns < 0 {
            before.saturating_sub(n)
        } else {
            let most = self.most_left(transcript).max(before);
            before.saturating_add(n).min(most)
        };
        self.left != before
    }

    /// Moves the window as little as it takes to show the cell of a place in
    /// the transcript, or both cells of a wide character.
    fn show(&mut self, transcript: &Transcript, place: Place) {
        let paper = self.paper(transcript);
        let row = paper.row_at(place);
        let begins = Place {
            line: place.line,
            at: row.text.start,
        };
        let top = self.top(transcript);
        let lowest = self.height() - 1;
        if begins < top {
            self.set_top(transcript, begins);
        } else if begins > paper.below(top, lowest) {
            self.set_top(transcript, paper.above(begins, lowest));
        }
        if !self.wraps.transcript {
            let text = transcript.line(place.line).map_or("", |l| l.text());
            let column = row.column_of(text, &paper.layout, place.at);
            let right = column + row.cursor_columns(text, &paper.layout, place.at);
            let least = right.saturating_sub(self.size.columns);
            self.left = self.left.max(least).min(column);
        }
    }

    /// Puts the cursor to a place in the transcript, and shows it. `false` if
    /// the transcript is empty.
    pub fn go_to(&mut self, transcript: &Transcript, place: Place) -> bool {
        if transcript.is_empty() {
            return false;
        }
        let place = transcript.settle(place);
        self.at = At::Transcript(place);
        self.goal = None;
        if self.mark == Some(At::Input) {
            self.mark = None;
        }
        self.show(transcript, place);
        true
    }

    /// Shows a range that was found, its beginning at least, and puts the
    /// cursor there.
    pub fn go_to_range(&mut self, transcript: &Transcript, range: Range<Place>) {
        self.show(transcript, transcript.settle(range.end));
        self.go_to(transcript, range.start);
    }

    /// Puts the cursor to the beginning of the lowest line that is shown.
    pub fn enter_transcript(&mut self, transcript: &Transcript) -> bool {
        let paper = self.paper(transcript);
        let lowest = paper.below(self.top(transcript), self.height() - 1);
        self.go_to(transcript, lowest)
    }

    /// The cursor goes back to the input line. A window that isn't held goes
    /// to the end.
    pub fn leave_transcript(&mut self) {
        if self.at == At::Input {
            return;
        }
        self.at = At::Input;
        self.goal = None;
        self.clear_mark();
        if !self.held {
            self.to_bottom();
        }
    }

    /// Moves the cursor in the transcript. `false` if it didn't move.
    pub fn go(&mut self, transcript: &Transcript, motion: Motion) -> bool {
        let At::Transcript(from) = self.at else {
            return false;
        };
        let to = moved(transcript, from, motion);
        self.go_to(transcript, to);
        to != from
    }

    /// Moves the cursor in the transcript by a row, and says whether there was
    /// one. Through short rows it keeps its column.
    pub fn go_row(&mut self, transcript: &Transcript, down: bool) -> bool {
        let At::Transcript(from) = self.at else {
            return false;
        };
        let paper = self.paper(transcript);
        let text = |line| transcript.line(line).map_or("", |l: Line<'_>| l.text());
        let row = paper.row_at(from);
        let column = row.column_of(text(from.line), &paper.layout, from.at);
        let goal = self.goal.unwrap_or(column);
        let begins = Place {
            line: from.line,
            at: row.text.start,
        };
        let to = if down {
            paper.below(begins, 1)
        } else {
            paper.above(begins, 1)
        };
        if to == begins || to.line < transcript.gone() {
            return false;
        }
        let at = paper
            .row_at(to)
            .at_column(text(to.line), &paper.layout, goal);
        self.go_to(transcript, Place { line: to.line, at });
        self.goal = Some(goal);
        true
    }

    /// The place in the transcript whose cell is in this row and column of the
    /// window, or the nearest one.
    pub fn place_in(&self, transcript: &Transcript, row: usize, column: usize) -> Place {
        let paper = self.paper(transcript);
        let row = paper.below(self.top(transcript), row);
        let text = transcript.line(row.line).map_or("", |l| l.text());
        let column = column.saturating_add(self.left);
        let at = paper.row_at(row).at_column(text, &paper.layout, column);
        transcript.settle(Place { line: row.line, at })
    }

    /// The same in the input, for a row of those that are shown.
    pub fn input_place_in(&self, input: &Input, row: usize, column: usize) -> usize {
        let layout = input.layout(self.size.columns, self.wraps.input);
        let text = input.edit().text();
        let nth = (self.input_first + row).saturating_sub(input.waiting().len());
        let mut last = None;
        for (n, row) in rows(text, layout).enumerate() {
            if !row.is_empty() {
                last = Some(row);
                if n >= nth {
                    break;
                }
            }
        }
        let column = column.saturating_add(self.input_left);
        last.map_or(0, |row| row.at_column(text, &layout, column))
    }

    /// Begins to mark at the cursor.
    pub fn set_mark(&mut self, input: Option<&Input>) {
        self.mark = Some(self.at);
        self.mark_lost = false;
        self.input_mark = input.map_or(0, |i| i.edit().cursor());
    }

    /// Takes the mark away, and says whether there was one.
    pub fn clear_mark(&mut self) -> bool {
        self.mark_lost = false;
        self.mark.take().is_some()
    }

    /// Whether a program took the mark away, and nobody marked anew, left the
    /// transcript or [cleared](Self::clear_mark) it since.
    pub fn is_mark_lost(&self) -> bool {
        self.mark_lost
    }

    pub fn has_mark(&self) -> bool {
        self.mark.is_some()
    }

    /// What is marked, which can be nothing.
    pub fn marked(&self, input: Option<&Input>) -> Option<Marked> {
        match (self.mark?, self.at) {
            (At::Transcript(a), At::Transcript(b)) => Some(Marked::Transcript(a.min(b)..a.max(b))),
            (At::Input, At::Input) => {
                let (a, b) = (self.input_mark, input?.edit().cursor());
                Some(Marked::Input(a.min(b)..a.max(b)))
            }
            _ => None,
        }
    }
}

/// The end of a line of the transcript.
pub(crate) fn end_of(transcript: &Transcript, line: u64) -> Place {
    let at = transcript.line(line).map_or(0, |l| l.text().len());
    Place { line, at }
}

/// Where a motion leads from `from`, which is a place.
fn moved(transcript: &Transcript, from: Place, motion: Motion) -> Place {
    let text = |line| transcript.line(line).map_or("", |l: Line<'_>| l.text());
    let (first, last) = (transcript.gone(), transcript.end().saturating_sub(1));
    let here = text(from.line);
    let line = from.line;
    match motion {
        Motion::Left if from.at > 0 => Place {
            line,
            at: cluster::before(here, from.at),
        },
        Motion::Left if line > first => end_of(transcript, line - 1),
        Motion::Right if from.at < here.len() => Place {
            line,
            at: cluster::next(here, from.at),
        },
        Motion::Right if line < last => Place {
            line: line + 1,
            at: 0,
        },
        Motion::Left | Motion::Right => from,
        Motion::WordLeft => (first..=line)
            .rev()
            .find_map(|line| {
                let word = words(text(line))
                    .take_while(|w| line < from.line || w.start < from.at)
                    .last()?;
                Some(Place {
                    line,
                    at: word.start,
                })
            })
            .unwrap_or(Place { line: first, at: 0 }),
        Motion::WordRight => (line..=last)
            .find_map(|line| {
                let word = words(text(line)).find(|w| line > from.line || w.start > from.at)?;
                Some(Place {
                    line,
                    at: word.start,
                })
            })
            .unwrap_or_else(|| end_of(transcript, last)),
        Motion::LineStart => Place { line, at: 0 },
        Motion::LineEnd => end_of(transcript, line),
        Motion::Start => Place { line: first, at: 0 },
        Motion::End => end_of(transcript, last),
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "a test fails by it")]
mod tests {
    use std::{format, string::String};

    use super::{Size, Wraps};
    use crate::{
        cluster::ASKED,
        limits,
        pad::Pad,
        picture::{Area, Form},
    };

    /// How many octets UAX #29 is asked about while this is done.
    fn asked(does: impl FnOnce()) -> usize {
        let before = ASKED.get();
        does();
        ASKED.get() - before
    }

    /// A click in the input and a picture of it look at the text a few times,
    /// and not at a character without an end once for each row that it has.
    /// Counted in octets, and not by the clock.
    #[test]
    fn a_click_takes_linear_time() {
        for rows in [35, 512] {
            for piece in ["a", "\u{301}", "🇦", "👩\u{200d}", "\u{600}", "\t"] {
                let size = Size { columns: 2, rows };
                let input = Some(limits::Input::PAD);
                let mut pad = Pad::new(limits::Transcript::PAD, input, size, Wraps::PAD).unwrap();
                let text = piece.repeat((64 << 10) / piece.len());
                pad.type_text(&text).unwrap();
                let click = asked(|| {
                    pad.point(Area::Input, 300, 1);
                });
                assert!(click <= 4 * text.len(), "{piece:?}: {click}");
                let picture = asked(|| {
                    let picture = pad.picture().unwrap();
                    for nth in 0..picture.input_height() {
                        let row = picture.input_row(nth).unwrap();
                        for piece in row.pieces() {
                            if let Form::Run(letters) = piece.form {
                                assert!(letters.count() <= 2);
                            }
                        }
                    }
                });
                assert!(picture <= 4 * text.len(), "{piece:?}: {picture}");
            }
        }
    }

    /// A row that begins in the middle of a character goes on as the whole text
    /// does.
    #[test]
    fn a_row_goes_on_in_a_character() {
        use crate::rows::{Layout, rows};
        // An emoji family is cut also before a joiner, and flags are among flags.
        let family = "👩\u{301}\u{200d}".repeat(40);
        let text = format!("{family}👩🇳🇱🇳🇱{}क\u{94d}क", "🇳🇱".repeat(40));
        for columns in 2..9 {
            let layout = Layout::new(columns, 0, true);
            let mut all = String::new();
            for row in rows(&text, layout) {
                for c in row.characters(&text, &layout) {
                    assert_eq!(c.at, all.len());
                    assert!(crate::cluster::is_boundary(&text, c.end()));
                    all += c.text;
                }
            }
            assert_eq!(all, text);
        }
    }
}
