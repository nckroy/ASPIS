// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A whole pad against a plain one, which keeps every line and works out every
//! row and every cell anew at each step. [`World::step`] does one thing to
//! both, and [`World::check`] compares all that can be seen: the window as it
//! is drawn from nothing, and as a drawer has it who is only told what is
//! different.
//!
//! The fuzz target `pad-content` uses this too.

use std::{collections::VecDeque, ops::Range};

use aspis_pad::{
    Refused,
    copied::Copied,
    edit::{Motion, Reach},
    limits::{self, ROW_PIECES},
    pad::{Done, Pad},
    picture::{Area, Cell, Form, Modes, Picture, Row, RowId},
    search::{Direction, Sought},
    shown::{Change, Shown},
    taste::{Action, KEYS, MARK, TAB_STOP, is_copied},
    transcript::{Kind, LARGEST, NotReplaced, Place, Span, Who},
    view::{At, Size, Wraps},
};

use super::{
    Choose, DIRTY, PIECES, boundaries, cells, floor,
    input::{MOTIONS, Model as Input, cleaned, plain_words, some_text},
    lines::{KINDS, Plain, Said, plain_lines, read, spans},
    octets, text,
};

/// What a world is made with.
#[derive(Clone, Copy, Debug)]
pub struct Setting {
    pub transcript: limits::Transcript,
    pub input: Option<limits::Input>,
    pub copied: usize,
    pub size: Size,
    pub wraps: Wraps,
}

impl Setting {
    /// Small rooms, so that every bound is reached.
    pub fn some(rng: &mut impl Choose) -> Self {
        let input = limits::Input {
            text: 60 + rng.below(256),
            waiting: 1 + rng.below(6),
            waiting_octets: 1 + rng.below(256),
            earlier: rng.below(6),
            earlier_octets: rng.below(256),
            undo: rng.below(20),
            undo_octets: rng.below(256),
        };
        Self {
            transcript: limits::Transcript {
                octets: LARGEST + 64 * rng.below(256),
                lines: 1 + rng.below(40),
            },
            input: (!rng.one_in(8)).then_some(input),
            copied: if rng.one_in(4) { 30 } else { 1 << 16 },
            size: some_size(rng),
            wraps: Wraps {
                transcript: rng.below(2) == 1,
                input: rng.below(4) != 3,
            },
        }
    }
}

fn some_size(rng: &mut impl Choose) -> Size {
    Size {
        // Now and then so wide that a row can need too many pieces.
        columns: if rng.one_in(6) {
            100 + rng.below(256)
        } else {
            rng.below(50)
        },
        rows: rng.below(14),
    }
}

/// What each step of a run reached, for a test that wants to know that it
/// tested something.
pub const KINDS_REACHED: &[&str] = &[
    "gone",
    "long-line",
    "replaced",
    "not-replaced",
    "held",
    "stands",
    "follows",
    "marked",
    "marked-in-input",
    "copied",
    "too-long",
    "cut",
    "found",
    "not-found",
    "too-many-wait",
    "read",
    "scrolled-sideways",
    "tall-input",
    "one-new-row",
    "rest-in-one-piece",
    "wide-at-the-edge",
    "only-read",
    "named",
    "mark-lost",
    "not-whole",
    "search-stopped",
];

/// A row of the transcript.
#[derive(Clone, Debug)]
struct Laid {
    line: usize,
    text: Range<usize>,
    ends: bool,
}

/// A place, its cell, and the character there. At a line's end there is none.
#[derive(Clone, Debug)]
struct Spot {
    line: usize,
    at: usize,
    end: usize,
    row: usize,
    column: usize,
    wide: usize,
}

/// What a column of a row shows, with what it means. The second column of a
/// wide character has no text.
type Column = Option<(String, Kind)>;

/// A row as it is drawn.
#[derive(Clone, Debug, PartialEq)]
struct Drawn {
    who: Who,
    gone: Option<u64>,
    columns: Vec<Column>,
    marked: Range<usize>,
    more: (bool, bool),
}

type Place2 = (usize, usize);

pub struct World {
    pub real: Pad,
    copied: Copied,
    shown: Shown,
    drawer: Drawer,
    pub reached: Vec<&'static str>,

    /// The plain one: every line that was ever written.
    lines: Vec<Plain>,
    key: u64,
    gone: usize,
    input: Option<Input>,
    room: usize,
    clipboard: String,
    columns: usize,
    rows: usize,
    wraps: Wraps,
    /// The first row that is shown begins here. None shows the end.
    top: Option<Place2>,
    left: usize,
    held: bool,
    at: Option<Place2>,
    goal: Option<usize>,
    mark: Option<Place2>,
    /// A program took the mark away.
    mark_lost: bool,
    input_mark: Option<usize>,
    input_rows: usize,
    input_first: usize,
    input_left: usize,
    sought: Option<(String, bool)>,
    /// Whether the next search is begun and left alone.
    leaves: bool,
    /// Whether one is.
    running: bool,
}

fn wide(text: &str) -> bool {
    cells(text, 9, 0, false)[1].2 == 2 && text != "\t"
}

/// Whether a character by itself can't be seen.
fn unseen(text: &str) -> bool {
    use unicode_width::UnicodeWidthStr;
    text != "\t" && text.width() == 0
}

/// Cells of one row: column, columns, text and meaning, all of them.
type Cells = Vec<(usize, usize, String, Kind)>;

/// The columns of a window on a row, and whether more is beside it.
fn window(all: &Cells, left: usize, columns: usize) -> (Vec<Column>, (bool, bool), bool) {
    let inside = |c: &&(usize, usize, String, Kind)| c.0 >= left && c.0 + c.1 <= left + columns;
    let mut shown: Vec<_> = all.iter().filter(inside).cloned().collect();
    // What a run can say: one letter for each column.
    let plain = |c: &(usize, usize, String, Kind)| {
        c.2 == "\t" || unseen(&c.2) || c.1 == 1 && c.2.chars().count() == 1
    };
    // Pieces, the last of which has all the rest.
    let mut pieces = 0;
    for nth in 0..shown.len() {
        let joins = nth > 0 && {
            let (a, b) = (&shown[nth - 1], &shown[nth]);
            plain(a) && plain(b) && a.3 == b.3 && a.0 + a.1 == b.0
        };
        pieces += usize::from(!joins);
        if pieces == ROW_PIECES + 1 {
            // The last piece is the one before this.
            let mut from = nth - 1;
            while from > 0 && {
                let (a, b) = (&shown[from - 1], &shown[from]);
                plain(a) && plain(b) && a.3 == b.3 && a.0 + a.1 == b.0
            } {
                from -= 1;
            }
            let end = shown.last().map(|c| c.0 + c.1).unwrap();
            let mut at = shown[from].0;
            let mut rest = Vec::new();
            for c in shown.drain(from..) {
                rest.extend((at..c.0).map(|n| (n, 1, " ".into(), Kind::Plain)));
                at = c.0 + c.1;
                let text = if plain(&c) { c.2 } else { MARK.into() };
                let blanks = if text == "\t" { c.0..c.0 } else { c.0 + 1..at };
                let columns = if text == "\t" { c.1 } else { 1 };
                rest.push((c.0, columns, text, Kind::Plain));
                rest.extend(blanks.map(|n| (n, 1, " ".into(), Kind::Plain)));
            }
            assert_eq!(at, end);
            shown.extend(rest);
            break;
        }
    }
    let mut row = vec![None; columns];
    for (column, wide, text, kind) in shown {
        let column = column - left;
        if text == "\t" {
            row[column..column + wide].fill(Some((" ".into(), kind)));
            continue;
        }
        row[column..column + wide].fill(Some((String::new(), kind)));
        let text = if unseen(&text) { MARK.into() } else { text };
        row[column] = Some((text, kind));
    }
    let more = (
        left > 0 && !all.is_empty(),
        all.iter().any(|c| c.0 + c.1 > left + columns),
    );
    (row, more, pieces > ROW_PIECES)
}

/// Draws a row from its pieces, and holds each to its promises.
fn draw(row: &Row<'_>, columns: usize) -> Drawn {
    let mut all = vec![None; columns];
    let mut end = 0;
    let mut count = 0;
    for piece in row.pieces() {
        assert!(piece.column >= end && piece.columns > 0);
        end = piece.column + piece.columns;
        assert!(end <= columns, "outside of the row");
        count += 1;
        match piece.form {
            Form::Run(letters) => {
                let letters: Vec<char> = letters.collect();
                assert_eq!(letters.len(), piece.columns);
                for (nth, c) in letters.into_iter().enumerate() {
                    all[piece.column + nth] = Some((c.into(), piece.kind));
                }
            }
            Form::One(text) => {
                assert!(piece.columns <= 2 && text.chars().count() <= limits::CLUSTER_CHARS);
                all[piece.column..end].fill(Some((String::new(), piece.kind)));
                all[piece.column] = Some((text.into(), piece.kind));
            }
        }
    }
    assert!(count <= ROW_PIECES);
    let marked = row.marked();
    Drawn {
        who: row.who(),
        gone: row.gone(),
        columns: all,
        marked: if marked.is_empty() { 0..0 } else { marked },
        more: (row.more_left(), row.more_right()),
    }
}

/// Somebody who draws a window by what is different, and has nothing else.
#[derive(Default)]
struct Drawer {
    rows: VecDeque<(i64, Drawn)>,
    top: i64,
    height: usize,
    input: Vec<Drawn>,
    cursor: Option<Cell>,
    modes: Option<Modes>,
}

impl Drawer {
    fn draw(&mut self, picture: &Picture<'_>, change: &Change) {
        let row = |nth: usize| draw(&picture.row(nth).unwrap(), picture.columns());
        let number = |nth: usize| change.number + nth as i64;
        self.rows.drain(..change.gone_above);
        self.rows.truncate(self.rows.len() - change.gone_below);
        for nth in change.new_above.clone().rev() {
            self.rows.push_front((number(nth), row(nth)));
        }
        for nth in change.new_below.clone() {
            self.rows.push_back((number(nth), row(nth)));
        }
        for nth in &change.again {
            assert_eq!(self.rows[*nth].0, number(*nth));
            self.rows[*nth].1 = row(*nth);
        }
        self.top = change.top;
        if change.height {
            self.height = picture.height();
        }
        if change.input {
            let input = 0..picture.input_height();
            self.input = input
                .map(|nth| draw(&picture.input_row(nth).unwrap(), picture.columns()))
                .collect();
        }
        if change.cursor {
            self.cursor = picture.cursor();
        }
        if change.modes {
            self.modes = Some(picture.modes());
        }
    }

    /// Whether it has what one has who draws the picture from nothing.
    fn check(&self, picture: &Picture<'_>) {
        for (nth, (number, drawn)) in self.rows.iter().enumerate() {
            assert_eq!(*number, self.rows[0].0 + nth as i64);
            assert!(number.abs() <= limits::ROW_NUMBERS);
            let row = picture.row(nth).unwrap();
            assert_eq!(*drawn, draw(&row, picture.columns()));
        }
        assert_eq!(self.rows.len(), picture.rows().len());
        if !self.rows.is_empty() {
            assert_eq!(
                self.top,
                self.rows[0].0 + picture.window().start as i64,
                "the row at the top"
            );
        }
        assert_eq!(self.height, picture.height());
        assert_eq!(self.input.len(), picture.input_height());
        for (nth, drawn) in self.input.iter().enumerate() {
            let row = picture.input_row(nth).unwrap();
            assert_eq!(*drawn, draw(&row, picture.columns()));
        }
        assert_eq!(self.cursor, picture.cursor());
        assert_eq!(self.modes, Some(picture.modes()));
    }
}

impl World {
    pub fn new(setting: Setting) -> Self {
        let input = setting.input.map(Input::new);
        let mut world = Self {
            real: Pad::new(
                setting.transcript,
                setting.input,
                setting.size,
                setting.wraps,
            )
            .unwrap(),
            copied: Copied::with_room(setting.copied),
            shown: Shown::new(),
            drawer: Drawer::default(),
            reached: Vec::new(),
            lines: Vec::new(),
            key: 0,
            gone: 0,
            input,
            room: setting.copied,
            clipboard: String::new(),
            columns: 0,
            rows: 0,
            wraps: setting.wraps,
            top: None,
            left: 0,
            held: false,
            at: None,
            goal: None,
            mark: None,
            mark_lost: false,
            input_mark: None,
            input_rows: 0,
            input_first: 0,
            input_left: 0,
            sought: None,
            leaves: false,
            running: false,
        };
        world.set_size(setting.size);
        world.fit();
        world
    }

    fn reach(&mut self, kind: &'static str) {
        if !self.reached.contains(&kind) {
            self.reached.push(kind);
        }
    }

    // The plain pad's rows and places.

    fn text(&self, line: usize) -> &str {
        &self.lines[line].text
    }

    /// Whether there is a row that says what is gone, which is row 0 then.
    fn note(&self) -> usize {
        usize::from(self.gone > 0)
    }

    /// Every row and every place of the transcript.
    fn paper(&self) -> (Vec<Laid>, Vec<Spot>) {
        let mut rows: Vec<Laid> = Vec::new();
        let mut spots = Vec::new();
        if self.gone > 0 {
            rows.push(Laid {
                line: self.gone - 1,
                text: 0..0,
                ends: true,
            });
        }
        for line in self.gone..self.lines.len() {
            let text = self.text(line);
            let all = cells(text, self.columns, 0, self.wraps.transcript);
            let first = rows.len();
            for (nth, (at, row, column)) in all.iter().enumerate() {
                let end = all.get(nth + 1).map_or(text.len(), |next| next.0);
                let c = &text[*at..end];
                let wide = match c {
                    "" => 0,
                    "\t" if self.wraps.transcript => {
                        (TAB_STOP - column % TAB_STOP).min(self.columns - column)
                    }
                    "\t" => TAB_STOP - column % TAB_STOP,
                    c => 1 + usize::from(wide(c)),
                };
                spots.push(Spot {
                    line,
                    at: *at,
                    end,
                    row: first + row,
                    column: *column,
                    wide,
                });
                if first + row == rows.len() {
                    rows.push(Laid {
                        line,
                        text: *at..*at,
                        ends: false,
                    });
                }
                rows[first + row].text.end = end;
            }
            rows.last_mut().unwrap().ends = true;
        }
        (rows, spots)
    }

    fn height(&self) -> usize {
        self.rows - self.input_rows.saturating_sub(1)
    }

    fn bottom(&self, rows: &[Laid]) -> usize {
        rows.len().saturating_sub(self.height())
    }

    /// Which row is at the top.
    fn top_row(&self, rows: &[Laid]) -> usize {
        let bottom = self.bottom(rows);
        let Some(top) = self.top else {
            return bottom;
        };
        let begins = |r: &Laid| (r.line, r.text.start) <= top;
        rows.iter().rposition(begins).unwrap_or(0).min(bottom)
    }

    fn set_top(&mut self, rows: &[Laid], to: usize) {
        self.top = (to < self.bottom(rows)).then(|| (rows[to].line, rows[to].text.start));
    }

    fn settle(&self, place: Place2) -> Place2 {
        if place.0 < self.gone || self.gone == self.lines.len() {
            (self.gone, 0)
        } else if place.0 >= self.lines.len() {
            let last = self.lines.len() - 1;
            (last, self.text(last).len())
        } else {
            (place.0, floor(self.text(place.0), place.1))
        }
    }

    fn leave(&mut self) {
        if self.at.take().is_some() {
            self.goal = None;
            self.mark = None;
            self.mark_lost = false;
            if !self.held {
                self.go_to_end();
            }
        }
    }

    fn go_to_end(&mut self) {
        self.top = None;
        self.left = 0;
    }

    /// Puts the cursor there, and the window so that it is seen.
    fn go_to(&mut self, place: Place2) -> bool {
        if self.gone == self.lines.len() {
            return false;
        }
        let place = self.settle(place);
        self.at = Some(place);
        self.goal = None;
        self.input_mark = None;
        self.show(place);
        true
    }

    fn show(&mut self, place: Place2) {
        let (rows, spots) = self.paper();
        let spot = spots.iter().find(|s| (s.line, s.at) == place).unwrap();
        let top = self.top_row(&rows);
        if spot.row < top {
            self.set_top(&rows, spot.row);
        } else if spot.row >= top + self.height() {
            self.set_top(&rows, spot.row + 1 - self.height());
        }
        if !self.wraps.transcript {
            if spot.column < self.left {
                self.left = spot.column;
            }
            // Both columns of a wide character are seen, and one of a tab.
            let tab = &self.text(spot.line)[spot.at..spot.end] == "\t";
            let wide = if tab { 1 } else { spot.wide.max(1) };
            while spot.column + wide > self.left + self.columns {
                self.left += 1;
            }
        }
    }

    fn most_left(&self) -> usize {
        if self.wraps.transcript {
            return 0;
        }
        let (rows, spots) = self.paper();
        let top = self.top_row(&rows);
        let shown = top..top + self.height();
        let widths = spots.iter().filter(|s| shown.contains(&s.row));
        let widest = widths.map(|s| s.column + s.wide).max().unwrap_or(0);
        (widest + 1).saturating_sub(self.columns)
    }

    // What is done to both.

    fn set_size(&mut self, size: Size) {
        self.columns = size
            .columns
            .clamp(limits::LEAST_COLUMNS, limits::MOST_COLUMNS);
        self.rows = size.rows.clamp(1, limits::MOST_ROWS);
    }

    fn input_cells(&self) -> Vec<(usize, usize, usize)> {
        let input = self.input.as_ref().unwrap();
        cells(&input.text, self.columns, self.indent(), self.wraps.input)
    }

    fn indent(&self) -> usize {
        let prompt = &self.input.as_ref().unwrap().prompt;
        let wide = cells(prompt, 9, 0, false).last().unwrap().2;
        wide.min(self.columns / 2)
    }

    fn fit(&mut self) {
        if let Some(input) = &self.input {
            let cells = self.input_cells();
            let waiting = input.waiting.len();
            let all = waiting + cells.last().unwrap().1 + 1;
            let spot = cells.iter().find(|c| c.0 == input.cursor).unwrap();
            let last = cells.iter().rfind(|c| c.1 == spot.1).unwrap();
            let (row, column) = (waiting + spot.1, spot.2);
            let next = cells.iter().map(|c| c.0).find(|at| *at > input.cursor);
            let c = &input.text[input.cursor..next.unwrap_or(input.cursor)];
            let two = !matches!(c, "" | "\n" | "\t") && wide(c);
            self.input_rows = all.min(1 + self.rows / 2);
            self.input_first = self.input_first.min(row);
            while row >= self.input_first + self.input_rows {
                self.input_first += 1;
            }
            self.input_first = self.input_first.min(all - self.input_rows);
            if !self.wraps.input {
                // Not further to the right than the row's end needs.
                let end = (last.2 + 1).saturating_sub(self.columns);
                self.input_left = self.input_left.min(column).min(end);
                while column + usize::from(two) >= self.input_left + self.columns {
                    self.input_left += 1;
                }
            }
        }
        let (rows, _) = self.paper();
        let top = self.top_row(&rows);
        self.set_top(&rows, top);
    }

    /// Something is written: `change` does it to the list of lines.
    fn output(&mut self, change: impl FnOnce(&mut Self)) {
        let (rows, _) = self.paper();
        let top = self.top_row(&rows);
        let top = rows.get(top).map_or((0, 0), |r| (r.line, r.text.start));
        let stands = self.held || self.at.is_some();
        change(self);
        self.gone = self.real.transcript().gone() as usize;
        if stands {
            self.top = Some(top);
        } else {
            self.go_to_end();
        }
        let (rows, _) = self.paper();
        let top = self.top_row(&rows);
        self.set_top(&rows, top);
        if let Some(at) = self.at {
            let now = self.settle(at);
            if now != at {
                self.goal = None;
            }
            self.at = Some(now);
            if self.gone == self.lines.len() {
                self.leave();
            }
        }
        self.mark = self.mark.map(|mark| self.settle(mark));
        self.reach(if stands { "stands" } else { "follows" });
        if self.gone > 0 {
            self.reach("gone");
        }
    }

    fn add(&mut self, who: Who, said: &[Said]) {
        self.output(|world| {
            let more = plain_lines(who, said, &mut world.key);
            if more.len() > 1 {
                world.reach("long-line");
            }
            world.lines.extend(more);
        });
    }

    pub fn write(&mut self, said: &[Said]) {
        let number = self.lines.len() as u64;
        assert_eq!(self.real.write(&spans(said)), number);
        self.add(Who::Program, said);
    }

    fn replace(&mut self, from: usize, new: &[Vec<Said>]) {
        let given: Vec<_> = new.iter().map(|l| spans(l)).collect();
        let given: Vec<&[Span]> = given.iter().map(Vec::as_slice).collect();
        let tail = &self.lines[from.min(self.lines.len())..];
        let expected = if from < self.gone {
            Err(NotReplaced::Gone)
        } else if from > self.lines.len() {
            Err(NotReplaced::NotThere)
        } else if tail.iter().any(|l| l.who != Who::Program) {
            Err(NotReplaced::NotIts)
        } else if tail.first().is_some_and(|l| l.continues) {
            Err(NotReplaced::Middle)
        } else {
            Ok(())
        };
        assert_eq!(self.real.replace(from as u64, &given), expected);
        if expected.is_err() {
            return self.reach("not-replaced");
        }
        // Nobody marked what is there now.
        if let (Some(at), Some(mark)) = (self.at, self.mark)
            && at.0.max(mark.0) >= from
        {
            self.mark = None;
            self.mark_lost = true;
            self.reach("mark-lost");
        }
        self.output(|world| {
            world.lines.truncate(from);
            for line in new {
                let more = plain_lines(Who::Program, line, &mut world.key);
                world.lines.extend(more);
            }
        });
        self.reach("replaced");
    }

    pub fn read(&mut self) {
        let line = self.real.read();
        let waits = self.input.as_mut().map(|i| &mut i.waiting);
        let ours = waits.filter(|w| !w.is_empty()).map(|w| w.remove(0));
        assert_eq!(line.as_deref(), ours.as_deref());
        if let Some(ours) = ours {
            let prompt = self.input.as_ref().unwrap().prompt.clone();
            let said = [prompt, ours].map(|t| Said {
                text: t.into(),
                kind: Kind::Plain,
                names: None,
            });
            self.add(Who::Person, &said);
            self.fit();
            self.reach("read");
        }
    }

    fn set_prompt(&mut self, prompt: &[u8]) {
        let line = String::from_utf8_lossy(prompt).replace('\t', " ");
        let line = cleaned(&line, false);
        let expected = match &mut self.input {
            None => Err(Refused::OnlyRead),
            Some(_) if line.len() > limits::PROMPT => Err(Refused::TooLong),
            Some(input) => {
                input.prompt = line;
                Ok(())
            }
        };
        assert_eq!(self.real.set_prompt(prompt), expected);
        if expected.is_ok() {
            self.fit();
        }
    }

    /// Changes the plain input line. If it is refused, nothing changed.
    fn change(
        &mut self,
        change: impl FnOnce(&mut Input) -> Result<bool, Refused>,
    ) -> Result<bool, Refused> {
        let input = self.input.as_mut().ok_or(Refused::OnlyRead)?;
        let before = input.changes;
        let done = change(input)?;
        let changed = input.changes != before;
        self.leave();
        if changed {
            self.input_mark = None;
        }
        self.fit();
        Ok(done)
    }

    /// Whatever a person does ends a search that is running, and says whether
    /// one was.
    fn stop_search(&mut self) -> bool {
        if self.running {
            self.reach("search-stopped");
        }
        std::mem::take(&mut self.running)
    }

    pub fn type_text(&mut self, text: &str) -> Result<(), Refused> {
        self.stop_search();
        let ours = self.change(|i| i.insert(&cleaned(text, false), true).map(|()| true));
        let ours = ours.map(|_| ());
        assert_eq!(self.real.type_text(text), ours);
        ours
    }

    fn copy(&mut self, text: &str) -> Result<bool, Refused> {
        if text.is_empty() {
            return Ok(false);
        }
        if text.len() > self.room {
            self.reach("too-long");
            return Err(Refused::TooLong);
        }
        self.clipboard = text.into();
        self.reach("copied");
        Ok(true)
    }

    /// The text between two places, with line ends where lines end.
    fn text_of(&self, a: Place2, b: Place2) -> String {
        let mut all = String::new();
        for line in a.0..=b.0 {
            let text = self.text(line);
            let from = if line == a.0 { a.1 } else { 0 };
            let to = if line == b.0 { b.1 } else { text.len() };
            all += &text[from..to];
            if line < b.0 && !self.lines[line].goes_on {
                all.push('\n');
            }
        }
        all
    }

    fn whole_end(&self, line: usize) -> Place2 {
        let end = (line..).find(|n| !self.lines[*n].goes_on).unwrap();
        (end, self.text(end).len())
    }

    fn input_range(&self) -> (usize, usize) {
        let input = self.input.as_ref().unwrap();
        match self.input_mark {
            Some(mark) => (mark.min(input.cursor), mark.max(input.cursor)),
            None => input.reach(Reach::ToLineEnd),
        }
    }

    fn remove(&mut self, from: usize, to: usize, copied: bool) -> Result<bool, Refused> {
        if from == to {
            return Ok(false);
        }
        if copied {
            let text = self.input.as_ref().unwrap().text[from..to].to_string();
            self.copy(&text)?;
        }
        self.change(|i| i.splice(from, to, "", false).map(|()| true))?;
        Ok(true)
    }

    fn go(&mut self, motion: Motion) -> bool {
        let Some(at) = self.at else {
            let Some(input) = &mut self.input else {
                return false;
            };
            let to = input.target(motion);
            let moved = to != input.cursor;
            input.go_to(to);
            self.fit();
            return moved;
        };
        let (_, spots) = self.paper();
        let places: Vec<Place2> = spots.iter().map(|s| (s.line, s.at)).collect();
        let nth = places.iter().position(|p| *p == at).unwrap();
        let (first, last) = (places[0], *places.last().unwrap());
        let words: Vec<Place2> = (self.gone..self.lines.len())
            .flat_map(|line| {
                let words = plain_words(self.text(line));
                words.into_iter().map(move |w| (line, w.0))
            })
            .collect();
        let to = match motion {
            Motion::Left => places[nth.saturating_sub(1)],
            Motion::Right => places[(nth + 1).min(places.len() - 1)],
            Motion::WordLeft => *words.iter().rfind(|w| **w < at).unwrap_or(&first),
            Motion::WordRight => *words.iter().find(|w| **w > at).unwrap_or(&last),
            Motion::LineStart => (at.0, 0),
            Motion::LineEnd => (at.0, self.text(at.0).len()),
            Motion::Start => first,
            Motion::End => last,
        };
        self.go_to(to);
        to != at
    }

    /// Up or down in the transcript.
    fn go_row(&mut self, down: bool) -> bool {
        let at = self.at.unwrap();
        let (rows, spots) = self.paper();
        let spot = spots.iter().find(|s| (s.line, s.at) == at).unwrap();
        let goal = self.goal.unwrap_or(spot.column);
        let to = if down {
            spot.row + 1
        } else if spot.row > self.note() {
            spot.row - 1
        } else {
            return false;
        };
        if to >= rows.len() {
            return false;
        }
        let place = self.nearest(&spots, to, goal);
        self.go_to(place);
        self.goal = Some(goal);
        true
    }

    /// The place in a row at a column or the last one before it.
    fn nearest(&self, spots: &[Spot], row: usize, column: usize) -> Place2 {
        let here = || spots.iter().filter(|s| s.row == row);
        let spot = here()
            .rfind(|s| s.column <= column)
            .or(here().next())
            .unwrap();
        (spot.line, spot.at)
    }

    fn enter_transcript(&mut self) -> bool {
        let (rows, _) = self.paper();
        let lowest = self.top_row(&rows) + self.height() - 1;
        match rows.get(lowest.min(rows.len().wrapping_sub(1))) {
            Some(row) => self.go_to((row.line, row.text.start)),
            None => false,
        }
    }

    fn scroll(&mut self, by: i64) -> bool {
        let (rows, _) = self.paper();
        let top = self.top_row(&rows);
        let to = (top as i64).saturating_add(by).max(0) as usize;
        self.set_top(&rows, to.min(self.bottom(&rows)));
        self.top_row(&rows) != top
    }

    fn act_plain(&mut self, action: Action, searched: bool) -> Result<Done, Refused> {
        let some = |moved: bool| Ok(Done::from(moved));
        let changed = Ok(Done::Changed);
        let inside = self.at.is_some();
        let typed = self.input.is_some();
        match action {
            Action::Enter | Action::IntoInput if inside => {
                self.leave();
                changed
            }
            Action::Enter => {
                self.change(|i| i.enter().map(|()| true))?;
                Ok(Done::Entered)
            }
            Action::NewLine => {
                self.change(|i| i.insert("\n", false).map(|()| true))?;
                changed
            }
            Action::Go(motion) => some(self.go(motion)),
            Action::Up if inside => some(self.go_row(false)),
            Action::Down if inside => {
                if !self.go_row(true) {
                    self.leave();
                }
                changed
            }
            Action::Up if !typed => some(self.enter_transcript()),
            Action::Down if !typed => some(false),
            Action::Up | Action::Down => {
                let layout =
                    aspis_pad::rows::Layout::new(self.columns, self.indent(), self.wraps.input);
                let moved = self.change(|i| i.vertical(layout, action == Action::Down))?;
                some(moved)
            }
            Action::Remove(_) | Action::Cut if inside || !typed => Err(Refused::OnlyRead),
            Action::Remove(reach) => {
                let (from, to) = self.input.as_ref().unwrap().reach(reach);
                some(self.remove(from, to, is_copied(reach))?)
            }
            Action::Cut => {
                let (from, to) = self.input_range();
                let done = self.remove(from, to, true)?;
                self.input_mark = None;
                if done {
                    self.reach("cut");
                }
                some(done)
            }
            Action::Copy if self.mark_lost => {
                self.mark_lost = false;
                Err(Refused::MarkLost)
            }
            Action::Copy => {
                let text = match (self.at, self.mark) {
                    (Some(at), Some(mark)) => self.text_of(at.min(mark), at.max(mark)),
                    (Some(at), None) => self.text_of(at, self.whole_end(at.0)),
                    (None, _) if !typed => return some(false),
                    (None, _) => {
                        let (from, to) = self.input_range();
                        self.input.as_ref().unwrap().text[from..to].into()
                    }
                };
                let done = self.copy(&text)?;
                (self.mark, self.input_mark) = (None, None);
                some(done)
            }
            Action::Paste if self.clipboard.is_empty() => some(false),
            Action::Paste => {
                let text = self.clipboard.clone();
                self.change(|i| i.insert(&text, false).map(|()| true))?;
                changed
            }
            Action::Undo => {
                let undone = self.change(|i| Ok(i.undo()))?;
                some(undone || inside)
            }
            Action::Again => {
                let Some((line, _)) = self.at else {
                    return some(self.change(Input::again)?);
                };
                if !typed {
                    return Err(Refused::OnlyRead);
                }
                let first = (self.gone..=line).rfind(|n| !self.lines[*n].continues);
                let Some(first) = first else {
                    self.reach("not-whole");
                    return Err(Refused::NotWhole);
                };
                let last = self.whole_end(line).0;
                let said: String = self.lines[first..=last]
                    .iter()
                    .map(|l| l.entered.as_str())
                    .collect();
                if said.is_empty() {
                    return some(false);
                }
                self.change(|i| i.insert(&said, false).map(|()| true))?;
                changed
            }
            Action::Pages(n) => {
                let page = (self.height() - 1).max(1) as i64;
                some(self.scroll(i64::from(n) * page))
            }
            Action::Lines(n) => some(self.scroll(n.into())),
            Action::Columns(n) => {
                let before = self.left;
                if n < 0 {
                    self.left = before.saturating_sub(n.unsigned_abs() as usize);
                } else {
                    let to = before + n as usize;
                    self.left = to.min(self.most_left()).max(before);
                }
                if self.left > 0 {
                    self.reach("scrolled-sideways");
                }
                some(self.left != before)
            }
            Action::Top => {
                self.top = Some((0, 0));
                self.fit();
                changed
            }
            Action::Bottom => {
                self.go_to_end();
                changed
            }
            Action::First => {
                self.top = Some((0, 0));
                self.fit();
                some(self.go_to((self.gone, 0)))
            }
            Action::Last => {
                self.go_to_end();
                some(self.go_to((self.lines.len(), 0)))
            }
            Action::IntoTranscript if inside => some(false),
            Action::IntoTranscript => some(self.enter_transcript()),
            Action::IntoInput => some(false),
            Action::Mark if inside => {
                self.mark = self.at;
                self.mark_lost = false;
                self.reach("marked");
                changed
            }
            Action::Mark => {
                self.input_mark = self.input.as_ref().map(|i| i.cursor);
                if typed {
                    self.reach("marked-in-input");
                }
                some(typed)
            }
            Action::Hold => {
                self.held = !self.held;
                if self.held {
                    self.reach("held");
                } else {
                    self.go_to_end();
                }
                changed
            }
            Action::SearchForward | Action::SearchBackward => Ok(if self.sought.is_some() {
                Done::Searches
            } else {
                Done::Nothing
            }),
            Action::Cancel | Action::Back => {
                let mark = self.mark.take().is_some() | self.input_mark.take().is_some();
                self.mark_lost = false;
                if !mark && inside && action == Action::Back {
                    self.leave();
                    return changed;
                }
                some(mark || searched && action == Action::Cancel)
            }
            Action::Complete => Ok(if inside || !typed {
                Done::Nothing
            } else {
                Done::Complete
            }),
            Action::Stop => Ok(Done::Stop),
        }
    }

    pub fn act(&mut self, action: Action) -> Result<Done, Refused> {
        let searched = self.stop_search();
        let ours = self.act_plain(action, searched);
        assert_eq!(self.real.act(action, &mut self.copied), ours, "{action:?}");
        match ours {
            Err(Refused::TooManyWait) => self.reach("too-many-wait"),
            Err(Refused::OnlyRead) => self.reach("only-read"),
            _ => {}
        }
        if ours == Ok(Done::Searches) {
            self.finish(if action == Action::SearchForward {
                Direction::Forward
            } else {
                Direction::Backward
            });
        }
        ours
    }

    /// Runs a search to its end, and looks for the text in the plain way. Or it
    /// is left as it begins, and [`check`](Self::check) sees whether it stops.
    fn finish(&mut self, direction: Direction) {
        let (text, exact) = self.sought.clone().unwrap();
        if std::mem::take(&mut self.leaves) {
            self.running = !text.is_empty() && self.gone < self.lines.len();
            return;
        }
        let fold = |c: &str| -> String {
            if exact {
                c.into()
            } else {
                c.chars().flat_map(char::to_lowercase).collect()
            }
        };
        let split = |text: &str| -> Vec<(usize, usize, String)> {
            let ends = boundaries(text);
            let two = ends.windows(2);
            two.map(|w| (w[0], w[1], fold(&text[w[0]..w[1]]))).collect()
        };
        let text: Vec<String> = split(&text).into_iter().map(|c| c.2).collect();
        // Every character, and none between two lines.
        let mut all = Vec::new();
        for line in self.gone..self.lines.len() {
            let here = split(self.text(line)).into_iter();
            all.extend(here.map(|(at, end, c)| Some((line, at, end, c))));
            if !self.lines[line].goes_on {
                all.push(None);
            }
        }
        let found = (0..all.len()).filter(|n| {
            !text.is_empty()
                && (0..text.len())
                    .all(|m| matches!(all.get(n + m), Some(Some((.., c))) if *c == text[m]))
        });
        let found = found.map(|n| {
            let first = all[n].as_ref().unwrap();
            let last = all[n + text.len() - 1].as_ref().unwrap();
            ((first.0, first.1), (last.0, last.2))
        });
        let found: Vec<_> = found.collect();
        let nearest = match (direction, self.at) {
            (Direction::Forward, None) => found.first(),
            (Direction::Forward, Some(at)) => found.iter().find(|f| f.0 > at),
            (Direction::Backward, None) => found.last(),
            (Direction::Backward, Some(at)) => found.iter().rfind(|f| f.0 < at),
        };
        let place = |p: Place2| Place {
            line: p.0 as u64,
            at: p.1,
        };
        let steps = 2 + self.lines.len();
        let sought = (0..steps)
            .map(|_| self.real.search_on())
            .find(|s| *s != Sought::More)
            .expect("a search ends");
        match nearest {
            Some(&(from, to)) => {
                assert_eq!(sought, Sought::Found(place(from)..place(to)));
                self.show(to);
                self.go_to(from);
                self.reach("found");
            }
            None => {
                assert_eq!(sought, Sought::Nothing);
                self.reach("not-found");
            }
        }
    }

    pub fn search(&mut self, text: &str, direction: Direction, exact: bool) {
        let clean = cleaned(text, false);
        let ours = self.real.search(text, direction, exact);
        if clean.len() > limits::SOUGHT {
            self.leaves = false;
            assert_eq!(ours, Err(Refused::TooLong));
            return;
        }
        assert_eq!(ours, Ok(Done::Searches));
        self.running = false;
        self.sought = Some((clean, exact));
        self.finish(direction);
    }

    fn resize(&mut self, size: Size) {
        self.real.resize(size);
        self.set_size(size);
        self.fit();
        self.left = self.left.min(self.most_left());
    }

    fn point(&mut self, area: Area, row: usize, column: usize) {
        self.stop_search();
        let done = self.real.point(area, row, column);
        let ours = match area {
            Area::Input if self.input.is_none() => false,
            Area::Input => {
                let cells = self.input_cells();
                let waiting = self.input.as_ref().unwrap().waiting.len();
                let nth = (self.input_first + row).saturating_sub(waiting);
                // The first row can have no place.
                let nth = nth.clamp(cells[0].1, cells.last().unwrap().1);
                let here = || cells.iter().filter(|c| c.1 == nth);
                let column = column + self.input_left;
                let cell = here().rfind(|c| c.2 <= column).or(here().next());
                let at = cell.unwrap().0;
                self.leave();
                self.input.as_mut().unwrap().go_to(at);
                self.fit();
                true
            }
            Area::Transcript => {
                let (rows, spots) = self.paper();
                if spots.is_empty() {
                    false
                } else {
                    let row = (self.top_row(&rows) + row).min(rows.len() - 1);
                    let place = if row < self.note() {
                        (self.gone, 0)
                    } else {
                        self.nearest(&spots, row, column + self.left)
                    };
                    self.go_to(place)
                }
            }
        };
        assert_eq!(done, Done::from(ours));
    }

    fn named(&self) -> Option<String> {
        let (line, at) = self.at?;
        let parts = &self.lines[line].parts;
        let part = parts
            .iter()
            .find(|p| (p.0..p.0 + p.1.len()).contains(&at))?;
        part.3.clone()
    }

    fn choose(&mut self) {
        self.stop_search();
        let named = self.named();
        assert_eq!(self.real.named(), named.as_deref());
        let ours = if self.input.is_none() {
            Err(Refused::OnlyRead)
        } else if let Some(name) = named {
            self.reach("named");
            self.change(|i| i.insert(&name, false).map(|()| true))
                .map(|_| Done::Changed)
        } else {
            Ok(Done::Nothing)
        };
        assert_eq!(self.real.choose(), ours);
    }

    /// One thing, whichever is chosen.
    pub fn step(&mut self, rng: &mut impl Choose) {
        match rng.below(16) {
            0..=3 => {
                let line = some_line(rng);
                self.write(&line);
            }
            4 => {
                let line = some_line(rng);
                let number = self.lines.len() as u64;
                assert_eq!(self.real.say(&spans(&line)), number);
                self.add(Who::Dm, &line);
            }
            5 => {
                let mut from = (self.lines.len() + 1).saturating_sub(rng.below(6));
                if let Some((line, _)) = self.at.filter(|_| rng.below(2) == 1) {
                    // Where somebody is, and may have marked.
                    from = line;
                }
                let new: Vec<_> = (0..rng.below(4)).map(|_| some_line(rng)).collect();
                self.replace(from, &new);
            }
            6 => self.read(),
            7 => {
                let prompt = octets(rng, 5);
                self.set_prompt(&prompt);
            }
            8 => {
                let text = if rng.one_in(8) {
                    *rng.pick(DIRTY)
                } else {
                    *rng.pick(PIECES)
                };
                let _ = self.type_text(text);
            }
            9 => {
                // As much as fits, so that rows and bounds are reached.
                let text = some_text(rng);
                let _ = self.type_text(&text);
            }
            10 => {
                let size = some_size(rng);
                self.resize(size);
            }
            11 => {
                let text = self.some_sought(rng);
                let direction = if rng.below(2) == 0 {
                    Direction::Forward
                } else {
                    Direction::Backward
                };
                let exact = rng.below(2) == 1;
                self.leaves = rng.one_in(3);
                self.search(&text, direction, exact);
            }
            12 => {
                let area = if rng.below(4) == 3 {
                    Area::Input
                } else {
                    Area::Transcript
                };
                let (row, column) = (rng.below(16), rng.below(60));
                self.point(area, row, column);
            }
            13 if rng.below(4) == 3 => self.choose(),
            14 if self.lines.get(self.gone).is_some_and(|l| l.continues) => {
                // The rest of a line whose beginning is gone.
                let _ = self.act(Action::First);
                let _ = self.act(Action::Again);
            }
            _ => {
                let action = some_action(rng);
                if matches!(action, Action::SearchForward | Action::SearchBackward) {
                    self.leaves = rng.one_in(3);
                }
                let _ = self.act(action);
            }
        }
        self.check();
    }

    /// A text that is there, most of the time.
    fn some_sought(&self, rng: &mut impl Choose) -> String {
        let count = self.lines.len() - self.gone;
        if count == 0 || rng.one_in(4) {
            return text(rng, 2);
        }
        let line = self.gone + rng.below(count);
        let text = self.text(line);
        let from = floor(text, rng.below(256).min(text.len()));
        let to = floor(text, (from + 1 + rng.below(12)).min(text.len()));
        let mut sought = text[from..to.max(from)].to_string();
        if self.lines[line].goes_on && rng.below(2) == 1 {
            // Over the cut.
            let from = floor(text, text.len() - 1);
            let next = self.text(line + 1);
            sought = text[from..].to_string() + &next[..floor(next, 5)];
        }
        match rng.below(3) {
            0 => sought.to_uppercase(),
            1 => sought.to_lowercase(),
            _ => sought,
        }
    }

    /// Compares all that can be seen.
    pub fn check(&mut self) {
        if !self.running {
            assert_eq!(self.real.search_on(), Sought::Nothing, "it was stopped");
        }
        assert_eq!(self.real.view().is_mark_lost(), self.mark_lost);
        // The transcript, which `tests/transcript.rs` looks at more closely.
        let transcript = self.real.transcript();
        assert_eq!(transcript.gone() as usize, self.gone);
        assert_eq!(transcript.end() as usize, self.lines.len());
        if let Some(last) = self.lines.last().filter(|_| self.lines.len() > self.gone) {
            let line = transcript.line(self.lines.len() as u64 - 1).unwrap();
            assert_eq!(read(line), *last);
        }
        if let (Some(ours), Some(input)) = (&self.input, self.real.input()) {
            ours.check(input, 0);
        }
        assert_eq!(self.copied.text(), self.clipboard);
        let at = self.at.map_or(At::Input, |(line, at)| {
            At::Transcript(Place {
                line: line as u64,
                at,
            })
        });
        assert_eq!(self.real.view().at(), at);
        assert_eq!(self.real.named(), self.named().as_deref());

        let (rows, spots) = self.paper();
        let top = self.top_row(&rows);
        let shown = top..rows.len().min(top + self.height());
        let picture = self.real.picture().unwrap();
        assert_eq!(picture.height(), self.height());
        assert_eq!(picture.window().len(), shown.len());
        let above = top.min(limits::BEYOND);
        assert_eq!(picture.window().start, above);
        let below = (rows.len() - shown.end).min(limits::BEYOND);
        assert_eq!(picture.rows().len(), above + shown.len() + below);
        let mut reached = Vec::new();
        for (nth, number) in (top - above..shown.end + below).enumerate() {
            let real = picture.row(nth).unwrap();
            let drawn = draw(&real, self.columns);
            let (ours, rest, edge) = self.row(&rows, &spots, number);
            assert_eq!(drawn, ours, "row {number}");
            let laid = &rows[number];
            let id = if number < self.note() {
                RowId::Gone(self.gone as u64)
            } else {
                RowId::Line {
                    key: self.lines[laid.line].key,
                    at: laid.text.start,
                }
            };
            assert_eq!(real.id(), Some(id));
            if rest {
                reached.push("rest-in-one-piece");
            }
            if edge {
                reached.push("wide-at-the-edge");
            }
        }
        let mut cursor = self.at.and_then(|at| {
            let spot = spots.iter().find(|s| (s.line, s.at) == at).unwrap();
            let column = spot.column.checked_sub(self.left)?;
            let inside = shown.contains(&spot.row) && column < self.columns;
            let tab = &self.text(spot.line)[spot.at..spot.end] == "\t";
            let wide = if tab { 1 } else { spot.wide.max(1) };
            inside.then(|| Cell {
                area: Area::Transcript,
                row: spot.row - top,
                column,
                columns: wide.min(self.columns - column),
            })
        });
        let modes = Modes {
            input: self.input.is_some(),
            held: self.held,
            line: rows.get(top).map_or(0, |r| r.line.max(self.gone)) as u64,
            left: self.left,
        };
        assert_eq!(picture.modes(), modes);

        assert_eq!(picture.input_height(), self.input_rows);
        if let Some(input) = &self.input {
            let cells = self.input_cells();
            for nth in 0..self.input_rows {
                let real = draw(&picture.input_row(nth).unwrap(), self.columns);
                let row = self.input_first + nth;
                let waits = row < input.waiting.len();
                assert_eq!(picture.is_waiting(nth), waits);
                assert_eq!(real, self.input_row(&cells, row));
            }
            if self.at.is_none() {
                let spot = cells.iter().position(|c| c.0 == input.cursor).unwrap();
                let (at, row, column) = cells[spot];
                let end = cells.get(spot + 1).map_or(at, |c| c.0);
                let c = &input.text[at..end];
                let two = !matches!(c, "" | "\n" | "\t") && wide(c);
                let column = column - self.input_left;
                cursor = Some(Cell {
                    area: Area::Input,
                    row: input.waiting.len() + row - self.input_first,
                    column,
                    columns: (1 + usize::from(two)).min(self.columns - column),
                });
            }
        }
        assert_eq!(picture.cursor(), cursor);
        if self.input_rows > 1 {
            reached.push("tall-input");
        }

        let change = self.shown.tell(&picture).unwrap();
        if change.rows() == 1 && change.gone_above == 1 && change.moved {
            reached.push("one-new-row");
        }
        self.drawer.draw(&picture, &change);
        self.drawer.check(&picture);
        assert!(self.shown.tell(&picture).unwrap().is_empty());
        for kind in reached {
            self.reach(kind);
        }
    }

    /// A row of the transcript in the window's columns, whether its last piece
    /// has more than one meaning, and whether a wide character is cut.
    fn row(&self, rows: &[Laid], spots: &[Spot], number: usize) -> (Drawn, bool, bool) {
        let mut drawn = Drawn {
            who: Who::Dm,
            gone: None,
            columns: vec![None; self.columns],
            marked: 0..0,
            more: (false, false),
        };
        if number < self.note() {
            drawn.gone = Some(self.gone as u64);
            return (drawn, false, false);
        }
        let line = &self.lines[rows[number].line];
        let here: Vec<&Spot> = spots.iter().filter(|s| s.row == number).collect();
        let kind = |at: usize| {
            let part = line.parts.iter().rfind(|p| p.0 <= at);
            part.map_or(Kind::Plain, |p| p.2)
        };
        let all: Cells = here
            .iter()
            .filter(|s| s.end > s.at)
            .map(|s| (s.column, s.wide, line.text[s.at..s.end].into(), kind(s.at)))
            .collect();
        let rest;
        (drawn.columns, drawn.more, rest) = window(&all, self.left, self.columns);
        drawn.who = line.who;
        // Each place between the two ends is marked, and its cells with it. A
        // line's end has one if the line ends there.
        if let (Some(a), Some(b)) = (self.at, self.mark) {
            let marked: Vec<usize> = here
                .iter()
                .filter(|s| (a.min(b)..a.max(b)).contains(&(s.line, s.at)))
                .filter(|s| s.end > s.at || !line.goes_on)
                .flat_map(|s| s.column..s.column + s.wide.max(1))
                .collect();
            drawn.marked = self.inside(&marked, self.left);
        }
        let edge = self.left + self.columns;
        let cut = all
            .iter()
            .any(|c| c.2 != "\t" && c.1 == 2 && (c.0 + 1 == self.left || c.0 + 1 == edge));
        (drawn, rest, cut)
    }

    /// Columns that are one piece, as far as they are in the window.
    fn inside(&self, columns: &[usize], left: usize) -> Range<usize> {
        let inside = |c: &usize| (left..left + self.columns).contains(c);
        let columns: Vec<_> = columns.iter().copied().filter(inside).collect();
        match (columns.first(), columns.last()) {
            (Some(first), Some(last)) => {
                assert_eq!(columns.len(), last - first + 1);
                first - left..last - left + 1
            }
            _ => 0..0,
        }
    }

    fn input_row(&self, cells: &[(usize, usize, usize)], row: usize) -> Drawn {
        let input = self.input.as_ref().unwrap();
        let (mut all, mut left): (Cells, _) = (Vec::new(), 0);
        let mut marked = Vec::new();
        let line = |text: &str, all: &mut Cells, columns: usize| {
            let places = super::cells(text, 9, 0, false);
            for two in places.windows(2) {
                let wide = two[1].2 - two[0].2;
                if two[1].2 > columns {
                    break;
                }
                let c = &text[two[0].0..two[1].0];
                all.push((two[0].2, wide, c.into(), Kind::Plain));
            }
        };
        if let Some(waits) = input.waiting.get(row) {
            line(waits, &mut all, usize::MAX);
        } else {
            left = self.input_left;
            let row = row - input.waiting.len();
            if row == 0 {
                line(&input.prompt, &mut all, self.indent());
            }
            for (nth, (at, r, column)) in cells.iter().enumerate() {
                if *r != row {
                    continue;
                }
                let end = cells.get(nth + 1).map_or(*at, |c| c.0);
                let c = &input.text[*at..end];
                let columns = match c {
                    "" | "\n" => 1,
                    "\t" if self.wraps.input => {
                        (TAB_STOP - column % TAB_STOP).min(self.columns - column)
                    }
                    "\t" => TAB_STOP - column % TAB_STOP,
                    c => 1 + usize::from(wide(c)),
                };
                if !matches!(c, "" | "\n") {
                    all.push((*column, columns, c.into(), Kind::Plain));
                }
                let range = self
                    .input_mark
                    .map_or(0..0, |m| m.min(input.cursor)..m.max(input.cursor));
                if range.contains(at) {
                    marked.extend(*column..column + columns);
                }
            }
        }
        let (columns, more, _) = window(&all, left, self.columns);
        Drawn {
            who: Who::Person,
            gone: None,
            columns,
            marked: self.inside(&marked, left),
            more,
        }
    }
}

/// A line of a program's: a few words, many spans, or many wide characters, and
/// now and then one that is longer than a stored line may be.
pub fn some_line(rng: &mut impl Choose) -> Vec<Said> {
    let kind = rng.below(24);
    let (spans, pieces) = match kind {
        0 => (100, 3),
        1 => (3, 200),
        _ => (4, 8),
    };
    let mut line: Vec<Said> = (0..rng.below(spans))
        .map(|_| Said {
            text: octets(rng, pieces),
            kind: *rng.pick(&KINDS),
            names: match rng.below(6) {
                0 => Some(octets(rng, 2)),
                1 => Some(text(rng, 3).into()),
                _ => None,
            },
        })
        .collect();
    if kind == 2 {
        let piece = rng.pick(PIECES);
        line.push(Said {
            text: piece.repeat(4_200 / piece.len() + rng.below(20)).into(),
            kind: *rng.pick(&KINDS),
            names: Some(b"/a/name".into()),
        });
    }
    line
}

/// One of the table's, or one of dm's function keys.
fn some_action(rng: &mut impl Choose) -> Action {
    const OTHERS: [Action; 11] = [
        Action::Mark,
        Action::Mark,
        Action::Copy,
        Action::Copy,
        Action::Cut,
        Action::Cut,
        Action::Paste,
        Action::Undo,
        Action::Again,
        Action::Hold,
        Action::IntoTranscript,
    ];
    match rng.below(8) {
        0..=2 => rng.pick(KEYS).2,
        3..=5 => *rng.pick(&OTHERS),
        6 => Action::Go(*rng.pick(&MOTIONS)),
        _ => {
            let n = *rng.pick(&[1, -1, 2, -2, 7, -7, 1_000, i32::MAX, i32::MIN]);
            *rng.pick(&[Action::Lines(n), Action::Pages(n), Action::Columns(n)])
        }
    }
}
