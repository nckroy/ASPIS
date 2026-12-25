// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A text with line ends, laid out in rows of cells.
//!
//! **Every place in the text has a cell,** the end of each line too, since the
//! text cursor stands there. So a line that fills its row to the last cell is
//! followed by an empty row.

use core::ops::Range;

use crate::{
    cluster::{self, Cluster, Ends},
    limits::{LEAST_COLUMNS, MOST_COLUMNS},
};

/// How a text is laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    columns: usize,
    indent: usize,
    wraps: bool,
}

impl Layout {
    /// - `columns` is brought between [`LEAST_COLUMNS`] and [`MOST_COLUMNS`].
    /// - `indent` is how many cells of the first row something else has, a
    ///   prompt: at most half of them.
    /// - `wraps` says whether a line goes on in the next row at the edge.
    ///   Otherwise it runs on past it.
    pub fn new(columns: usize, indent: usize, wraps: bool) -> Self {
        let columns = columns.clamp(LEAST_COLUMNS, MOST_COLUMNS);
        Self {
            columns,
            indent: indent.min(columns / 2),
            wraps,
        }
    }

    /// The same for a text that runs on past the edge, with nothing before it.
    pub fn unwrapped(&self) -> Self {
        Self::new(self.columns, 0, false)
    }

    pub fn columns(&self) -> usize {
        self.columns
    }

    /// The cells before the text in the first row.
    pub fn indent(&self) -> usize {
        self.indent
    }

    /// The columns of one character that begins in `column`, or none if it
    /// belongs in the next row.
    fn fit(&self, text: &str, column: usize) -> Option<usize> {
        let (columns, _) = cluster::columns(text, column);
        self.fit_in(text, column, columns)
    }

    fn fit_in(&self, text: &str, column: usize, columns: usize) -> Option<usize> {
        if !self.wraps {
            return Some(columns);
        }
        let left = self.columns.saturating_sub(column);
        match text {
            // A tab ends at the edge at the latest.
            "\t" if left > 0 => Some(columns.min(left)),
            _ => (columns <= left).then_some(columns),
        }
    }
}

/// A row of a text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Its octets in the text, without a line end.
    pub text: Range<usize>,
    /// The column that it begins in.
    pub column: usize,
    /// Whether its line ends here. If not, the place at the end of `text` is
    /// the next row's first.
    pub ends: bool,
    /// Where the character of UAX #29 ends that this row begins in, if it is cut
    /// there. So nobody who looks at a row has to look for that end again, which
    /// can be a whole text away.
    whole: usize,
}

impl Row {
    /// The one row of a line of so many octets that runs on past the edge.
    pub(crate) fn of_line(octets: usize) -> Self {
        Self {
            text: 0..octets,
            column: 0,
            ends: true,
            whole: 0,
        }
    }

    /// Whether it holds no place: the first row, if the prompt leaves no room
    /// for the first character.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty() && !self.ends
    }

    /// Whether the cell of the place `at` is in this row.
    pub fn holds(&self, at: usize) -> bool {
        self.text.contains(&at) || self.ends && self.text.end == at
    }

    /// The columns before the place `at`, which this row holds.
    pub fn column_of(&self, text: &str, layout: &Layout, at: usize) -> usize {
        self.places(text, layout)
            .take_while(|(place, _)| *place <= at)
            .last()
            .map_or(self.column, |(_, column)| column)
    }

    /// The place in this row whose cell has this column, or the nearest one.
    pub fn at_column(&self, text: &str, layout: &Layout, column: usize) -> usize {
        self.places(text, layout)
            .take_while(|(_, begins)| *begins <= column)
            .last()
            .map_or(self.text.start, |(place, _)| place)
    }

    /// The column behind all characters of this row that end at `at` or before.
    /// Unlike in [`column_of`](Self::column_of), `at` may be the row's end
    /// also if the line goes on in the next one.
    pub fn columns_to(&self, text: &str, layout: &Layout, at: usize) -> usize {
        self.characters(text, layout)
            .take_while(|c| c.end() <= at)
            .last()
            .map_or(self.column, |c| c.column + c.columns)
    }

    /// How wide the text cursor is at the place `at`: as its character, but one
    /// cell on a tab and at a line's end.
    pub fn cursor_columns(&self, text: &str, layout: &Layout, at: usize) -> usize {
        self.characters(text, layout)
            .find(|c| c.at >= at)
            .filter(|c| c.text != "\t")
            .map_or(1, |c| c.columns)
    }

    /// The row's characters, each where it stands.
    pub fn characters<'a>(&self, text: &'a str, layout: &Layout) -> Characters<'a> {
        Characters {
            ends: self.walk(text),
            text,
            until: self.text.end,
            layout: *layout,
            column: self.column,
        }
    }

    /// The walk over the text, from where this row begins.
    fn walk<'a>(&self, text: &'a str) -> Ends<'a> {
        Ends::resume(text, self.text.start, self.whole)
    }

    /// Each place that this row holds, with its column.
    fn places<'a>(
        &self,
        text: &'a str,
        layout: &'a Layout,
    ) -> impl Iterator<Item = (usize, usize)> + 'a {
        let row = self.clone();
        let mut ends = self.walk(text);
        let mut place = Some((row.text.start, row.column));
        core::iter::from_fn(move || {
            let (at, column) = place.filter(|(at, _)| row.holds(*at))?;
            place = ends.next().map(|end| {
                let c = text.get(at..end).unwrap_or("");
                (end, column + layout.fit(c, column).unwrap_or(1))
            });
            Some((at, column))
        })
    }
}

/// See [`Row::characters`].
#[derive(Clone)]
pub struct Characters<'a> {
    text: &'a str,
    until: usize,
    layout: Layout,
    ends: Ends<'a>,
    column: usize,
}

impl<'a> Iterator for Characters<'a> {
    type Item = Cluster<'a>;

    fn next(&mut self) -> Option<Cluster<'a>> {
        let at = self.ends.at();
        if at >= self.until {
            return None;
        }
        let end = self.ends.next()?;
        let text = self.text.get(at..end)?;
        let column = self.column;
        let (columns, unseen) = cluster::columns(text, column);
        // It is in this row, so it fits.
        let columns = self.layout.fit_in(text, column, columns).unwrap_or(1);
        self.column = column.saturating_add(columns);
        Some(Cluster {
            at,
            text,
            column,
            columns,
            unseen,
        })
    }
}

/// See [`rows`].
#[derive(Clone)]
pub struct Rows<'a> {
    text: &'a str,
    layout: Layout,
    /// What is after the last row.
    ends: Ends<'a>,
    column: usize,
    done: bool,
}

/// The rows of a text, at least one. Going through all of them takes time
/// linear in the text.
pub fn rows(text: &str, layout: Layout) -> Rows<'_> {
    Rows {
        text,
        layout,
        ends: Ends::from(text, 0),
        column: layout.indent,
        done: false,
    }
}

impl Iterator for Rows<'_> {
    type Item = Row;

    fn next(&mut self) -> Option<Row> {
        if self.done {
            return None;
        }
        let start = self.ends.at();
        let whole = self.ends.whole();
        let begins = core::mem::take(&mut self.column);
        let mut column = begins;
        loop {
            let at = self.ends.at();
            let mut after = self.ends.clone();
            let next = after.next().and_then(|end| self.text.get(at..end));
            // A line end needs a cell too.
            let c = next.filter(|c| *c != "\n");
            let ends = match self.layout.fit(c.unwrap_or(" "), column) {
                Some(columns) if c.is_some() => {
                    column += columns;
                    self.ends = after;
                    continue;
                }
                Some(_) => {
                    self.done = next.is_none();
                    self.ends = after;
                    true
                }
                None => false,
            };
            return Some(Row {
                text: start..at,
                column: begins,
                ends,
                whole,
            });
        }
    }
}
