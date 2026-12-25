// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a pad shows of a table: lines of spans, in columns.
//!
//! - **It is made from what a pipe would have,** so the two can't say different
//!   things, and nothing of a server's gets here unwritten.
//! - A header, blanks between the columns, and a total. A last filter's lines
//!   are aligned too, without a header.
//! - A name that would need quotes in a line stands in its `"…"`, so it can be
//!   typed back.
//! - So does a text that could pass for something else: for two columns, for none,
//!   and at the beginning of a line for something that ASPIS says there
//!   ([`BEGINS`]). **So a line that begins so is never another's,** also where a
//!   text is the only column.
//! - Other text is shown as it is. What nobody can see is shown as `@:1b`, and
//!   an `@` before a `:` or another `@` twice, so that `@:1b` always means that
//!   octet (K3).
//! - The widths follow from the first rows (K16). **A value that is wider is
//!   never cut:** its line runs on.
//!
//! No kind of text has a color of its own: that is dm's to choose.

use alloc::{string::String, vec::Vec};
use core::iter::repeat_n;

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::{
    NoMemory,
    check::Asked,
    limits::{CLUSTER, SIZED_OCTETS, SIZED_ROWS},
    pipe::{End, Record, print},
    table::{Column, Holds},
    taste::{BEGINS, GAP, LACKS, WIDEST},
    when::Moment,
    written::{Piece, Unread, decoded, escape, pieces, plain, word},
};

/// What a part of a line means. `aspis-pad` has the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Dim,
    Strong,
    Heading,
    Warning,
    Error,
    Command,
    Path,
    Object,
}

/// A part of a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub text: String,
    pub kind: Kind,
    /// What it names, as it can be typed. Choosing the span puts this into the
    /// input line, and runs nothing.
    pub names: Option<String>,
}

impl Span {
    pub fn new(text: String, kind: Kind) -> Self {
        Span {
            text,
            kind,
            names: None,
        }
    }
}

/// A line on the screen, without its end.
pub type Line = Vec<Span>;

/// A copy of a text.
pub(crate) fn copy(text: &str) -> Result<String, NoMemory> {
    let mut to = String::new();
    to.try_reserve_exact(text.len())?;
    to.push_str(text);
    Ok(to)
}

pub(crate) fn push<T>(to: &mut Vec<T>, one: T) -> Result<(), NoMemory> {
    to.try_reserve(1)?;
    to.push(one);
    Ok(())
}

/// How many columns of a pad a text takes, counted as a pad counts them
/// (`aspis_pad::cluster::width`): each character that a person sees takes one or
/// two, and one that can't be seen alone takes one. A character of more than
/// [`CLUSTER`] code points counts as several.
pub fn width(text: &str) -> usize {
    let mut width = 0;
    for mut rest in text.graphemes(true) {
        while !rest.is_empty() {
            #[cfg(any(test, feature = "steps"))]
            crate::steps::count();
            let end = rest.char_indices().nth(CLUSTER);
            let (one, more) = rest.split_at(end.map_or(rest.len(), |(at, _)| at));
            width += one.width().clamp(1, 2);
            rest = more;
        }
    }
    width
}

/// Somebody else's text as a person may see it: one line, that drives nothing
/// and joins nothing beside it. No two texts are shown the same.
pub fn shown(text: &[u8]) -> Result<String, NoMemory> {
    let mut to = String::new();
    to.try_reserve(text.len())?;
    let mut all = pieces(text).peekable();
    while let Some(piece) = all.next() {
        match piece {
            Piece::Sign('@')
                if matches!(
                    all.peek(),
                    Some(Piece::Sign('@') | Piece::Itself(':') | Piece::Octet(_))
                ) =>
            {
                print(&mut to, format_args!("@@"))?;
            }
            Piece::Itself(c) | Piece::Sign(c) => print(&mut to, format_args!("{c}"))?,
            Piece::Octet(octet) => {
                for c in escape(octet) {
                    print(&mut to, format_args!("{c}"))?;
                }
            }
        }
    }
    Ok(to)
}

/// Whether a text could pass for more than one, for none, or, if it stands first
/// in its line, for something that ASPIS says.
fn is_doubtful(text: &str, is_first: bool) -> bool {
    let begins = |c: char| BEGINS.contains(c) || c.is_ascii_digit();
    text.is_empty()
        || text.contains("  ")
        || text.starts_with([' ', '"'])
        || text.ends_with(' ')
        || is_first && text.starts_with(begins)
}

/// A date as short as it can be: the time alone for one of today.
fn short(moment: Moment, now: Option<Moment>) -> Result<String, NoMemory> {
    let mut to = String::new();
    let Moment { date, time } = moment;
    match now {
        Some(now) if now.date == date => print(&mut to, format_args!("{time}"))?,
        _ => print(&mut to, format_args!("{date} {time}"))?,
    }
    Ok(to)
}

/// What the screen has to know beside the rows.
#[derive(Clone, Copy, Debug, Default)]
pub struct Around<'a> {
    /// The date and the time, if the node has them. Dates of today are shorter.
    pub now: Option<Moment>,
    /// The directory in which the entries are that a table shows, as it was
    /// typed. A path that is chosen begins with it.
    pub directory: &'a [u8],
}

/// Rows that come one after another, as lines for a pad.
pub struct Screen<'a> {
    columns: Vec<&'static Column>,
    around: Around<'a>,
    header: bool,
    counts: Option<(&'static str, &'static str)>,
    /// The first rows, which wait until the widths are known, and how many
    /// octets they have.
    waiting: Vec<Line>,
    octets: usize,
    widths: Option<Vec<usize>>,
    rows: u64,
}

impl<'a> Screen<'a> {
    /// The table of a command that stands alone.
    pub fn table(asked: &Asked, around: Around<'a>) -> Result<Self, NoMemory> {
        let columns = crate::filter::columns(core::slice::from_ref(asked))?;
        let rows = crate::check::rows(asked.command, |option| asked.has(option));
        Ok(Screen {
            // A command that prints no table has no names for its lines.
            header: !asked.columns.is_empty() && !asked.has("nhd"),
            counts: rows.and_then(|rows| rows.counts),
            ..Self::lines(columns, around)
        })
    }

    /// The lines of a last filter, with the columns that
    /// [`filter::columns`](crate::filter::columns) gives.
    pub fn lines(columns: Vec<&'static Column>, around: Around<'a>) -> Self {
        Screen {
            columns,
            around,
            header: false,
            counts: None,
            waiting: Vec::new(),
            octets: 0,
            widths: None,
            rows: 0,
        }
    }

    /// Takes a row, and gives the lines that can be shown now.
    pub fn row(&mut self, record: &Record) -> Result<Vec<Line>, NoMemory> {
        self.rows = self.rows.saturating_add(1);
        let row = self.cells(record)?;
        if self.widths.is_some() {
            let mut lines = Vec::new();
            push(&mut lines, self.aligned(row)?)?;
            return Ok(lines);
        }
        self.octets = self.octets.saturating_add(record.as_str().len());
        push(&mut self.waiting, row)?;
        if self.waiting.len() < SIZED_ROWS && self.octets < SIZED_OCTETS {
            return Ok(Vec::new());
        }
        self.begin()
    }

    /// The last lines. The total is there only if all rows came.
    pub fn end(&mut self, end: End) -> Result<Vec<Line>, NoMemory> {
        let mut lines = if self.widths.is_none() {
            self.begin()?
        } else {
            Vec::new()
        };
        if let Some((one, several)) = self.counts
            && end == End::Complete
        {
            let mut total = String::new();
            let word = if self.rows == 1 { one } else { several };
            print(&mut total, format_args!("{} {word}", self.rows))?;
            let mut line = Vec::new();
            push(&mut line, Span::new(total, Kind::Plain))?;
            push(&mut lines, line)?;
        }
        Ok(lines)
    }

    /// Works out the widths, and gives the header and the rows that waited.
    fn begin(&mut self) -> Result<Vec<Line>, NoMemory> {
        let waiting = core::mem::take(&mut self.waiting);
        let mut header = Vec::new();
        if self.header && !waiting.is_empty() {
            for column in &self.columns {
                push(&mut header, Span::new(copy(column.name)?, Kind::Heading))?;
            }
        }
        let first = (!header.is_empty()).then_some(header);
        let rows = || first.iter().chain(&waiting);
        self.widths = Some(widths(rows())?);
        let mut lines = Vec::new();
        lines.try_reserve_exact(rows().count())?;
        for row in first.into_iter().chain(waiting) {
            lines.push(self.aligned(row)?);
        }
        Ok(lines)
    }

    fn aligned(&self, row: Line) -> Result<Line, NoMemory> {
        aligned(row, self.widths.as_deref().unwrap_or(&[]))
    }

    fn cells(&self, record: &Record) -> Result<Line, NoMemory> {
        let mut row = Vec::new();
        for (n, field) in record.fields().enumerate() {
            let column = self.columns.get(n).copied();
            push(&mut row, self.cell(column, field, n == 0)?)?;
        }
        Ok(row)
    }

    /// What is shown of a field. `is_first` says that its line begins with it.
    fn cell(
        &self,
        column: Option<&'static Column>,
        field: &str,
        is_first: bool,
    ) -> Result<Span, NoMemory> {
        if field == LACKS && column.is_some_and(|column| column.may_lack) {
            return Ok(Span::new(copy(field)?, Kind::Dim));
        }
        let text = match decoded(field) {
            Ok(text) => text,
            Err(Unread::NoMemory) => return Err(NoMemory),
            // A record is in the written form. If it weren't, this shows it.
            Err(Unread::At(_)) => return Ok(Span::new(quoted(field)?, Kind::Error)),
        };
        let holds = column.map_or(Holds::Text, |column| column.holds);
        match holds {
            Holds::Name | Holds::Path => {
                let (kind, names) = if holds == Holds::Path {
                    (Kind::Path, word(&self.path(&text)?)?)
                } else {
                    (Kind::Plain, word(&text)?)
                };
                let shown = match plain(&text) {
                    Some(plain) => copy(plain)?,
                    None => quoted(field)?,
                };
                Ok(Span {
                    text: shown,
                    kind,
                    names: Some(names),
                })
            }
            Holds::Time => match Moment::read(&text) {
                Some(moment) => Ok(Span::new(short(moment, self.around.now)?, Kind::Plain)),
                None => other(&text, field, is_first),
            },
            Holds::Id => Ok(Span {
                text: shown(&text)?,
                kind: Kind::Object,
                names: Some(word(&text)?),
            }),
            Holds::Text => other(&text, field, is_first),
            // ASPIS's own.
            Holds::Own | Holds::Word | Holds::Number => Ok(Span::new(shown(&text)?, Kind::Plain)),
        }
    }

    /// The path of an entry in the directory that is shown.
    fn path(&self, name: &[u8]) -> Result<Vec<u8>, NoMemory> {
        let directory = match self.around.directory {
            _ if name.starts_with(b"/") => &[],
            directory => directory,
        };
        let between: &[u8] = match directory.last() {
            None | Some(b'/') => &[],
            Some(_) => b"/",
        };
        let mut path = Vec::new();
        path.try_reserve_exact(directory.len() + between.len() + name.len())?;
        for part in [directory, between, name] {
            path.extend_from_slice(part);
        }
        Ok(path)
    }
}

/// What `-tab` shows: a line just as a pipe gets it.
pub fn as_in_a_pipe(record: &Record) -> Result<Line, NoMemory> {
    let mut line = Vec::new();
    push(&mut line, Span::new(copy(record.as_str())?, Kind::Plain))?;
    Ok(line)
}

/// Somebody else's text, in quotes if it is doubtful. `field` is its written
/// form.
fn other(text: &[u8], field: &str, is_first: bool) -> Result<Span, NoMemory> {
    let mut text = shown(text)?;
    if is_doubtful(&text, is_first) {
        text = quoted(field)?;
    }
    Ok(Span::new(text, Kind::Plain))
}

/// A field in `"…"`. It is written so that this is the same word.
fn quoted(field: &str) -> Result<String, NoMemory> {
    let mut to = String::new();
    print(&mut to, format_args!("\"{field}\""))?;
    Ok(to)
}

/// The width of each column but the last, which needs none.
pub(crate) fn widths<'r>(rows: impl Iterator<Item = &'r Line>) -> Result<Vec<usize>, NoMemory> {
    let mut widths: Vec<usize> = Vec::new();
    for row in rows {
        let but_last = row.len().saturating_sub(1);
        for (n, cell) in row.iter().take(but_last).enumerate() {
            let wide = width(&cell.text).min(WIDEST);
            match widths.get_mut(n) {
                Some(widest) => *widest = wide.max(*widest),
                None => push(&mut widths, wide)?,
            }
        }
    }
    Ok(widths)
}

/// A row with blanks between its cells. Nothing stands behind the last one.
pub(crate) fn aligned(row: Line, widths: &[usize]) -> Result<Line, NoMemory> {
    let mut line = Vec::new();
    line.try_reserve_exact(row.len() * 2)?;
    let last = row.len().saturating_sub(1);
    for (n, cell) in row.into_iter().enumerate() {
        let wide = width(&cell.text);
        line.push(cell);
        if n < last {
            let to = widths.get(n).copied().unwrap_or(0);
            let count = to.saturating_sub(wide) + GAP;
            let mut blanks = String::new();
            blanks.try_reserve_exact(count)?;
            blanks.extend(repeat_n(' ', count));
            line.push(Span::new(blanks, Kind::Plain));
        }
    }
    Ok(line)
}
