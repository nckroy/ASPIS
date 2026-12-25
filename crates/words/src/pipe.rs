// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What goes from one command to the next: plain text, a line for each row, with
//! a tab between two fields.
//!
//! - **A [`Record`] is one line, and nothing in it can forge another line or
//!   another column.** A field is written as [`written`](crate::written) says,
//!   and there is no other way to make a record.
//! - No field is left out. One without a value is `-`.
//! - A header, blanks that align, and a total are for the screen alone.
//! - Dates are `2026-12-24T14:02:11Z`, sizes are in octets, IDs are whole, and a
//!   state is its interface's own word.
//! - **Nothing is ever cut silently.** A line that is too long is an error, and
//!   the text's [`End`] says whether all of it came.

use alloc::string::String;
use core::fmt::{self, Write as _};

use aspis_object_id::ObjectId;

use crate::{
    NoMemory,
    limits::{ROW, WAITING},
    table::{Column, Holds},
    taste::LACKS,
    when::Moment,
    written::write,
};

/// What a row has in one column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field<'a> {
    /// No value.
    Lacks,
    /// A name, a path or a text of somebody else's: any octets.
    Octets(&'a [u8]),
    /// One of an interface's words, which this program knows.
    Word(&'static str),
    /// A number, a size in octets, or a value for which this program has no
    /// word.
    Number(u64),
    Time(Moment),
    Id(ObjectId),
}

impl Field<'_> {
    /// Whether a column can have this. If not, a command has made a mistake.
    fn fits(&self, column: &Column) -> bool {
        match self {
            Field::Lacks => column.may_lack,
            Field::Octets(_) => {
                matches!(column.holds, Holds::Name | Holds::Path | Holds::Text)
            }
            Field::Word(_) => matches!(column.holds, Holds::Word | Holds::Text | Holds::Name),
            Field::Number(_) => {
                matches!(column.holds, Holds::Number | Holds::Word | Holds::Text)
            }
            Field::Time(_) => column.holds == Holds::Time,
            Field::Id(_) => matches!(column.holds, Holds::Id | Holds::Word),
        }
    }
}

/// Why a line can't be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    NoMemory,
    /// It is longer than [`ROW`].
    Long,
    /// The command gave this column something that it can't have.
    Column(&'static str),
}

impl From<NoMemory> for Unfit {
    fn from(_: NoMemory) -> Self {
        Unfit::NoMemory
    }
}

/// A line in a pipe, without its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record(String);

impl Record {
    /// A row with the columns that were asked for. `of` says what it has in
    /// each.
    pub fn row<'a>(
        columns: &[&'static Column],
        of: impl Fn(&'static Column) -> Field<'a>,
    ) -> Result<Self, Unfit> {
        let mut text = String::new();
        for (n, column) in columns.iter().enumerate() {
            if n > 0 {
                push(&mut text, "\t")?;
            }
            let field = of(column);
            if !field.fits(column) {
                return Err(Unfit::Column(column.name));
            }
            add(&mut text, field)?;
        }
        Record(text).checked()
    }

    /// A line of a command that prints no table. **Behind a filter it is shown as
    /// it is,** so whoever writes one puts others' names and texts into it as
    /// [`word`](crate::written::word) has them.
    pub fn text(line: &[u8]) -> Result<Self, Unfit> {
        let mut text = String::new();
        add(&mut text, Field::Octets(line))?;
        Record(text).checked()
    }

    pub(crate) fn numbers(numbers: impl Iterator<Item = u64>) -> Result<Self, Unfit> {
        let mut text = String::new();
        for (n, number) in numbers.enumerate() {
            if n > 0 {
                push(&mut text, "\t")?;
            }
            add(&mut text, Field::Number(number))?;
        }
        Record(text).checked()
    }

    /// This line with a number as its first field.
    pub(crate) fn numbered(&self, number: u64) -> Result<Self, Unfit> {
        let mut text = Self::numbers(core::iter::once(number))?.0;
        push(&mut text, "\t")?;
        push(&mut text, &self.0)?;
        Record(text).checked()
    }

    fn checked(self) -> Result<Self, Unfit> {
        if self.0.len() > ROW {
            return Err(Unfit::Long);
        }
        Ok(self)
    }

    /// A line that was made as a record before.
    pub(crate) fn again(line: &str) -> Result<Self, NoMemory> {
        let mut text = String::new();
        push(&mut text, line)?;
        Ok(Record(text))
    }

    /// The line. `-tab` shows just this.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Its fields as they are written.
    pub fn fields(&self) -> impl Iterator<Item = &str> + Clone {
        self.0.split('\t')
    }
}

fn push(to: &mut String, text: &str) -> Result<(), NoMemory> {
    to.try_reserve(text.len())?;
    to.push_str(text);
    Ok(())
}

fn add(to: &mut String, field: Field<'_>) -> Result<(), Unfit> {
    // Somebody else's text may be long, and more than fits is an error anyway.
    if let Field::Octets(text) = field
        && text.len() > ROW
    {
        return Err(Unfit::Long);
    }
    match field {
        Field::Lacks => push(to, LACKS)?,
        Field::Octets(text) => write(text, to)?,
        Field::Word(word) => write(word.as_bytes(), to)?,
        Field::Number(number) => print(to, format_args!("{number}"))?,
        Field::Time(moment) => print(to, format_args!("{moment}"))?,
        Field::Id(id) => print(to, format_args!("{id}"))?,
    }
    Ok(())
}

/// A text that says when there is no memory for more of it.
struct Grows<'a>(&'a mut String);

impl fmt::Write for Grows<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        push(self.0, text).map_err(|NoMemory| fmt::Error)
    }
}

/// Puts a text of ours at the end of another.
pub(crate) fn print(to: &mut String, text: fmt::Arguments<'_>) -> Result<(), NoMemory> {
    Grows(to).write_fmt(text).map_err(|fmt::Error| NoMemory)
}

/// How a text ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// All of it came.
    Complete,
    /// Its writer failed or was stopped. **Whoever counts or sorts it then says
    /// nothing,** since a wrong number looks like a right one.
    Cut,
}

/// What stands between two commands: a few lines that one wrote and the other
/// hasn't taken yet, up to [`WAITING`] octets.
#[derive(Debug, Default)]
pub struct Pipe {
    text: String,
    /// Where the first line begins that nobody took.
    from: usize,
    end: Option<End>,
    unread: bool,
}

/// What came of a line for a pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    Taken,
    /// There is no room yet. Give it again.
    Full,
    /// Nobody reads any more, so the writer can end.
    Unread,
}

/// What a reader gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Taken {
    Record(Record),
    /// Nothing is there yet.
    Waits,
    End(End),
}

impl Pipe {
    pub fn new() -> Self {
        Self::default()
    }

    fn waiting(&self) -> usize {
        self.text.len().saturating_sub(self.from)
    }

    /// Whether any line fits.
    pub fn has_room(&self) -> bool {
        self.waiting() + ROW < WAITING
    }

    pub fn put(&mut self, record: &Record) -> Result<Put, NoMemory> {
        if self.unread || self.end.is_some() {
            return Ok(Put::Unread);
        }
        let len = record.0.len() + 1;
        if self.waiting() + len > WAITING {
            return Ok(Put::Full);
        }
        // What was taken goes once it is as long as what can wait. So a line is
        // moved once at most, and there are never more than twice as many
        // octets.
        if self.from >= WAITING {
            self.text.drain(..self.from);
            self.from = 0;
        }
        self.text.try_reserve(len)?;
        self.text.push_str(&record.0);
        self.text.push('\n');
        Ok(Put::Taken)
    }

    /// Says how the text ends. The first word on it counts.
    pub fn finish(&mut self, end: End) {
        self.end.get_or_insert(end);
    }

    pub fn take(&mut self) -> Result<Taken, NoMemory> {
        let rest = self.text.get(self.from..).unwrap_or("");
        let Some((line, _)) = rest.split_once('\n') else {
            return Ok(self.end.map_or(Taken::Waits, Taken::End));
        };
        let record = Record::again(line)?;
        self.from += line.len() + 1;
        Ok(Taken::Record(record))
    }

    /// The reader wants no more. What waits goes.
    pub fn close(&mut self) {
        self.unread = true;
        self.text = String::new();
        self.from = 0;
    }

    /// Whether its reader wants no more.
    pub fn is_unread(&self) -> bool {
        self.unread
    }

    /// How its text ended, if it did.
    pub fn end(&self) -> Option<End> {
        self.end
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests;
