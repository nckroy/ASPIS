// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What Tab does: which part of a line stands under the cursor, and what the
//! choices make of it.
//!
//! **It asks nobody anything.** [`under`] says what is wanted. Names of commands
//! and the like it knows from the table. For a server or an entry of a directory
//! somebody else asks, and hands what came to [`put`].
//!
//! - It replaces the whole word up to the cursor, so a name comes out in quotes
//!   if it needs them, wherever they have to begin. **Whatever is put in reads
//!   back as the name that was chosen.**
//! - A quote that it opens it closes too. The cursor then stands before the
//!   closing one, and the next Tab goes on from there.
//! - In the middle of a word it does nothing.
//! - A part of the line before the cursor that can't be read gives nothing
//!   either: Enter says what is wrong with it.

use alloc::{string::String, vec::Vec};
use core::ops::Range;

use aspis_names::name::is_entry_name;

use crate::{
    NoMemory,
    check::{excludes, find, is_server, rows, wants},
    fault::What,
    letters::is_blank,
    limits::{CHOICES, LINE},
    parse::{Kind as Typed, Quote, Word, parse_cut},
    table::{Command, Kind, Opt, Place, Table},
    written::{in_double, quoted, word},
};

/// What can stand under the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    Command,
    Option,
    /// One of the words that an option takes.
    OneOf,
    Column,
    Topic,
    /// A server's name, or `kernel`.
    Server,
    /// An entry of the directory [`Under::directory`].
    Entry,
}

/// What stands under the cursor, as far as it was typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Under {
    pub wanted: Wanted,
    /// The octets of the line that a choice replaces.
    pub at: Range<usize>,
    /// What they say.
    typed: Vec<u8>,
    /// How much of that stays in front: a directory, other columns, or `-`.
    front: usize,
    quote: Option<Quote>,
    /// The choices that the table has.
    known: Vec<&'static str>,
}

impl Under {
    /// The directory whose entries are wanted, as it was typed: up to its last
    /// `/`, and empty for the working directory.
    pub fn directory(&self) -> &[u8] {
        self.typed.get(..self.front).unwrap_or(&[])
    }

    /// How the name begins that is wanted.
    pub fn begins(&self) -> &[u8] {
        self.typed.get(self.front..).unwrap_or(&[])
    }

    /// The choices, unless somebody has to ask for them.
    pub fn known(&self) -> Option<&[&'static str]> {
        let asks = matches!(self.wanted, Wanted::Server | Wanted::Entry);
        (!asks).then_some(&self.known)
    }
}

/// A name that somebody else found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice<'a> {
    pub name: &'a [u8],
    /// Whether it is a directory, so that a path can go on below it.
    pub is_directory: bool,
}

/// What Tab does to the line, and what it shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Put {
    pub change: Option<Change>,
    /// The choices as they can be typed, in the order of their octets, if there
    /// is more than one.
    pub shown: Vec<String>,
    /// How many more there are.
    pub more: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The octets of the line that go.
    pub at: Range<usize>,
    pub text: String,
    /// Where the cursor stands then, in octets of `text`.
    pub cursor: usize,
}

/// Looks at what stands under the cursor, or nothing if Tab has nothing to do
/// there. The cursor is a place in octets.
pub fn under(line: &str, cursor: usize, table: &'static Table) -> Result<Option<Under>, NoMemory> {
    let Some((before, after)) = line.split_at_checked(cursor) else {
        return Ok(None);
    };
    let cut = match parse_cut(before) {
        Ok(cut) => cut,
        Err(fault) if fault.what == What::NoMemory => return Err(NoMemory),
        Err(_) => return Ok(None),
    };
    // Behind the cursor the word has to end. If a quote is open, that may be
    // its end.
    let last = cut.line.commands.last();
    let word = last
        .and_then(|command| command.words.last())
        .filter(|_| cut.touches);
    let quote = word.and_then(|word| word.quote);
    let (after, closes) = match quote {
        Some(Quote::Single) if cut.open => (after.strip_prefix('\'').unwrap_or(after), true),
        Some(Quote::Double) if cut.open => (after.strip_prefix('"').unwrap_or(after), true),
        _ => (after, false),
    };
    let end = line.len() - after.len();
    let ends = match after.chars().next() {
        None => true,
        Some(c) => (is_blank(c) || c == '|') && (!closes || end > cursor),
    };
    if !ends || cut.in_comment {
        return Ok(None);
    }

    let mut typed = Vec::new();
    if let Some(word) = word {
        typed.try_reserve_exact(word.text.len())?;
        typed.extend_from_slice(&word.text);
    }
    let mut under = Under {
        wanted: Wanted::Command,
        at: word.map_or(cursor, |word| word.at.start)..end,
        typed,
        front: 0,
        quote,
        known: Vec::new(),
    };
    let words = last.map_or(&[][..], |command| &command.words);
    // Those before the one under the cursor.
    let had = words.len() - usize::from(cut.touches);
    let words = words.get(..had).unwrap_or(&[]);
    let Some((name, words)) = words.split_first() else {
        let place = match last.and_then(|command| command.pipe) {
            Some(_) => Place::Behind,
            None => Place::First,
        };
        // A command's name stands without quotes.
        let mut fitting = table.commands.iter().filter(|c| c.place == place);
        let found = quote.is_none() && under.know(fitting.by_ref().map(|c| c.name))?;
        return Ok(found.then_some(under));
    };
    let Some(command) = find(&name.text, table) else {
        return Ok(None);
    };
    let is_there = match had_before(command, words) {
        (_, _, Some(kind)) => under.value(kind, table, command, words)?,
        (options, _, None) if word.is_some_and(|word| word.kind == Typed::Option) => {
            under.wanted = Wanted::Option;
            under.front = 1;
            let fits = |option: &&'static Opt| {
                let is_free =
                    |had: &&'static Opt| had.name != option.name && !excludes(had, option);
                let mut had = given(command, words);
                options == 0 && words.is_empty()
                    || wants(option).is_none() && had.all(|had| is_free(&had))
            };
            under.know(command.all_options().filter(fits).map(|o| o.name))?
        }
        (_, arguments, None) => match command.argument(arguments) {
            Some(argument) => under.value(argument.kind, table, command, words)?,
            None => false,
        },
    };
    Ok(is_there.then_some(under))
}

/// How many options and arguments stand in `words`, and what the next word is
/// if the last one is an option that takes a value. Options that there aren't
/// count for nothing.
fn had_before(command: &'static Command, words: &[Word]) -> (usize, usize, Option<Kind>) {
    let (mut options, mut arguments, mut next) = (0, 0, None);
    for word in words {
        #[cfg(any(test, feature = "steps"))]
        crate::steps::count();
        if next.take().is_some() {
            continue;
        }
        if word.kind == Typed::Option {
            options += 1;
            next = option(command, word).and_then(|option| option.value);
        } else {
            arguments += 1;
        }
    }
    (options, arguments, next.map(|(_, kind)| kind))
}

fn option(command: &'static Command, word: &Word) -> Option<&'static Opt> {
    #[cfg(any(test, feature = "steps"))]
    crate::steps::count();
    let name = word.text.strip_prefix(b"-")?;
    command.option(str::from_utf8(name).ok()?)
}

/// The options in `words`.
fn given<'w>(
    command: &'static Command,
    words: &'w [Word],
) -> impl Iterator<Item = &'static Opt> + 'w {
    let mut is_value = false;
    words.iter().filter_map(move |word| {
        if core::mem::take(&mut is_value) || word.kind != Typed::Option {
            return None;
        }
        let option = option(command, word)?;
        is_value = option.value.is_some();
        Some(option)
    })
}

impl Under {
    /// Keeps the names that begin as it was typed, and says that something is
    /// wanted.
    fn know(&mut self, names: impl Iterator<Item = &'static str>) -> Result<bool, NoMemory> {
        for name in names {
            if name.as_bytes().starts_with(self.begins()) {
                self.known.try_reserve(1)?;
                self.known.push(name);
            }
        }
        Ok(true)
    }

    /// What of this kind is wanted here, and whether Tab can do something.
    fn value(
        &mut self,
        kind: Kind,
        table: &'static Table,
        command: &'static Command,
        words: &[Word],
    ) -> Result<bool, NoMemory> {
        let behind = |sign: u8| {
            let last = self.typed.iter().rposition(|c| *c == sign);
            last.map_or(0, |at| at + 1)
        };
        match kind {
            Kind::Path => {
                self.front = behind(b'/');
                self.wanted = Wanted::Entry;
                Ok(true)
            }
            // Any other starts where the link is, and not here.
            Kind::Target if self.typed.starts_with(b"/") => {
                self.front = behind(b'/');
                self.wanted = Wanted::Entry;
                Ok(true)
            }
            Kind::Server => {
                self.wanted = Wanted::Server;
                Ok(true)
            }
            Kind::OneOf(names) => {
                self.wanted = Wanted::OneOf;
                self.know(names.iter().copied())
            }
            Kind::Topic => {
                self.wanted = Wanted::Topic;
                let commands = table.commands.iter().map(|command| command.name);
                self.know(commands.chain(table.topics.iter().copied()))
            }
            Kind::Columns => {
                self.front = behind(b',');
                self.wanted = Wanted::Column;
                let has = |name: &str| given(command, words).any(|option| option.name == name);
                let Some(rows) = rows(command, has) else {
                    return Ok(false);
                };
                // Each column stands once.
                let front = self.front;
                let named = |name: &str| {
                    let named = self.typed.get(..front).unwrap_or(&[]);
                    named.split(|c| *c == b',').any(|had| {
                        #[cfg(any(test, feature = "steps"))]
                        crate::steps::count();
                        had == name.as_bytes()
                    })
                };
                let free = rows.columns.iter().filter(|column| !named(column.name));
                let mut names = Vec::new();
                names.try_reserve(rows.columns.len())?;
                names.extend(free.map(|column| column.name));
                self.know(names.into_iter())
            }
            Kind::Target
            | Kind::Entry
            | Kind::Text
            | Kind::Sought
            | Kind::Number { .. }
            | Kind::DateAndTime
            | Kind::Since => Ok(false),
        }
    }

    /// Whether this can be a choice: it begins as it was typed, and is a name
    /// that a command takes.
    fn takes(&self, name: &[u8]) -> bool {
        let is_name = match self.wanted {
            Wanted::Entry => is_entry_name(name),
            Wanted::Server => is_server(name),
            _ => true,
        };
        is_name && name.starts_with(self.begins())
    }

    /// The word for a name that was chosen, whole or in part, and where its text
    /// ends in it. What was typed in quotes stays in them.
    fn word(&self, name: &[u8]) -> Result<(String, usize), NoMemory> {
        let mut text = Vec::new();
        text.try_reserve_exact(self.front + name.len() + 1)?;
        text.extend_from_slice(self.directory());
        text.extend_from_slice(name);
        let word = match (self.wanted, self.quote) {
            // It has none.
            (Wanted::Option, _) => String::from_utf8(text).unwrap_or_default(),
            (_, None) => word(&text)?,
            (_, Some(Quote::Single)) => quoted(&text)?,
            (_, Some(Quote::Double)) => in_double(&text)?,
        };
        let is_quoted = self.wanted != Wanted::Option && word.starts_with(['\'', '"']);
        let end = word.len() - usize::from(is_quoted);
        Ok((word, end))
    }
}

/// What Tab makes of the choices for what stands under the cursor of `line`.
/// Those that don't begin as it was typed, or are no names, don't count.
pub fn put(line: &str, under: &Under, choices: &[Choice<'_>]) -> Result<Put, NoMemory> {
    let mut fitting: Vec<Choice<'_>> = Vec::new();
    fitting.try_reserve_exact(choices.len())?;
    fitting.extend(choices.iter().filter(|choice| under.takes(choice.name)));
    fitting.sort_unstable_by_key(|choice| (choice.name, choice.is_directory));
    fitting.dedup_by_key(|choice| choice.name);
    let (Some(first), Some(last)) = (fitting.first(), fitting.last()) else {
        return Ok(Put::default());
    };

    let mut put = Put::default();
    let is_one = fitting.len() == 1;
    if !is_one {
        let shown = fitting.len().min(CHOICES);
        put.more = fitting.len() - shown;
        put.shown.try_reserve_exact(shown)?;
        for choice in fitting.iter().take(shown) {
            let mut name = word(choice.name)?;
            if choice.is_directory {
                name.try_reserve(1)?;
                name.push('/');
            }
            put.shown.push(name);
        }
    }
    // They are in order, so what the first and the last share, all do.
    let same = shared(first.name, last.name);
    if !is_one && same.len() <= under.begins().len() {
        return Ok(put);
    }

    let (mut text, mut cursor) = if is_one && first.is_directory {
        let mut name = Vec::new();
        name.try_reserve_exact(same.len() + 1)?;
        name.extend_from_slice(same);
        name.push(b'/');
        under.word(&name)?
    } else {
        under.word(same)?
    };
    if is_one && !first.is_directory {
        cursor = text.len();
        // Another column can follow with a comma.
        if under.wanted != Wanted::Column && under.at.end == line.len() {
            text.try_reserve(1)?;
            text.push(' ');
            cursor += 1;
        }
    }
    // A line that is too long couldn't be read any more.
    let stays = line
        .get(..under.at.start)
        .into_iter()
        .chain(line.get(under.at.end..));
    let length: usize = stays.map(|part| part.chars().count()).sum();
    if length + text.chars().count() <= LINE {
        put.change = Some(Change {
            at: under.at.clone(),
            text,
            cursor,
        });
    }
    Ok(put)
}

/// The same for the choices that the table has.
pub fn put_known(line: &str, under: &Under) -> Result<Put, NoMemory> {
    let mut choices = Vec::new();
    choices.try_reserve_exact(under.known.len())?;
    choices.extend(under.known.iter().map(|name| Choice {
        name: name.as_bytes(),
        is_directory: false,
    }));
    put(line, under, &choices)
}

/// What two names have in common at their beginning, in whole characters.
fn shared<'a>(a: &'a [u8], b: &[u8]) -> &'a [u8] {
    let same = a.iter().zip(b).take_while(|(a, b)| a == b).count();
    if same == a.len() {
        return a;
    }
    let mut end = 0;
    for chunk in a.utf8_chunks() {
        let chars = chunk.valid().chars().map(char::len_utf8);
        for len in chars.chain(chunk.invalid().iter().map(|_| 1)) {
            if end + len > same {
                return a.get(..end).unwrap_or(&[]);
            }
            end += len;
        }
    }
    a.get(..end).unwrap_or(&[])
}
