// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A typed line against a table of commands: typed values for each command, or
//! the first fault. **The whole line is checked before anything runs,** and one
//! with a fault has no effect at all.
//!
//! It asks nobody anything, so whether a path is there is no matter of its. It
//! knows no command: all that it says follows from the table.

use alloc::vec::Vec;

use aspis_names::name::{MAX_NAME, MAX_PATH, MAX_TARGET, is_entry_name};

use crate::{
    NoMemory,
    fault::{Fault, What, Why},
    limits::SERVER,
    near::{Near, near},
    parse::{self, Line, Typed, Word},
    table::{
        ALONE, Argument, Column, Command, Gives, Kind, Opt, PATTERN_SIGNS, Place, Rows, Shown,
        Table,
    },
    when::{self, When},
};

/// What a word says, once it is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A path, a name, a text, a server or a topic, as its [`Kind`] says. Of a
    /// text to look for the `@`s before signs are gone.
    Octets(Vec<u8>),
    /// One of the table's words.
    OneOf(&'static str),
    Number(i64),
    /// With both parts for [`Kind::DateAndTime`], and one at least for
    /// [`Kind::Since`].
    When(When),
    /// The columns are in [`Asked::columns`].
    Columns,
}

/// An option that was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Given {
    pub option: &'static Opt,
    /// There exactly if the option has one.
    pub value: Option<Value>,
}

/// What is wanted of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wants {
    /// That it runs.
    Run,
    Help,
    Usage,
    Version,
}

/// A checked command. **Two lines that mean the same give the same,** whatever
/// the order of their options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub command: &'static Command,
    pub wants: Wants,
    pub arguments: Vec<Value>,
    /// In the table's order.
    pub options: Vec<Given>,
    /// The columns to show, in their order. None if it prints no table.
    pub columns: Vec<&'static Column>,
}

impl Asked {
    pub fn has(&self, option: &str) -> bool {
        self.options.iter().any(|given| given.option.name == option)
    }

    pub fn value(&self, option: &str) -> Option<&Value> {
        let mut options = self.options.iter();
        let given = options.find(|given| given.option.name == option)?;
        given.value.as_ref()
    }

    /// The number that an option has, or what holds if nobody says one.
    pub fn number(&self, option: &str) -> Option<i64> {
        match (self.value(option), self.command.option(option)?.value) {
            (Some(Value::Number(number)), _) => Some(*number),
            (None, Some((_, Kind::Number { otherwise, .. }))) => otherwise,
            _ => None,
        }
    }
}

/// Checks a whole line. An empty one is no fault, and asks for nothing.
pub fn check(line: &Line, table: &'static Table) -> Result<Vec<Asked>, Fault> {
    let mut all = Vec::new();
    all.try_reserve_exact(line.commands.len())
        .map_err(NoMemory::from)?;
    let in_pipe = line.commands.len() > 1;
    for typed in &line.commands {
        if let Some(pipe) = typed.pipe
            && !table.pipes
        {
            return Err(Fault::new(What::NoPipes, pipe..pipe + 1));
        }
        all.push(command(typed, table, in_pipe && table.pipes)?);
    }
    Ok(all)
}

/// Which command has this name.
pub(crate) fn find(name: &[u8], table: &'static Table) -> Option<&'static Command> {
    let mut commands = table.commands.iter();
    commands.find(|command| command.name.as_bytes() == name)
}

fn is_in(name: &[u8], names: &[&str]) -> bool {
    names.iter().any(|other| other.as_bytes() == name)
}

/// The names that are near to a command's.
fn near_command(name: &[u8], table: &'static Table) -> Near {
    let mut familiar = table.familiar.iter();
    match familiar.find(|(theirs, _)| theirs.as_bytes() == name) {
        // Our name for just that. It is no guess, so it stands alone.
        Some((_, ours)) => near(ours.as_bytes(), core::iter::once(*ours)),
        None => near(name, table.commands.iter().map(|command| command.name)),
    }
}

fn command(typed: &Typed, table: &'static Table, in_pipe: bool) -> Result<Asked, Fault> {
    // The reader gives no command without a name.
    let Some((name, words)) = typed.words.split_first() else {
        return Err(Fault::new(What::NothingBefore, 0..0));
    };
    let Some(command) = find(&name.text, table) else {
        let what = if is_in(&name.text, table.elsewhere) {
            What::Elsewhere(table.belongs)
        } else {
            What::NoCommand(near_command(&name.text, table))
        };
        return Err(Fault::about(what, name));
    };
    if in_pipe && command.changes {
        return Err(Fault::about(What::Changes, name));
    }
    if typed.pipe.is_some() && command.place == Place::First {
        return Err(Fault::about(What::NoFilter, name));
    }

    let mut walk = Walk {
        command,
        table,
        asked: Asked {
            command,
            wants: Wants::Run,
            arguments: Vec::new(),
            options: Vec::new(),
            columns: Vec::new(),
        },
        half: None,
        alone: None,
        named: None,
    };
    let walked = walk.words(words);
    if typed.pipe.is_none() && command.place == Place::Behind && walk.alone.is_none() {
        return Err(Fault::about(What::FilterFirst, name));
    }
    // Some faults show only now, and stand before the one that was found.
    // Which columns there are may hang on an option behind the fault, so then
    // nothing is said about them.
    let knows_columns = walked.is_ok() || command.prints.len() == 1;
    let first = [
        walk.not_alone(words, in_pipe),
        knows_columns.then(|| walk.columns().err()).flatten(),
        walked.err(),
    ];
    if let Some(fault) = first.into_iter().flatten().min_by_key(|f| f.at.start) {
        return Err(fault);
    }
    if walk.asked.wants == Wants::Run
        && let Some(missing) = walk.missing()
    {
        let end = typed.words.last().map_or(0, |word| word.at.end);
        return Err(Fault::new(What::Missing { command, missing }, end..end));
    }
    Ok(walk.asked)
}

/// Goes through the words after a command's name.
struct Walk<'w> {
    command: &'static Command,
    table: &'static Table,
    asked: Asked,
    /// A date whose time is still to come.
    half: Option<When>,
    /// `-help` or one of its like, and where it stands.
    alone: Option<&'w Word>,
    /// The value of `-col`. What it may name depends on other options.
    named: Option<&'w Word>,
}

impl<'w> Walk<'w> {
    fn words(&mut self, words: &'w [Word]) -> Result<(), Fault> {
        let mut words = words.iter();
        while let Some(word) = words.next() {
            #[cfg(any(test, feature = "steps"))]
            crate::steps::count();
            if word.kind == parse::Kind::Option {
                self.option(word, &mut words)?;
            } else {
                self.argument(word)?;
            }
        }
        Ok(())
    }

    fn option(
        &mut self,
        word: &'w Word,
        words: &mut core::slice::Iter<'w, Word>,
    ) -> Result<(), Fault> {
        let command = self.command;
        let name = word.text.strip_prefix(b"-").unwrap_or(&[]);
        let mut all = command.all_options().enumerate();
        let Some((place, option)) = all.find(|(_, option)| option.name.as_bytes() == name) else {
            // Somebody who writes `--last` means `-last`.
            let letters = name.strip_prefix(b"-").unwrap_or(name);
            let near = near(letters, command.all_options().map(|option| option.name));
            return Err(Fault::about(What::NoOption { command, near }, word));
        };
        for given in &self.asked.options {
            #[cfg(any(test, feature = "steps"))]
            crate::steps::count();
            if given.option.name == option.name {
                return Err(Fault::about(What::Twice(option.name), word));
            }
            if excludes(option, given.option) {
                let what = What::Against(option.name, given.option.name);
                return Err(Fault::about(what, word));
            }
        }
        if let Some(what) = wants(option) {
            self.asked.wants = what;
            self.alone.get_or_insert(word);
        }
        let value = match option.value {
            None => None,
            Some((_, kind)) => {
                let taker = Taker::Option(command, option.name);
                let Some(value) = words.next() else {
                    let end = word.at.end;
                    return Err(Fault::new(What::NoValue(taker, kind), end..end));
                };
                if kind == Kind::Columns {
                    self.named = Some(value);
                }
                Some(self.value(value, kind, taker)?)
            }
        };
        // In the table's order.
        let before = |given: &&Given| {
            let mut all = command.all_options().take(place);
            all.any(|option| option.name == given.option.name)
        };
        let at = self.asked.options.iter().take_while(before).count();
        self.asked.options.try_reserve(1).map_err(NoMemory::from)?;
        self.asked.options.insert(at, Given { option, value });
        Ok(())
    }

    fn argument(&mut self, word: &Word) -> Result<(), Fault> {
        let command = self.command;
        let taker = Taker::Command(command);
        if let Some(day) = self.half {
            let time = when::read(&word.text).filter(|when| when.date.is_none());
            let Some(time) = time else {
                let what = What::Value(taker, Kind::DateAndTime, Why::Form);
                return Err(Fault::about(what, word));
            };
            self.half = None;
            return self.add(Value::When(When {
                date: day.date,
                ..time
            }));
        }
        let Some(argument) = command.argument(self.asked.arguments.len()) else {
            return Err(Fault::about(What::ManyArguments(command), word));
        };
        let takes_numbers = matches!(argument.kind, Kind::Number { .. });
        if word.kind == parse::Kind::Number && !takes_numbers {
            return Err(Fault::about(What::NoNumber(command, argument), word));
        }
        match self.value(word, argument.kind, taker)? {
            Value::When(when) if argument.kind == Kind::DateAndTime && when.time.is_none() => {
                self.half = Some(when);
                Ok(())
            }
            value => self.add(value),
        }
    }

    fn add(&mut self, value: Value) -> Result<(), Fault> {
        let arguments = &mut self.asked.arguments;
        arguments.try_reserve(1).map_err(NoMemory::from)?;
        arguments.push(value);
        Ok(())
    }

    fn value(&self, word: &Word, kind: Kind, taker: Taker) -> Result<Value, Fault> {
        let text = &word.text[..];
        let wrong = |why| Err(Fault::about(What::Value(taker, kind, why), word));
        let why = match kind {
            Kind::Path => path(text),
            Kind::Entry if text.contains(&b'/') => Some(Why::Slash),
            Kind::Entry if text.len() > MAX_NAME => Some(Why::Long),
            Kind::Entry => (!is_entry_name(text)).then_some(Why::Form),
            Kind::Target if text.is_empty() => Some(Why::Empty),
            Kind::Target => (text.len() > MAX_TARGET).then_some(Why::Long),
            Kind::Text => None,
            Kind::Sought => match sought(text)? {
                Ok(sought) => return Ok(Value::Octets(sought)),
                Err(why) => Some(why),
            },
            Kind::Server => (!is_server(text)).then_some(Why::Form),
            Kind::OneOf(words) => {
                let mut words = words.iter();
                return match words.find(|known| known.as_bytes() == text) {
                    Some(known) => Ok(Value::OneOf(known)),
                    None => wrong(Why::Form),
                };
            }
            Kind::Number { least, most, .. } => {
                return match number(text) {
                    Some(number) if (least..=most).contains(&number) => Ok(Value::Number(number)),
                    _ => wrong(Why::Form),
                };
            }
            Kind::DateAndTime | Kind::Since => {
                let when = when::read(text);
                let is_both = |when: &When| when.date.is_some() || kind == Kind::Since;
                return match when.filter(is_both) {
                    Some(when) => Ok(Value::When(when)),
                    None => wrong(Why::Form),
                };
            }
            // Looked at once all options are known.
            Kind::Columns => return Ok(Value::Columns),
            Kind::Topic => return self.topic(word),
        };
        match why {
            Some(why) => wrong(why),
            None => Ok(Value::Octets(octets(text)?)),
        }
    }

    fn topic(&self, word: &Word) -> Result<Value, Fault> {
        let table = self.table;
        if find(&word.text, table).is_some() || is_in(&word.text, table.topics) {
            return Ok(Value::Octets(octets(&word.text)?));
        }
        let what = if is_in(&word.text, table.elsewhere) {
            What::Elsewhere(table.belongs)
        } else {
            What::NoTopic(near_command(&word.text, table))
        };
        Err(Fault::about(what, word))
    }

    /// `-help` and its like go with nothing else, and in no pipe.
    fn not_alone(&self, words: &[Word], in_pipe: bool) -> Option<Fault> {
        let word = self.alone.filter(|_| in_pipe || words.len() > 1)?;
        Some(Fault::about(What::NotAlone(self.command), word))
    }

    fn missing(&self) -> Option<Missing> {
        if self.half.is_some() {
            return Some(Missing::Time);
        }
        let had = self.asked.arguments.len();
        let more = had < self.command.arguments.needed;
        let next = self.command.argument(had).filter(|_| more)?;
        Some(Missing::Argument(next))
    }

    /// Finds the columns to show.
    fn columns(&mut self) -> Result<(), Fault> {
        let Some(rows) = self.rows() else {
            return Ok(());
        };
        let mut shown = Vec::new();
        if let Some(word) = self.named {
            self.named_columns(rows, word, &mut shown)?;
        } else {
            let gives = |gives: Gives| self.asked.options.iter().any(|g| g.option.gives == gives);
            let only = |column: &Column| gives(Gives::Only(column.name));
            let one = rows.columns.iter().any(only);
            for column in rows.columns {
                let is_shown = match column.shown {
                    _ if one => only(column),
                    Shown::Always => true,
                    Shown::WithAll => gives(Gives::All),
                    Shown::Asked => gives(Gives::Also(column.name)),
                };
                if is_shown {
                    push(&mut shown, column)?;
                }
            }
        }
        self.asked.columns = shown;
        Ok(())
    }

    /// The form of the table that the options ask for.
    fn rows(&self) -> Option<&'static Rows> {
        rows(self.command, |option| self.asked.has(option))
    }

    fn named_columns(
        &self,
        rows: &'static Rows,
        word: &Word,
        shown: &mut Vec<&'static Column>,
    ) -> Result<(), Fault> {
        // A part has a place of its own if the word stands as it was typed.
        let as_typed = word.at.len() == word.text.len();
        let mut from = 0;
        for name in word.text.split(|c| *c == b',') {
            #[cfg(any(test, feature = "steps"))]
            crate::steps::count();
            let at = if as_typed {
                let start = word.at.start + from;
                start..start + name.len()
            } else {
                word.at.clone()
            };
            from += name.len() + 1;
            let part = |what| {
                let mut fault = Fault::new(what, at.clone());
                match octets(name) {
                    Ok(name) => fault.word = name,
                    Err(NoMemory) => fault.what = What::NoMemory,
                }
                Err(fault)
            };
            let mut all = rows.columns.iter();
            let Some(column) = all.find(|column| column.name.as_bytes() == name) else {
                let near = near(name, rows.columns.iter().map(|column| column.name));
                return part(What::NoColumn {
                    command: self.command,
                    rows,
                    near,
                });
            };
            if shown.contains(&column) {
                return part(What::ColumnTwice);
            }
            push(shown, column)?;
        }
        Ok(())
    }
}

/// The form of a command's table that these options ask for.
pub(crate) fn rows(command: &Command, has: impl Fn(&str) -> bool) -> Option<&'static Rows> {
    let mut forms = command.prints.iter();
    forms.find(|rows| rows.with.is_none_or(&has))
}

/// Who takes a value, for a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taker {
    Command(&'static Command),
    Option(&'static Command, &'static str),
}

/// What a line lacks at its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    Argument(&'static Argument),
    /// The time after a date.
    Time,
}

/// What an option of [`ALONE`] asks for.
pub(crate) fn wants(option: &Opt) -> Option<Wants> {
    ALONE.iter().find(|alone| alone.name == option.name)?;
    match option.name {
        "help" => Some(Wants::Help),
        "usage" => Some(Wants::Usage),
        _ => Some(Wants::Version),
    }
}

/// Whether two options make no sense side by side: one of them says so, or one
/// settles the columns and the other changes them too.
pub(crate) fn excludes(a: &Opt, b: &Opt) -> bool {
    let settles = |option: &Opt| matches!(option.gives, Gives::Named | Gives::Only(_));
    let gives = |option: &Opt| option.gives != Gives::Nothing;
    a.not_with.contains(&b.name)
        || b.not_with.contains(&a.name)
        || (settles(a) && gives(b))
        || (settles(b) && gives(a))
}

fn push<T>(to: &mut Vec<T>, one: T) -> Result<(), NoMemory> {
    to.try_reserve(1)?;
    to.push(one);
    Ok(())
}

fn octets(text: &[u8]) -> Result<Vec<u8>, NoMemory> {
    let mut to = Vec::new();
    to.try_reserve_exact(text.len())?;
    to.extend_from_slice(text);
    Ok(to)
}

/// What is wrong with a path, as far as that shows without asking anybody.
/// Doubled slashes and `.` don't count, as where it is resolved.
fn path(text: &[u8]) -> Option<Why> {
    if text.is_empty() {
        return Some(Why::Empty);
    }
    let mut names = text.split(|c| *c == b'/').filter(|name| *name != b".");
    let is_long = names.clone().any(|name| name.len() > MAX_NAME);
    let whole = names.try_fold(0, |sum: usize, name| match name.len() {
        0 => Some(sum),
        len => sum.checked_add(len + 1),
    });
    // The last name has no `/` behind it.
    (is_long || whole.is_none_or(|whole| whole > MAX_PATH + 1)).then_some(Why::Long)
}

/// The text that somebody looks for who typed `text`: a sign of Apollo's
/// patterns has an `@` before it, which goes.
fn sought(text: &[u8]) -> Result<Result<Vec<u8>, Why>, NoMemory> {
    if text.is_empty() {
        return Ok(Err(Why::Empty));
    }
    let mut plain = Vec::new();
    plain.try_reserve_exact(text.len())?;
    let mut octets = text.iter();
    while let Some(octet) = octets.next() {
        #[cfg(any(test, feature = "steps"))]
        crate::steps::count();
        let octet = match octet {
            b'@' => octets.next().filter(|next| PATTERN_SIGNS.contains(next)),
            octet => Some(octet).filter(|octet| !PATTERN_SIGNS.contains(octet)),
        };
        match octet {
            Some(octet) => plain.push(*octet),
            None => return Ok(Err(Why::Sign)),
        }
    }
    Ok(Ok(plain))
}

/// The text for [`Kind::Sought`] that looks for just `text`. An `@` that stands
/// before a sign already stays.
pub(crate) fn as_sought(text: &[u8]) -> Result<Vec<u8>, NoMemory> {
    let mut to = Vec::new();
    let mut octets = text.iter().peekable();
    while let Some(octet) = octets.next() {
        if *octet == b'@'
            && let Some(sign) = octets.next_if(|next| PATTERN_SIGNS.contains(next))
        {
            push(&mut to, b'@')?;
            push(&mut to, *sign)?;
            continue;
        }
        if PATTERN_SIGNS.contains(octet) {
            push(&mut to, b'@')?;
        }
        push(&mut to, *octet)?;
    }
    Ok(to)
}

/// Whether a server in the boot manifest can have this name.
pub(crate) fn is_server(text: &[u8]) -> bool {
    text.len() <= SERVER
        && text.first().is_some_and(u8::is_ascii_lowercase)
        && text
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// A whole number, if it isn't too large for any table.
fn number(text: &[u8]) -> Option<i64> {
    let digits = text.strip_prefix(b"-").unwrap_or(text);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(text).ok()?.parse().ok()
}
