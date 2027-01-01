// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the help says. **Its texts about columns and errors are the interfaces'
//! own comments,** which `build.rs` put here as finished sentences. So a program
//! carries no definitions and nothing that reads them.

use alloc::{string::String, vec::Vec};
use core::fmt;

use idl_rt::error::ErrorKey;

use crate::{
    NoMemory,
    fold::fold,
    pipe::print,
    screen::{Kind, Line, Span, copy, push},
    table::{self, ALONE, Column, Command, Gives, Means, Opt, Place, Rows, Shown, Table, Task},
    taste::{GAP, HANGS},
};

/// An error that a call can end with, and what it means to a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub key: ErrorKey,
    /// Such as `aspis.directory/1`.
    pub interface: &'static str,
    pub name: &'static str,
    /// The table's own sentence, or else the first paragraph of the interface's
    /// comment.
    pub says: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/texts.rs"));

/// The error with this key, if a command of the table can end with it.
pub fn error(key: &ErrorKey) -> Option<&'static Error> {
    let place = ERRORS.binary_search_by(|error| error.key.cmp(key)).ok()?;
    ERRORS.get(place)
}

/// What an item of an interface is, such as `aspis.collection/1.member_kind`.
pub fn item(name: &str) -> Option<&'static str> {
    let place = ITEMS.binary_search_by(|(item, _)| (*item).cmp(name)).ok()?;
    ITEMS.get(place).map(|(_, text)| *text)
}

/// The page that somebody makes.
#[derive(Default)]
struct Page {
    lines: Vec<Line>,
}

impl Page {
    fn line(&mut self, kind: Kind, text: fmt::Arguments<'_>) -> Result<(), NoMemory> {
        fold(one(kind, text)?, 0, &mut self.lines)
    }

    fn text(&mut self, text: fmt::Arguments<'_>) -> Result<(), NoMemory> {
        self.line(Kind::Plain, text)
    }

    /// A heading, with an empty line before it.
    fn heading(&mut self, text: fmt::Arguments<'_>) -> Result<(), NoMemory> {
        if !self.lines.is_empty() {
            push(&mut self.lines, Vec::new())?;
        }
        // A command's form may be long.
        fold(one(Kind::Heading, text)?, 2, &mut self.lines)
    }

    /// Lines with two parts, of which the second ones stand below each other. A
    /// first part that is long stands on a line of its own.
    fn pairs(&mut self, pairs: Vec<(Span, String)>) -> Result<(), NoMemory> {
        // All names are the table's, so each character takes one column.
        let widths = pairs.iter().map(|(first, _)| first.text.len());
        let wide = widths.filter(|wide| *wide <= HANGS).max().unwrap_or(0);
        for (first, second) in pairs {
            let mut line = Vec::new();
            push(&mut line, blanks(2)?)?;
            let gap = match wide.checked_sub(first.text.len()) {
                Some(less) => less + GAP,
                None => {
                    push(&mut line, first)?;
                    fold(line, 0, &mut self.lines)?;
                    line = Vec::new();
                    push(&mut line, blanks(2 + wide + GAP)?)?;
                    push(&mut line, Span::new(second, Kind::Plain))?;
                    fold(line, 0, &mut self.lines)?;
                    continue;
                }
            };
            push(&mut line, first)?;
            push(&mut line, blanks(gap)?)?;
            push(&mut line, Span::new(second, Kind::Plain))?;
            fold(line, 0, &mut self.lines)?;
        }
        Ok(())
    }

    /// Lines that a person can choose.
    fn examples(&mut self, examples: &[&str]) -> Result<(), NoMemory> {
        for example in examples {
            let mut line = Vec::new();
            push(&mut line, blanks(2)?)?;
            push(&mut line, command(example, example)?)?;
            fold(line, 0, &mut self.lines)?;
        }
        Ok(())
    }
}

fn one(kind: Kind, text: fmt::Arguments<'_>) -> Result<Line, NoMemory> {
    let mut line = Vec::new();
    push(&mut line, Span::new(written(text)?, kind))?;
    Ok(line)
}

fn blanks(n: usize) -> Result<Span, NoMemory> {
    let mut text = String::new();
    print(&mut text, format_args!("{:n$}", ""))?;
    Ok(Span::new(text, Kind::Plain))
}

/// Something to choose that puts `line` into the input line.
fn command(text: &str, line: &str) -> Result<Span, NoMemory> {
    Ok(Span {
        text: copy(text)?,
        kind: Kind::Command,
        names: Some(copy(line)?),
    })
}

fn written(text: fmt::Arguments<'_>) -> Result<String, NoMemory> {
    let mut to = String::new();
    print(&mut to, text)?;
    Ok(to)
}

/// A command's form, such as `crl link target`.
struct Form(&'static Command);

impl fmt::Display for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Form(command) = self;
        if command.place == Place::Behind {
            f.write_str("... | ")?;
        }
        f.write_str(command.name)?;
        let arguments = command.arguments;
        for (n, argument) in arguments.each.iter().enumerate() {
            let last = n + 1 == arguments.each.len();
            let more = if arguments.more && last { " ..." } else { "" };
            if n < arguments.needed {
                write!(f, " {}{more}", argument.name)?;
            } else {
                write!(f, " [{}{more}]", argument.name)?;
            }
        }
        for option in own(command) {
            write!(f, " [{}]", Given(option))?;
        }
        Ok(())
    }
}

/// A command's options, but for the three that all have.
fn own(command: &Command) -> impl Iterator<Item = &'static Opt> {
    let alone = |option: &&Opt| ALONE.iter().any(|one| one.name == option.name);
    command.all_options().filter(move |option| !alone(option))
}

/// An option as it is typed, such as `-last n`.
struct Given<'a>(&'a Opt);

impl fmt::Display for Given<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "-{}", self.0.name)?;
        match self.0.value {
            Some((value, _)) => write!(f, " {value}"),
            None => Ok(()),
        }
    }
}

/// What a value can be, where its name doesn't say it.
struct Values(table::Kind);

impl fmt::Display for Values {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            table::Kind::OneOf(words) => {
                f.write_str(" One of: ")?;
                for (n, word) in words.iter().enumerate() {
                    let between = if n == 0 { "" } else { ", " };
                    write!(f, "{between}{word}")?;
                }
                f.write_str(".")
            }
            table::Kind::Number {
                least,
                most,
                otherwise,
            } => {
                write!(f, " From {least} to {most}")?;
                match otherwise {
                    Some(otherwise) => write!(f, ", and {otherwise} without it."),
                    None => f.write_str("."),
                }
            }
            table::Kind::DateAndTime => f.write_str(", such as 2026-12-24 14:05:00"),
            table::Kind::Since => {
                f.write_str(" Such as 14:05, 2026-12-24 or 2026-12-24T14:05:00Z.")
            }
            table::Kind::Sought => {
                f.write_str(". Put an @ before each of these, in quotes: % $ ? * [ ] { } @")
            }
            _ => Ok(()),
        }
    }
}

/// `-usage`: the form in a line.
pub fn usage(command: &'static Command) -> Result<Vec<Line>, NoMemory> {
    let mut page = Page::default();
    let form = one(Kind::Plain, format_args!("{}", Form(command)))?;
    fold(form, 2, &mut page.lines)?;
    Ok(page.lines)
}

/// `-version`. The caller knows which build this is, by its whole name, such as
/// `ASPIS SR β1.0`.
pub fn version(command: &'static Command, build: &str) -> Result<Vec<Line>, NoMemory> {
    let mut page = Page::default();
    page.text(format_args!("{}: {build}", command.name))?;
    Ok(page.lines)
}

/// `-help`, and `help` with a command.
pub fn help(command: &'static Command) -> Result<Vec<Line>, NoMemory> {
    let mut page = Page::default();
    page.heading(format_args!("{}", Form(command)))?;
    page.text(format_args!("{}", command.does))?;
    if command.changes {
        page.text(format_args!(
            "It changes something, so it stands alone on its line, without any |."
        ))?;
    } else if command.place == Place::Behind {
        page.text(format_args!(
            "It reads what the command before the | hands on."
        ))?;
    }

    if !command.arguments.each.is_empty() {
        page.heading(format_args!("Words"))?;
        let mut pairs = Vec::new();
        for argument in command.arguments.each {
            let name = Span::new(copy(argument.name)?, Kind::Plain);
            let (of, values) = (Capital(argument.of), Values(argument.kind));
            push(&mut pairs, (name, written(format_args!("{of}{values}"))?))?;
        }
        page.pairs(pairs)?;
    }

    page.heading(format_args!("Options"))?;
    let mut pairs = Vec::new();
    for option in own(command) {
        let name = Span::new(written(format_args!("{}", Given(option)))?, Kind::Plain);
        let mut does = copy(option.does)?;
        if let Some((_, kind)) = option.value {
            print(&mut does, format_args!("{}", Values(kind)))?;
        }
        for other in option.not_with {
            print(&mut does, format_args!(" It doesn't go with -{other}."))?;
        }
        push(&mut pairs, (name, does))?;
    }
    page.pairs(pairs)?;
    page.text(format_args!(
        "  Every command has -help, -usage and -version."
    ))?;

    for rows in command.prints {
        match rows.with {
            Some(option) => page.heading(format_args!("Columns with -{option}"))?,
            None => page.heading(format_args!("Columns"))?,
        }
        page.pairs(columns(command, rows)?)?;
    }

    errors(&mut page, command)?;

    page.heading(format_args!("Examples"))?;
    page.examples(command.examples)?;
    Ok(page.lines)
}

/// A text from the table with a capital at its beginning.
struct Capital(&'static str);

impl fmt::Display for Capital {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut letters = self.0.chars();
        if let Some(first) = letters.next() {
            write!(f, "{}", first.to_ascii_uppercase())?;
        }
        f.write_str(letters.as_str())
    }
}

/// What a column is, and when it is there.
fn columns(command: &Command, rows: &'static Rows) -> Result<Vec<(Span, String)>, NoMemory> {
    let mut pairs = Vec::new();
    for column in rows.columns {
        let mut text = copy(means(column))?;
        let mut options = command.options.iter();
        match column.shown {
            Shown::Always => {}
            Shown::WithAll => print(&mut text, format_args!(" With -a or -col."))?,
            Shown::Asked => match options.find(|o| o.gives == Gives::Also(column.name)) {
                Some(option) => print(&mut text, format_args!(" With -{} or -col.", option.name))?,
                None => print(&mut text, format_args!(" With -col."))?,
            },
        }
        push(
            &mut pairs,
            (Span::new(copy(column.name)?, Kind::Plain), text),
        )?;
    }
    Ok(pairs)
}

/// What a column is.
pub fn means(column: &'static Column) -> &'static str {
    match column.means {
        // The build has stopped if there is none.
        Means::Item(name) => item(name).unwrap_or(""),
        Means::Words(words) | Means::Until(_, words) => words,
    }
}

/// System errors that people meet. The others have their sentence too, and it
/// comes when they do.
const OFTEN: [&str; 5] = [
    "bind_refused",
    "no_such_object",
    "deadline_passed",
    "unreachable",
    "overloaded",
];

/// The errors that a command can end with, each once: those of its own calls,
/// and the system's.
pub fn errors_of(command: &Command) -> impl Iterator<Item = &'static Error> {
    let of = |call: &'static table::Call| {
        call.methods.iter().flat_map(|method| {
            let is = |(name, _): &&(&'static str, &'static [u16])| {
                let mut parts = name.rsplitn(2, '.');
                parts.next() == Some(method) && parts.next() == Some(call.interface)
            };
            let places = CALLS.iter().find(is).map_or(&[][..], |(_, places)| places);
            places.iter().map(|place| usize::from(*place))
        })
    };
    let calls = command.calls;
    let own = move |n: usize| calls.iter().flat_map(of).any(|place| place == n);
    let is_system = |error: &Error| OFTEN.contains(&error.name) && error.interface == SYSTEM;
    let asks = !calls.is_empty();
    let errors = ERRORS.iter().enumerate();
    let (mine, system) = (errors.clone(), errors);
    mine.filter(move |(n, _)| own(*n))
        .chain(system.filter(move |(_, error)| asks && is_system(error)))
        .map(|(_, error)| error)
}

const SYSTEM: &str = "aspis.rpc/1";

fn errors(page: &mut Page, command: &Command) -> Result<(), NoMemory> {
    let mut errors = errors_of(command).peekable();
    if errors.peek().is_none() {
        return Ok(());
    }
    page.heading(format_args!("What it says when it can't"))?;
    for error in errors {
        // What goes on stands further in, so that each is seen to be one.
        let says = one(Kind::Plain, format_args!("  {}", error.says))?;
        fold(says, 4, &mut page.lines)?;
    }
    if command.changes {
        page.text(format_args!(
            "  After ?? nobody knows whether it happened. It isn't tried again by itself."
        ))?;
    }
    Ok(())
}

/// `help`: the commands by what they are for.
pub fn list(table: &'static Table) -> Result<Vec<Line>, NoMemory> {
    let mut page = Page::default();
    for (task, heading) in [
        (Task::Names, "Directories and links"),
        (Task::Node, "The node, its servers and its people"),
        (Task::Text, "Lines of text, after a |"),
        (Task::Pad, "The pad itself"),
    ] {
        let mut pairs = Vec::new();
        for one in table.commands.iter().filter(|one| one.task == task) {
            // The first sentence says what it is for.
            let does = one.does.split_inclusive(". ").next().unwrap_or("");
            let line = written(format_args!("{} -help", one.name))?;
            push(
                &mut pairs,
                (command(one.name, &line)?, copy(does.trim_end())?),
            )?;
        }
        if !pairs.is_empty() {
            page.heading(format_args!("{heading}"))?;
            page.pairs(pairs)?;
        }
    }
    page.heading(format_args!("More"))?;
    let mut pairs = Vec::new();
    push(
        &mut pairs,
        (
            Span::new(copy("name -help")?, Kind::Plain),
            copy("Explains the command of this name. -usage shows its form.")?,
        ),
    )?;
    push(
        &mut pairs,
        (
            Span::new(copy("name -version")?, Kind::Plain),
            copy("Shows which build of ASPIS this is.")?,
        ),
    )?;
    for topic in table.topics {
        let line = written(format_args!("help {topic}"))?;
        let does = match *topic {
            "keys" => "Shows the function keys.",
            "pipes" => "Explains | and what goes through it.",
            _ => "",
        };
        push(&mut pairs, (command(&line, &line)?, copy(does)?))?;
    }
    page.pairs(pairs)?;
    Ok(page.lines)
}

/// `help pipes`.
pub fn pipes() -> Result<Vec<Line>, NoMemory> {
    let mut page = Page::default();
    page.heading(format_args!("What goes through a pipe"))?;
    for text in PIPES {
        page.text(format_args!("{text}"))?;
    }
    page.heading(format_args!("Examples"))?;
    page.examples(&PIPED)?;
    Ok(page.lines)
}

const PIPES: [&str; 12] = [
    "A | hands what one command shows to the next, line by line.",
    "One row is one line, with a tab between two fields. A field without a value is -.",
    "There is no header and no total. -tab shows just what a pipe gets.",
    "Name the columns with -col in a line that you keep. Then it never reads a wrong one.",
    "Dates are written 2026-12-24T14:02:11Z, and in UTC.",
    "In a field @@ is an @, @\" is a quote, @^ is a ^, and @:0a is an octet that nobody can type.",
    "fpat, srf and flen read what a field says. They look for @ and find it.",
    "A field between two \" names the same thing again. Only one with @:00 can't be typed.",
    "A command that changes something has no | before it and none behind it.",
    "Messages go to the pad, and never into a pipe.",
    "If a list was cut short, flen, srf and fpat -c show nothing, since they would be wrong.",
    "A line has 8192 octets at most. srf takes 1 MiB at most.",
];

const PIPED: [&str; 3] = [
    "pst -s -col name,state | fpat -x running",
    "ld -col name | srf -f",
    "logs -level error | flen -l",
];

/// A function key and its commands. dm has the rows, since they can be changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key<'a> {
    /// Such as `F1`.
    pub name: &'a str,
    /// What it does alone, and what with Shift. Empty if nothing.
    pub alone: &'a str,
    pub shifted: &'a str,
}

/// `help keys`.
pub fn keys<'a>(keys: impl IntoIterator<Item = Key<'a>>) -> Result<Vec<Line>, NoMemory> {
    let mut page = Page::default();
    page.heading(format_args!("The function keys"))?;
    let mut pairs = Vec::new();
    for key in keys {
        let mut does = crate::screen::shown(key.alone.as_bytes())?;
        if !key.shifted.is_empty() {
            let shifted = crate::screen::shown(key.shifted.as_bytes())?;
            let between = if does.is_empty() { "" } else { ". " };
            print(&mut does, format_args!("{between}With Shift: {shifted}"))?;
        }
        let name = crate::screen::shown(key.name.as_bytes())?;
        push(&mut pairs, (Span::new(name, Kind::Plain), does))?;
    }
    page.pairs(pairs)?;
    Ok(page.lines)
}
