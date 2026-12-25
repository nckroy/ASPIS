// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is wrong with a line: the first thing alone, with its place, and what
//! to type instead. Nothing of such a line runs.
//!
//! **Every sentence about a line stands here,** each once. A word that was
//! typed is repeated as it can be typed ([`word`]), and never as it is.

use alloc::vec::Vec;
use core::{fmt, ops::Range};

use crate::{
    NoMemory,
    check::{Missing, Taker, as_sought},
    letters::kept,
    limits::{COMMANDS, LINE, NAME, WORDS},
    near::Near,
    parse::{Quote, Word},
    table::{Argument, Command, Kind, PATTERN_SIGNS, Rows},
    taste::{CUT, SHOWN_WORD},
    written::{in_double, plain, quoted, word, written},
};

/// What is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    NoMemory,

    // The reader's: how the line is written.
    LongLine,
    ManyWords,
    ManyCommands,
    /// A character that nobody sees. The word is what it stands for with what
    /// the place has beside it, a lone `@`.
    Unseen(char),
    /// The same in `'…'`, where no `@:` can stand. The word is all between the
    /// quotes, or empty if that can't be said.
    UnseenSingle(char),
    /// A character that is kept for later. The word is there if it is a text
    /// that somebody looks for.
    Kept(char),
    /// `^` in `"…"`.
    Caret,
    /// `...` as a part of a path.
    Dots,
    /// `-` alone.
    Dash,
    /// `@` at the end of the line.
    LineEnd,
    /// A path in the place of a command's name.
    PathAsName,
    QuotedName,
    BadName,
    OpenQuote(Quote),
    /// Something right behind a closing quote.
    BehindQuote,
    /// `@:` without two digits behind it.
    Digits,
    /// `@:41`, which is just an `A`, and whether that needs an `@` before it at
    /// this place.
    Needless(char, bool),
    /// `@:00`.
    Zero,
    /// An `@:0` that the cursor stands behind. Only completion sees it.
    Half,
    NothingBefore,
    NothingAfter,

    // The check's: what it says.
    NoCommand(Near),
    /// A command of another table, and what to tell about it.
    Elsewhere(&'static str),
    /// The table has no pipes.
    NoPipes,
    /// A command that changes something, in a pipe.
    Changes,
    /// A command after a `|` that reads nothing.
    NoFilter,
    /// A filter with no `|` before it.
    FilterFirst,
    /// `-help` and its like, with something else.
    NotAlone(&'static Command),
    NoOption {
        command: &'static Command,
        near: Near,
    },
    Twice(&'static str),
    /// Two options that make no sense together: the later one, then the earlier.
    Against(&'static str, &'static str),
    NoValue(Taker, Kind),
    Value(Taker, Kind, Why),
    /// A number where the command takes something else.
    NoNumber(&'static Command, &'static Argument),
    ManyArguments(&'static Command),
    Missing {
        command: &'static Command,
        missing: Missing,
    },
    NoColumn {
        command: &'static Command,
        rows: &'static Rows,
        near: Near,
    },
    ColumnTwice,
    NoTopic(Near),
}

/// Why a value isn't one of its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It isn't in the form, or out of the bounds.
    Form,
    Empty,
    Long,
    /// A name with a `/`.
    Slash,
    /// A sign of Apollo's patterns, in a text to look for.
    Sign,
}

/// A line's first fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    /// Where, in octets of the line. It is empty where something is missing.
    pub at: Range<usize>,
    pub what: What,
    /// What the word says that it is about, if it is about one, or what else
    /// the message needs.
    pub word: Vec<u8>,
}

impl Fault {
    pub(crate) fn new(what: What, at: Range<usize>) -> Self {
        Fault {
            at,
            what,
            word: Vec::new(),
        }
    }

    /// A fault of a whole word.
    pub(crate) fn about(what: What, word: &Word) -> Self {
        Fault::with(what, word.at.clone(), &word.text)
    }

    /// A fault whose message needs `text`.
    pub(crate) fn with(what: What, at: Range<usize>, text: &[u8]) -> Self {
        let mut fault = Fault::new(what, at);
        match fault.word.try_reserve_exact(text.len()) {
            Ok(()) => fault.word.extend_from_slice(text),
            Err(_) => fault.what = What::NoMemory,
        }
        fault
    }
}

impl From<NoMemory> for Fault {
    fn from(_: NoMemory) -> Self {
        Fault::new(What::NoMemory, 0..0)
    }
}

/// A word that was typed, as it can be typed again. One that began with `-`
/// stands so, without quotes. A long one is cut.
pub(crate) struct Again<'a>(pub &'a [u8]);

impl fmt::Display for Again<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // How many `-` it begins with, if it is an option that needs no quotes.
        let dashes = self.0.iter().take_while(|c| **c == b'-').count();
        let rest = self.0.get(dashes..).unwrap_or(&[]);
        let is_bare = dashes > 0 && (rest.is_empty() || plain(rest).is_some());
        let whole = if is_bare {
            str::from_utf8(self.0).unwrap_or_default().into()
        } else {
            word(self.0).unwrap_or_default()
        };
        match whole.char_indices().nth(SHOWN_WORD) {
            None => f.write_str(&whole),
            Some((end, _)) => {
                f.write_str(whole.get(..end).unwrap_or(""))?;
                f.write_str(CUT)
            }
        }
    }
}

/// How to write a plain word that begins with `-` so that it is no option and no
/// number: in quotes, or as it is with an `@` if it is a long one.
pub(crate) struct Quoted<'a>(pub &'a [u8]);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match quoted(self.0) {
            Ok(whole) if whole.chars().count() <= SHOWN_WORD => write!(f, "write {whole}"),
            _ => f.write_str("put an @ before it"),
        }
    }
}

/// How to look for a text that has signs of patterns in it.
struct Sought<'a>(&'a [u8]);

impl fmt::Display for Sought<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = as_sought(self.0).and_then(|text| quoted(&text));
        let whole = whole.unwrap_or_default();
        if !whole.is_empty() && whole.chars().count() <= SHOWN_WORD {
            write!(f, "To look for just this text, write {whole}.")
        } else if whole.starts_with('\'') {
            let signs = str::from_utf8(PATTERN_SIGNS).unwrap_or("");
            write!(
                f,
                "To look for just this text, put it in '…', with an @ before each of {signs}."
            )
        } else {
            f.write_str("Look for a shorter part of the text.")
        }
    }
}

/// **True at each place of a plain word,** whatever else stands in it. That
/// quotes help isn't: in `'…'` an `@` that the word has already means itself.
const AS_IT_IS: &str = "To have it as it is, put an @ before it.";

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let typed = Again(&self.word);
        match self.what {
            What::NoMemory => f.write_str("There is no memory for this line."),
            What::LongLine => write!(f, "The line is longer than {LINE} characters."),
            What::ManyWords => write!(f, "The line has more than {WORDS} words."),
            What::ManyCommands => write!(f, "The line has more than {COMMANDS} commands."),
            What::Unseen(char::REPLACEMENT_CHARACTER) => f.write_str(
                "U+FFFD stands where something was left out, so this isn't the name that was \
                 meant. Let Tab write it.",
            ),
            What::Unseen('\0') => f.write_str("U+0000 can't be typed: no name has it."),
            What::Unseen(c) | What::UnseenSingle(c) => {
                write!(
                    f,
                    "U+{:04X} is a character that nobody sees. If it belongs here, ",
                    u32::from(c)
                )?;
                let single = matches!(self.what, What::UnseenSingle(_));
                let whole = if single {
                    in_double(&self.word)
                } else {
                    written(&self.word)
                };
                let whole = whole.unwrap_or_default();
                if single && (self.word.is_empty() || whole.chars().count() > SHOWN_WORD) {
                    f.write_str("put the word in \"…\", with ")?;
                    for octet in c.encode_utf8(&mut [0; 4]).bytes() {
                        write!(f, "@:{octet:02x}")?;
                    }
                    return f.write_str(" for it, and an @ before each @, \" and ^.");
                }
                write!(f, "write {whole}")?;
                f.write_str(if single {
                    " for the word."
                } else if self.at.len() > c.len_utf8() {
                    " for it and the @ before it."
                } else {
                    "."
                })
            }
            What::Kept(c) if !self.word.is_empty() => {
                let what = kept(c).unwrap_or_default();
                let text = Sought(&self.word);
                write!(f, "{c} is kept for {what}. {text}")
            }
            What::Kept(c) => {
                let what = kept(c).unwrap_or_default();
                write!(f, "{c} is kept for {what}. {AS_IT_IS}")
            }
            What::Caret => f.write_str("^ in \"…\" is kept for variables. Write @^ for one."),
            What::Dots => write!(f, "... in a path is kept for patterns. {AS_IT_IS}"),
            What::Dash => write!(f, "- alone is kept for text that is typed. {AS_IT_IS}"),
            What::LineEnd => write!(
                f,
                "@ at the end of a line is kept for lines that go on. {AS_IT_IS}"
            ),
            What::PathAsName => write!(
                f,
                "{typed} is a path. No program is started by its path yet, only a command by its \
                 name."
            ),
            What::QuotedName => {
                f.write_str("A command's name stands without quotes, as in ld '/a b'.")
            }
            What::BadName => write!(
                f,
                "{typed} is no command's name. One has small letters, then digits and _ too, \
                 {NAME} in all."
            ),
            What::OpenQuote(Quote::Single) => f.write_str("The ' that ends the word is missing."),
            What::OpenQuote(Quote::Double) => {
                f.write_str("The \" that ends the word is missing. Inside, write @\" for one.")
            }
            What::BehindQuote => f.write_str(
                "After a word in quotes comes a blank, a | or the end. If this belongs to the \
                 word, put it inside.",
            ),
            What::Digits | What::Half => f.write_str(
                "After @: come two digits from 0 to 9 and a to f, as in @:0a. For @: itself, write \
                 @@:.",
            ),
            What::Needless(' ', at) => write!(
                f,
                "@:20 is a blank, which can be typed. Write {}a blank instead.",
                if at { "@ and " } else { "" }
            ),
            What::Needless(c, at) => write!(
                f,
                "@:{:02x} is {c}, which can be typed. Write {}{c} instead.",
                u32::from(c),
                if at { "@" } else { "" }
            ),
            What::Zero => f.write_str("@:00 can't be typed: no name has it."),
            What::NothingBefore => f.write_str("There is no command before this |."),
            What::NothingAfter => f.write_str("There is no command after this |."),
            What::NoCommand(near) => write!(f, "There is no command {typed}.{}", Nearby("", near)),
            What::Elsewhere(what) => write!(f, "{typed} {what}."),
            What::NoPipes => {
                f.write_str("Commands for windows hand on no text, so | does nothing here.")
            }
            What::Changes => write!(
                f,
                "{typed} changes something, so it stands alone on its line: a | could hide how it \
                 ended."
            ),
            What::NoFilter => {
                write!(
                    f,
                    "{typed} doesn't read what comes through a |, so it can't stand after one."
                )
            }
            What::FilterFirst => write!(
                f,
                "{typed} works on what another command hands on. Write that one and a | before it."
            ),
            What::NotAlone(command) => write!(
                f,
                "{typed} goes with nothing else on the line. Write {} {typed}.",
                command.name
            ),
            What::NoOption { command, near } => {
                write!(
                    f,
                    "{} has no option {typed}.{}",
                    command.name,
                    Nearby("-", near)
                )?;
                if near.names().next().is_none() && !command.options.is_empty() {
                    f.write_str(" It has -")?;
                    list(f, command.options.iter().map(|option| option.name), "-")?;
                    f.write_str(".")?;
                }
                match command.argument(0) {
                    Some(argument) => {
                        write!(f, " If it is {}, {}.", argument.of, Quoted(&self.word))
                    }
                    None => Ok(()),
                }
            }
            What::Twice(option) => write!(f, "-{option} stands twice."),
            What::Against(later, earlier) => {
                write!(
                    f,
                    "-{later} and -{earlier} don't go together. Leave one out."
                )
            }
            What::NoValue(taker, kind) => write!(f, "{taker} wants {kind} after it."),
            What::Value(taker, kind, why) => self.value(f, taker, kind, why),
            What::NoNumber(command, argument) => write!(
                f,
                "{} takes no number here. If it is {}, {}.",
                command.name,
                argument.of,
                Quoted(&self.word)
            ),
            What::ManyArguments(command) => match command.arguments.each.len() {
                0 => write!(
                    f,
                    "{} takes only options, and {typed} is none.",
                    command.name
                ),
                _ => write!(
                    f,
                    "{} takes no more after what it has. {typed} is too much.",
                    command.name
                ),
            },
            What::Missing { command, missing } => match missing {
                Missing::Argument(argument) => {
                    write!(
                        f,
                        "{} wants {}. Its form: {}",
                        command.name,
                        argument.of,
                        Form(command)
                    )
                }
                Missing::Time => write!(
                    f,
                    "{} wants a time after the date, such as 14:05.",
                    command.name
                ),
            },
            What::NoColumn {
                command,
                rows,
                near,
            } => {
                write!(
                    f,
                    "{} has no column {typed}.{} It has ",
                    command.name,
                    Nearby("", near)
                )?;
                list(f, rows.columns.iter().map(|column| column.name), "")?;
                f.write_str(".")
            }
            What::ColumnTwice => write!(f, "The column {typed} stands twice."),
            What::NoTopic(near) => write!(
                f,
                "There is no help on {typed}.{} help alone lists all.",
                Nearby("", near)
            ),
        }
    }
}

impl Fault {
    /// What is wrong with a value, and what one looks like.
    fn value(&self, f: &mut fmt::Formatter<'_>, taker: Taker, kind: Kind, why: Why) -> fmt::Result {
        let typed = Again(&self.word);
        match why {
            Why::Form => write!(f, "{taker} wants {kind}, and {typed} is none."),
            Why::Empty => write!(
                f,
                "{taker} wants {kind}, and nothing stands between these quotes."
            ),
            Why::Long => write!(f, "{typed} is longer than any path or name can be."),
            Why::Slash => write!(
                f,
                "{taker} wants a name here, and {typed} is a path. The entry stays in its directory."
            ),
            Why::Sign => {
                let signs = str::from_utf8(PATTERN_SIGNS).unwrap_or("");
                let text = Sought(&self.word);
                write!(f, "The signs {signs} are kept for patterns. {text}")
            }
        }
    }
}

/// Behind a sentence about something that there isn't.
struct Nearby(&'static str, Near);

impl fmt::Display for Nearby {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Nearby(before, near) = self;
        for (n, name) in near.names().enumerate() {
            f.write_str(if n == 0 { " Near to it: " } else { ", " })?;
            write!(f, "{before}{name}")?;
        }
        match near.names().next() {
            Some(_) => f.write_str("."),
            None => Ok(()),
        }
    }
}

/// `a, b and c`, each but the first with something before it.
fn list<'a>(
    f: &mut fmt::Formatter<'_>,
    names: impl Iterator<Item = &'a str>,
    before: &str,
) -> fmt::Result {
    let mut names = names.peekable();
    let mut first = true;
    while let Some(name) = names.next() {
        let last = names.peek().is_none();
        match (first, last) {
            (true, _) => {}
            (false, false) => write!(f, ", {before}")?,
            (false, true) => write!(f, " and {before}")?,
        }
        f.write_str(name)?;
        first = false;
    }
    Ok(())
}

impl fmt::Display for Taker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Taker::Command(command) => f.write_str(command.name),
            Taker::Option(_, option) => write!(f, "-{option}"),
        }
    }
}

/// What a value has to be, with its form where that isn't clear.
impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Kind::Path => f.write_str("a path"),
            Kind::Entry => f.write_str("a name"),
            Kind::Target => f.write_str("a path to lead to"),
            Kind::Text => f.write_str("a text"),
            Kind::Sought => f.write_str("a text to look for"),
            Kind::Server => f.write_str("the name of a server"),
            Kind::OneOf(words) => {
                f.write_str("one of ")?;
                list(f, words.iter().copied(), "")
            }
            Kind::Number { least, most, .. } => {
                write!(f, "a whole number from {least} to {most}")
            }
            Kind::DateAndTime => f.write_str("a date and a time, as in 2026-12-24 14:05:00"),
            Kind::Since => f.write_str("a time, as in 14:05, 2026-12-24 or 2026-12-24T14:05:00Z"),
            Kind::Columns => f.write_str("names of columns, with a comma between two"),
            Kind::Topic => f.write_str("a command's name"),
        }
    }
}

/// A command's form in one line: its name, its arguments, and that there are
/// options.
pub struct Form(pub &'static Command);

impl fmt::Display for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let arguments = &self.0.arguments;
        f.write_str(self.0.name)?;
        for (n, argument) in arguments.each.iter().enumerate() {
            let again = arguments.more && n + 1 == arguments.each.len();
            let (open, close) = if n < arguments.needed {
                ("", "")
            } else {
                ("[", "]")
            };
            let dots = if again { " …" } else { "" };
            write!(f, " {open}{}{dots}{close}", argument.name)?;
        }
        Ok(())
    }
}
