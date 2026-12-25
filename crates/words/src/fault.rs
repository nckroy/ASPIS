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
    letters::kept,
    limits::{COMMANDS, LINE, NAME, WORDS},
    parse::{Quote, Word},
    taste::{CUT, SHOWN_WORD},
    written::word,
};

/// What is wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    NoMemory,

    // The reader's: how the line is written.
    LongLine,
    ManyWords,
    ManyCommands,
    /// A character that nobody sees.
    Unseen(char),
    /// A character that is kept for later.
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
    /// `@:41`, which is just an `A`.
    Needless(char),
    /// `@:00`.
    Zero,
    /// An `@:0` that the cursor stands behind. Only completion sees it.
    Half,
    NothingBefore,
    NothingAfter,
}

/// A line's first fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    /// Where, in octets of the line. It is empty where something is missing.
    pub at: Range<usize>,
    pub what: What,
    /// What the word says that it is about, if it is about one.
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
        let mut fault = Fault::new(what, word.at.clone());
        match fault.word.try_reserve_exact(word.text.len()) {
            Ok(()) => fault.word.extend_from_slice(&word.text),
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

/// A word that was typed, as it can be typed again. A long one is cut.
pub(crate) struct Again<'a>(pub &'a [u8]);

impl fmt::Display for Again<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = word(self.0).unwrap_or_default();
        match whole.char_indices().nth(SHOWN_WORD) {
            None => f.write_str(&whole),
            Some((end, _)) => {
                f.write_str(whole.get(..end).unwrap_or(""))?;
                f.write_str(CUT)
            }
        }
    }
}

const AS_IT_IS: &str = "To have it as it is, put the word in '…'.";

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
            What::Unseen(c) => {
                write!(
                    f,
                    "U+{:04X} is a character that nobody sees. If it belongs here, write ",
                    u32::from(c)
                )?;
                for octet in c.encode_utf8(&mut [0; 4]).bytes() {
                    write!(f, "@:{octet:02x}")?;
                }
                f.write_str(".")
            }
            What::Kept(c) => {
                let what = kept(c).unwrap_or("later");
                write!(f, "{c} is kept for {what}. {AS_IT_IS}")
            }
            What::Caret => {
                f.write_str("^ in \"…\" is kept for variables. Write @^, or put the word in '…'.")
            }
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
            What::Needless(c) => write!(
                f,
                "@:{:02x} is {c}, which can be typed. Write {}.",
                u32::from(c),
                Again(c.encode_utf8(&mut [0; 4]).as_bytes())
            ),
            What::Zero => f.write_str("@:00 is in no name and in no text."),
            What::NothingBefore => f.write_str("There is no command before this |."),
            What::NothingAfter => f.write_str("There is no command after this |."),
        }
    }
}
