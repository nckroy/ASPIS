// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A typed line as commands and words. **It knows no command:** which there
//! are, and what they take, is the check's matter.
//!
//! ```text
//! name  [argument | -option [value]] ...   { |  name ... }   [# comment]
//! ```
//!
//! - Words stand between blanks. `'…'` takes everything up to the next `'` as
//!   it is. `"…"` does too, but for `@"`, `@@`, `@^` and `@:0a`. A quote counts
//!   only at a word's beginning.
//! - `@` makes a special character ordinary, and is ordinary itself before any
//!   other. `@:0a` stands for an octet.
//! - `|` hands the text of one command to the next. `#` at a word's beginning
//!   starts a comment.
//! - The characters in [`KEPT`](crate::letters::KEPT) are errors unless they
//!   are quoted or have an `@` before them, so that they can get a meaning
//!   later. So are `...` as a part of a path, `-` alone, `@` at the end of a
//!   line, and a path in the place of a name.
//!
//! **Time and memory.** It goes through the line once, without a step back and
//! without recursion, and stops at the first fault. The line's length is
//! checked before anything is stored, and what is stored isn't longer than the
//! line and its [`WORDS`].

use alloc::vec::Vec;
use core::ops::Range;

use crate::{
    NoMemory,
    fault::{Fault, What},
    letters::{is_blank, is_seen, is_special, kept},
    limits::{COMMANDS, LINE, NAME, WORDS},
    table::PATTERN_SIGNS,
    written::{Inside, inside, octet},
};

/// What a word can be, by how it was typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An argument, or a command's name.
    Word,
    /// It begins with `-` and goes on, and neither a quote nor an `@` stands
    /// before that.
    Option,
    /// A `-` with nothing but digits after it. No option is named so.
    Number,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quote {
    /// `'…'`
    Single,
    /// `"…"`
    Double,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Word {
    /// Where it stands in the line, in octets, with its quotes.
    pub at: Range<usize>,
    /// What it says, without its quotes and `@`s. It needn't be UTF-8.
    pub text: Vec<u8>,
    pub kind: Kind,
    pub quote: Option<Quote>,
}

/// A command as it was typed: its name, and then its words.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Typed {
    pub words: Vec<Word>,
    /// Where the `|` before it stands, if there is one.
    pub pipe: Option<usize>,
}

/// The commands of a line, each with its name at least. A line that is empty,
/// or only a comment, has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Line {
    pub commands: Vec<Typed>,
}

/// Reads a line. Whoever has octets checks first that they are UTF-8.
pub fn parse(line: &str) -> Result<Line, Fault> {
    let mut read = Reader::new(line, false);
    read.all()?;
    Ok(read.line)
}

/// What stands before a cursor, for completion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cut {
    pub line: Line,
    /// Whether the last word touches the cursor, and may go on.
    pub touches: bool,
    /// Whether the quote that it began with is still open.
    pub open: bool,
    pub in_comment: bool,
}

/// Reads the part of a line before a cursor. Its last word may be unfinished,
/// and then nothing is said about it.
pub fn parse_cut(line: &str) -> Result<Cut, Fault> {
    let mut read = Reader::new(line, true);
    read.all()?;
    let last = read.line.commands.last().and_then(|c| c.words.last());
    Ok(Cut {
        touches: last.is_some_and(|word| word.at.end == line.len()),
        open: read.open,
        in_comment: read.comment,
        line: read.line,
    })
}

/// Whether a line reads `text` as one plain word that says just that, and that
/// is neither an option nor a number.
pub(crate) fn is_plain(text: &str) -> bool {
    let mut read = Reader::new(text, false);
    !text.is_empty()
        && read.first().is_some_and(|c| !matches!(c, '\'' | '"' | '#'))
        && read.plain(0).is_ok_and(|word| {
            read.at == text.len() && word.kind == Kind::Word && word.text == text.as_bytes()
        })
}

/// Whether a command may have this name.
pub fn is_name(text: &[u8]) -> bool {
    text.len() <= NAME
        && text.first().is_some_and(u8::is_ascii_lowercase)
        && text
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

struct Reader<'a> {
    source: &'a str,
    at: usize,
    line: Line,
    words: usize,
    /// Whether the word that comes is a text to look for.
    sought: bool,
    /// Whether the text ends at a cursor, and not where the line does.
    cut: bool,
    open: bool,
    comment: bool,
}

impl<'a> Reader<'a> {
    fn new(source: &'a str, cut: bool) -> Self {
        Reader {
            source,
            at: 0,
            line: Line::default(),
            words: 0,
            sought: false,
            cut,
            open: false,
            comment: false,
        }
    }

    fn rest(&self) -> &'a str {
        self.source.get(self.at..).unwrap_or("")
    }

    /// The character that comes next.
    fn first(&self) -> Option<char> {
        #[cfg(any(test, feature = "steps"))]
        crate::steps::count();
        self.rest().chars().next()
    }

    /// A fault at the next `octets` octets.
    fn fault<T>(&self, what: What, octets: usize) -> Result<T, Fault> {
        Err(Fault::new(what, self.at..self.at + octets))
    }

    /// A fault at the next `octets` octets, with an unseen character as their
    /// end. They mean what they say, one by one.
    fn unseen<T>(&self, c: char, octets: usize) -> Result<T, Fault> {
        let at = self.at..self.at + octets;
        let text = self.source.get(at.clone()).unwrap_or("");
        Err(Fault::with(What::Unseen(c), at, text.as_bytes()))
    }

    /// A fault at an unseen character in `'…'`, whose text begins at `from`. The
    /// message needs all of that text, and the reading ends here.
    fn unseen_in_single<T>(&self, c: char, from: usize) -> Result<T, Fault> {
        if matches!(c, '\0' | char::REPLACEMENT_CHARACTER) {
            return self.unseen(c, c.len_utf8());
        }
        let rest = self.source.get(from..).unwrap_or("");
        let text = rest.split_once('\'').map_or("", |(text, _)| text);
        // These have messages of their own, and no form that helps.
        let is_told = !text.contains(['\0', char::REPLACEMENT_CHARACTER]);
        let text = if is_told { text } else { "" };
        let at = self.at..self.at + c.len_utf8();
        Err(Fault::with(What::UnseenSingle(c), at, text.as_bytes()))
    }

    /// A fault at `c` in the plain word from `from` on, which is kept.
    fn kept<T>(&self, c: char, from: usize) -> Result<T, Fault> {
        let at = self.at..self.at + c.len_utf8();
        if self.sought && u8::try_from(c).is_ok_and(|c| PATTERN_SIGNS.contains(&c)) {
            let rest = self.source.get(from..).unwrap_or("");
            let word = rest.split([' ', '\t', '|']).next().unwrap_or("");
            // An `@` in it may mean something, so then it doesn't say what it is.
            if word.chars().all(|c| c != '@' && is_seen(c)) {
                return Err(Fault::with(What::Kept(c), at, word.as_bytes()));
            }
        }
        Err(Fault::new(What::Kept(c), at))
    }

    fn all(&mut self) -> Result<(), Fault> {
        // It looks no further than the bound, however long the line is.
        if let Some((over, _)) = self.source.char_indices().nth(LINE) {
            return Err(Fault::new(What::LongLine, over..self.source.len()));
        }
        let mut command = Typed::default();
        while let Some(c) = self.first() {
            match c {
                c if is_blank(c) => self.at += 1,
                '#' => self.comment()?,
                '|' => {
                    if command.words.is_empty() {
                        return self.fault(What::NothingBefore, 1);
                    }
                    if self.line.commands.len() + 1 == COMMANDS {
                        return self.fault(What::ManyCommands, 1);
                    }
                    let next = Typed {
                        pipe: Some(self.at),
                        ..Typed::default()
                    };
                    self.keep(core::mem::replace(&mut command, next))?;
                    self.at += 1;
                }
                _ => {
                    let from = self.at;
                    // Only filters stand behind a `|`, so this is what somebody
                    // looks for.
                    self.sought = command.pipe.is_some() && !command.words.is_empty();
                    let word = self.word()?;
                    self.words += 1;
                    if self.words > WORDS {
                        return Err(Fault::new(What::ManyWords, from..self.at));
                    }
                    if command.words.is_empty() && !self.is_unfinished() {
                        self.name(&word)?;
                    }
                    command.words.try_reserve(1).map_err(NoMemory::from)?;
                    command.words.push(word);
                }
            }
        }
        match command.pipe {
            Some(pipe) if command.words.is_empty() && !self.cut => {
                Err(Fault::new(What::NothingAfter, pipe..pipe + 1))
            }
            None if command.words.is_empty() => Ok(()),
            _ => self.keep(command),
        }
    }

    fn keep(&mut self, command: Typed) -> Result<(), Fault> {
        let commands = &mut self.line.commands;
        commands.try_reserve(1).map_err(NoMemory::from)?;
        commands.push(command);
        Ok(())
    }

    /// Whether what was read last touches a cursor, and may go on.
    fn is_unfinished(&self) -> bool {
        self.cut && self.at == self.source.len()
    }

    /// Nothing in a comment counts, but nobody may hide something in it.
    fn comment(&mut self) -> Result<(), Fault> {
        self.comment = true;
        while let Some(c) = self.first() {
            if !is_seen(c) && c != '\t' {
                return self.unseen(c, c.len_utf8());
            }
            self.at += c.len_utf8();
        }
        Ok(())
    }

    fn name(&self, word: &Word) -> Result<(), Fault> {
        let what = if word.quote.is_some() {
            What::QuotedName
        } else if word.text.contains(&b'/') {
            What::PathAsName
        } else if is_name(&word.text) {
            return Ok(());
        } else {
            What::BadName
        };
        Err(Fault::about(what, word))
    }

    fn word(&mut self) -> Result<Word, Fault> {
        let from = self.at;
        let quote = match self.first() {
            Some('\'') => Quote::Single,
            Some('"') => Quote::Double,
            _ => return self.plain(from),
        };
        self.at += 1;
        let mut text = Text(Vec::new());
        let closed = match quote {
            Quote::Single => self.single(&mut text)?,
            Quote::Double => self.double(&mut text)?,
        };
        if !closed {
            if !self.cut {
                return Err(Fault::new(What::OpenQuote(quote), from..from + 1));
            }
            self.open = true;
        }
        match self.first() {
            Some(c) if !is_blank(c) && c != '|' => self.fault(What::BehindQuote, c.len_utf8()),
            _ => Ok(Word {
                at: from..self.at,
                text: text.0,
                kind: Kind::Word,
                quote: Some(quote),
            }),
        }
    }

    /// Reads up to the closing quote and takes it, and says whether there was
    /// one.
    fn single(&mut self, text: &mut Text) -> Result<bool, Fault> {
        let from = self.at;
        while let Some(c) = self.first() {
            if c == '\'' {
                self.at += 1;
                return Ok(true);
            }
            if !is_seen(c) {
                return self.unseen_in_single(c, from);
            }
            self.seen(c, text)?;
        }
        Ok(false)
    }

    fn double(&mut self, text: &mut Text) -> Result<bool, Fault> {
        loop {
            let (what, taken) = match inside(self.rest()) {
                Ok(read) => read,
                Err((What::Digits, _)) if self.is_half_escape() => {
                    return self.fault(What::Half, 0);
                }
                Err((What::Unseen(c), octets)) => return self.unseen(c, octets),
                Err((what, octets)) => return self.fault(what, octets),
            };
            match what {
                Inside::End => return Ok(false),
                Inside::Char(c) => text.push(c)?,
                Inside::Octet(0) => return self.fault(What::Zero, taken),
                Inside::Octet(octet) => text.octets(&[octet])?,
                Inside::Close => {}
            }
            self.at += taken;
            if what == Inside::Close {
                return Ok(true);
            }
        }
    }

    /// Whether the cursor stands in the middle of an `@:0a`.
    fn is_half_escape(&self) -> bool {
        let digits = self.rest().get(2..).unwrap_or("");
        self.cut && digits.len() < 2 && digits.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    }

    /// Takes `c` as itself, if a person can see it.
    fn seen(&mut self, c: char, text: &mut Text) -> Result<(), Fault> {
        if !is_seen(c) {
            return self.unseen(c, c.len_utf8());
        }
        text.push(c)?;
        self.at += c.len_utf8();
        Ok(())
    }

    fn plain(&mut self, from: usize) -> Result<Word, Fault> {
        let mut text = Text(Vec::new());
        // Whether a part of a path begins here.
        let mut part = true;
        while let Some(c) = self.first() {
            let begins = core::mem::replace(&mut part, c == '/');
            match c {
                c if is_blank(c) || c == '|' => break,
                '@' => self.escaped(from, begins, &mut text)?,
                '.' if begins && self.are_dots(0) => return self.fault(What::Dots, 3),
                c => match kept(c) {
                    Some(_) => return self.kept(c, from),
                    None => self.seen(c, &mut text)?,
                },
            }
        }
        let at = from..self.at;
        let kind = match self
            .source
            .get(at.clone())
            .and_then(|w| w.strip_prefix('-'))
        {
            None => Kind::Word,
            Some("") if !self.is_unfinished() => return Err(Fault::new(What::Dash, at)),
            Some(digits) if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()) => {
                Kind::Number
            }
            Some(_) => Kind::Option,
        };
        Ok(Word {
            at,
            text: text.0,
            kind,
            quote: None,
        })
    }

    /// Whether `...` comes after `octets` octets, and is a whole part of a
    /// path.
    fn are_dots(&self, octets: usize) -> bool {
        let after = self.rest().get(octets..).unwrap_or("").strip_prefix("...");
        after.is_some_and(|after| {
            after
                .chars()
                .next()
                .is_none_or(|c| is_blank(c) || matches!(c, '|' | '/'))
        })
    }

    /// Reads an `@` in a plain word, and the character after it if the `@`
    /// makes that ordinary.
    fn escaped(&mut self, from: usize, begins: bool, text: &mut Text) -> Result<(), Fault> {
        let after = self.rest().get(1..).unwrap_or("");
        match after.chars().next() {
            None if !self.cut => return self.fault(What::LineEnd, 1),
            Some(':') => match octet(after.get(1..).unwrap_or("")) {
                Ok(0) => return self.fault(What::Zero, 4),
                Ok(octet) => {
                    text.octets(&[octet])?;
                    self.at += 4;
                }
                Err((What::Digits, _)) if self.is_half_escape() => {
                    return self.fault(What::Half, 0);
                }
                Err((What::Needless(c, _), octets)) => {
                    let at = is_special(c) || c == '-' && self.at == from;
                    return self.fault(What::Needless(c, at), octets);
                }
                Err((what, octets)) => return self.fault(what, octets),
            },
            Some(c) if is_special(c) || (c == '-' && self.at == from) => {
                text.push(c)?;
                self.at += 1 + c.len_utf8();
            }
            Some('.') if begins && self.are_dots(1) => {
                text.octets(b"...")?;
                self.at += 4;
            }
            // As with a blank, it is the tab alone that is meant.
            Some('\t') => {
                let at = self.at..self.at + 2;
                return Err(Fault::with(What::Unseen('\t'), at, b"\t"));
            }
            Some(c) if !is_seen(c) => return self.unseen(c, 1 + c.len_utf8()),
            _ => {
                text.push('@')?;
                self.at += 1;
            }
        }
        Ok(())
    }
}

/// What a word says.
struct Text(Vec<u8>);

impl Text {
    fn octets(&mut self, octets: &[u8]) -> Result<(), NoMemory> {
        self.0.try_reserve(octets.len())?;
        self.0.extend_from_slice(octets);
        Ok(())
    }

    fn push(&mut self, c: char) -> Result<(), NoMemory> {
        self.octets(c.encode_utf8(&mut [0; 4]).as_bytes())
    }
}
