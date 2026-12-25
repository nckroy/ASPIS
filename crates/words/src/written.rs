// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one written form of a field: what stands between the tabs of a pipe, and
//! between `"…"` in a line that is typed. **So whoever puts `"…"` around a name
//! from a pipe has a word that names the same thing,** whatever octets the name
//! has.
//!
//! - `@@`, `@"` and `@^` stand for the second character.
//! - `@:0a` stands for one octet: of a character that nobody sees
//!   ([`UNSEEN`](crate::letters::UNSEEN)), or one that isn't UTF-8.
//! - A mark that would join what stands before the field, or after another `@:`,
//!   is written so too. So is a sign that would join what comes after.
//! - Everything else stands for itself.
//!
//! There is one form for each field, and [`inside`] alone reads it, for the
//! line's reader and for the filters.
//!
//! **Zero.** No name has a zero octet, but a text of a server's may. It is
//! written `@:00`. The filters read that, and a typed line can't have it.

use alloc::{string::String, vec::Vec};
use core::str::{Chars, Utf8Chunks};

use crate::{
    NoMemory,
    fault::What,
    letters::{is_seen, is_sign, joined, leans_back, leans_forward},
    parse,
};

/// A part of a written field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece {
    /// The character as it is.
    Itself(char),
    /// One of `@`, `"` and `^`, with an `@` before it.
    Sign(char),
    /// `@:` and two digits.
    Octet(u8),
}

/// The parts of `text` as it is written.
#[derive(Clone)]
pub struct Pieces<'a> {
    chunks: Utf8Chunks<'a>,
    chars: Chars<'a>,
    /// What isn't UTF-8 and comes after `chars`.
    broken: &'a [u8],
    /// The octets of a character that isn't written as it is.
    octets: [u8; 4],
    waiting: core::ops::Range<usize>,
    /// The character before, if it stood for itself.
    before: Option<char>,
    /// How many characters come now that join what is after them, and whether
    /// what is after them all stands for itself. It is looked for once.
    forward: (usize, bool),
}

pub fn pieces(text: &[u8]) -> Pieces<'_> {
    Pieces {
        chunks: text.utf8_chunks(),
        chars: "".chars(),
        broken: &[],
        octets: [0; 4],
        waiting: 0..0,
        before: None,
        forward: (0, false),
    }
}

impl Pieces<'_> {
    /// Whether `c`, which was just taken, can stand for itself.
    fn stands(&mut self, c: char) -> bool {
        #[cfg(any(test, feature = "steps"))]
        crate::steps::count();
        is_seen(c)
            && (!leans_back(c) || self.before.is_some_and(|before| joined(before, c)))
            && (!leans_forward(c) || self.is_followed())
    }

    fn is_followed(&mut self) -> bool {
        if self.forward.0 == 0 {
            self.forward = (1, false);
            for c in self.chars.clone() {
                #[cfg(any(test, feature = "steps"))]
                crate::steps::count();
                if is_seen(c) && leans_forward(c) {
                    self.forward.0 += 1;
                } else {
                    self.forward.1 = is_seen(c) && !is_sign(c);
                    break;
                }
            }
        }
        self.forward.0 -= 1;
        self.forward.1
    }
}

impl Iterator for Pieces<'_> {
    type Item = Piece;

    fn next(&mut self) -> Option<Piece> {
        loop {
            if let Some(octet) = self.waiting.next().and_then(|at| self.octets.get(at)) {
                return Some(Piece::Octet(*octet));
            }
            if let Some(c) = self.chars.next() {
                if is_sign(c) {
                    self.before = None;
                    return Some(Piece::Sign(c));
                }
                if self.stands(c) {
                    self.before = Some(c);
                    return Some(Piece::Itself(c));
                }
                self.before = None;
                self.waiting = 0..c.encode_utf8(&mut self.octets).len();
                continue;
            }
            if let Some((octet, rest)) = self.broken.split_first() {
                self.broken = rest;
                self.before = None;
                return Some(Piece::Octet(*octet));
            }
            let chunk = self.chunks.next()?;
            self.chars = chunk.valid().chars();
            self.broken = chunk.invalid();
        }
    }
}

/// Adds a character to a text that grows with what comes in.
fn push(to: &mut String, c: char) -> Result<(), NoMemory> {
    to.try_reserve(c.len_utf8())?;
    to.push(c);
    Ok(())
}

/// Writes `text` as a field, at the end of `to`.
pub fn write(text: &[u8], to: &mut String) -> Result<(), NoMemory> {
    to.try_reserve(text.len())?;
    for piece in pieces(text) {
        match piece {
            Piece::Itself(c) => push(to, c)?,
            Piece::Sign(c) => {
                push(to, '@')?;
                push(to, c)?;
            }
            Piece::Octet(octet) => {
                for c in escape(octet) {
                    push(to, c)?;
                }
            }
        }
    }
    Ok(())
}

/// `@:` and two small hexadecimal digits.
pub(crate) fn escape(octet: u8) -> [char; 4] {
    let digit = |four: u8| char::from_digit(u32::from(four), 16).unwrap_or('0');
    ['@', ':', digit(octet >> 4), digit(octet & 0xf)]
}

/// `text` as a field.
pub fn written(text: &[u8]) -> Result<String, NoMemory> {
    let mut to = String::new();
    write(text, &mut to)?;
    Ok(to)
}

/// `text` as a word in `"…"`.
pub fn in_double(text: &[u8]) -> Result<String, NoMemory> {
    let mut to = String::new();
    push(&mut to, '"')?;
    write(text, &mut to)?;
    push(&mut to, '"')?;
    Ok(to)
}

/// `text` as a word in `'…'`, or in `"…"` if it has a `'` or something that
/// can't be typed.
pub fn quoted(text: &[u8]) -> Result<String, NoMemory> {
    let raw = |piece| match piece {
        Piece::Itself(c) | Piece::Sign(c) => c != '\'',
        Piece::Octet(_) => false,
    };
    match core::str::from_utf8(text) {
        Ok(as_it_is) if pieces(text).all(raw) => {
            let mut to = String::new();
            to.try_reserve(text.len() + 2)?;
            to.push('\'');
            to.push_str(as_it_is);
            to.push('\'');
            Ok(to)
        }
        _ => in_double(text),
    }
}

/// The word that a person types for `text`: as it is if a line would read it so,
/// and else quoted.
pub fn word(text: &[u8]) -> Result<String, NoMemory> {
    let Some(plain) = plain(text) else {
        return quoted(text);
    };
    let mut to = String::new();
    to.try_reserve(plain.len())?;
    to.push_str(plain);
    Ok(to)
}

/// `text` itself, if it needs no quotes.
pub fn plain(text: &[u8]) -> Option<&str> {
    let as_it_is = core::str::from_utf8(text).ok()?;
    let seen = !pieces(text).any(|piece| matches!(piece, Piece::Octet(_)));
    // The line's own reader says it, so that the two can't differ.
    (seen && parse::is_plain(as_it_is)).then_some(as_it_is)
}

/// What stands first in a text between `"…"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Inside {
    Char(char),
    Octet(u8),
    /// The quote that ends it.
    Close,
    /// Nothing is left.
    End,
}

/// Reads what stands first in `rest`, a text between `"…"` or a field, and says
/// how many octets of it that took. **The one reader of the written form.**
pub(crate) fn inside(rest: &str) -> Result<(Inside, usize), (What, usize)> {
    #[cfg(any(test, feature = "steps"))]
    crate::steps::count();
    let mut chars = rest.chars();
    let Some(c) = chars.next() else {
        return Ok((Inside::End, 0));
    };
    match c {
        '"' => Ok((Inside::Close, 1)),
        '^' => Err((What::Caret, 1)),
        '@' => match chars.next() {
            Some(':') => octet(chars.as_str()).map(|octet| (Inside::Octet(octet), 4)),
            Some(sign) if is_sign(sign) => Ok((Inside::Char(sign), 2)),
            // Before the `@:` that this one is to be, the `@` would have a
            // meaning. So the two are one mistake.
            Some(c) if !is_seen(c) => Err((What::Unseen(c), 1 + c.len_utf8())),
            _ => Ok((Inside::Char('@'), 1)),
        },
        c if is_seen(c) => Ok((Inside::Char(c), c.len_utf8())),
        c => Err((What::Unseen(c), c.len_utf8())),
    }
}

/// The octet that `@:` and what follows it stand for. An error's octets count
/// from the `@`.
pub(crate) fn octet(after: &str) -> Result<u8, (What, usize)> {
    let mut octet = 0;
    let mut chars = after.chars();
    for read in 0..2 {
        let digit = match chars.next() {
            Some(c @ '0'..='9') => c as u8 - b'0',
            Some(c @ 'a'..='f') => c as u8 - b'a' + 10,
            _ => return Err((What::Digits, 2 + read)),
        };
        octet = octet << 4 | digit;
    }
    match octet {
        0x20..0x7f => {
            let c = char::from(octet);
            Err((What::Needless(c, is_sign(c)), 4))
        }
        octet => Ok(octet),
    }
}

/// Why a text isn't a written field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    NoMemory,
    /// It isn't in the form, from this octet on.
    At(usize),
}

impl From<NoMemory> for Unread {
    fn from(_: NoMemory) -> Self {
        Unread::NoMemory
    }
}

/// What a written field says.
pub fn decoded(field: &str) -> Result<Vec<u8>, Unread> {
    let mut text = Vec::new();
    decode(field, &mut text)?;
    Ok(text)
}

/// Puts what a written field says at the end of `text`.
pub fn decode(field: &str, text: &mut Vec<u8>) -> Result<(), Unread> {
    // No part is longer than it is written.
    text.try_reserve(field.len()).map_err(NoMemory::from)?;
    let mut at = 0;
    loop {
        match inside(field.get(at..).unwrap_or("")) {
            Ok((Inside::End, _)) => return Ok(()),
            Ok((Inside::Close, _)) | Err(_) => return Err(Unread::At(at)),
            Ok((Inside::Char(c), taken)) => {
                text.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                at += taken;
            }
            Ok((Inside::Octet(octet), taken)) => {
                text.push(octet);
                at += taken;
            }
        }
    }
}
