// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The text of a line: one line, of whole characters, that can't drive a
//! terminal and can't pass for another line.

use core::fmt::{self, Write as _};
use core::str::Utf8Error;

use idl_rt::wire::is_noncharacter;

/// What stands for a character that isn't one (U+FFFD).
const STRANGE: char = char::REPLACEMENT_CHARACTER;

/// The character that a log shows for `c`. A control character and a line or
/// paragraph separator become a space, so that a text is one line and moves
/// no cursor. What changes the direction of text, and could make a line look
/// like another, becomes U+FFFD, and so does a noncharacter, which wire text
/// can't have (ADR 0062, rule 4).
pub fn clean(c: char) -> char {
    match c {
        '\u{2028}' | '\u{2029}' => ' ',
        c if c.is_control() => ' ',
        '\u{061c}'
        | '\u{200e}'
        | '\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}' => STRANGE,
        c if is_noncharacter(c) => STRANGE,
        c => c,
    }
}

/// Prints a text that somebody else wrote, with [`clean`] over each
/// character. The front end does it on writing, and whoever shows a record
/// does it again: a server may write its ring by hand.
#[derive(Clone, Copy, Debug)]
pub struct Clean<'a>(pub &'a str);

impl fmt::Display for Clean<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.chars().try_for_each(|c| f.write_char(clean(c)))
    }
}

/// A text of at most `N` octets, as a formatter writes it. What doesn't fit
/// is cut at a whole character, and nothing follows the cut.
#[derive(Clone, Debug)]
pub struct Text<const N: usize> {
    octets: [u8; N],
    len: usize,
    room: usize,
    cut: bool,
}

impl<const N: usize> Text<N> {
    /// An empty text with room for `room` octets, or for `N` if that is
    /// less.
    pub const fn new(room: usize) -> Text<N> {
        Text {
            octets: [0; N],
            len: 0,
            room: if room < N { room } else { N },
            cut: false,
        }
    }

    pub fn as_str(&self) -> &str {
        // Whole characters were written, so this never fails.
        let text: Result<&str, Utf8Error> =
            core::str::from_utf8(self.octets.get(..self.len).unwrap_or(&[]));
        text.unwrap_or("?")
    }

    /// Whether something didn't fit.
    pub fn is_cut(&self) -> bool {
        self.cut
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> fmt::Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.chars().try_for_each(|c| self.write_char(c))
    }

    fn write_char(&mut self, c: char) -> fmt::Result {
        let c = clean(c);
        let end = self.len + c.len_utf8();
        if self.cut || end > self.room {
            self.cut = true;
            return Err(fmt::Error);
        }
        let to = self.octets.get_mut(self.len..end).ok_or(fmt::Error)?;
        c.encode_utf8(to);
        self.len = end;
        Ok(())
    }
}

/// The most octets that [`Quoted`] prints between its quotation marks.
pub const QUOTED: usize = 64;

/// A text that comes from a client: a word that it asked for, such as the
/// name of an unknown setting. **Not for names of a directory, paths or a
/// call's arguments,** which aren't logged at all.
///
/// It is printed between quotation marks. In it, a quotation mark and a
/// backslash have a backslash before them, what [`clean`] would replace is
/// `\u{...}`, and an octet that is no UTF-8 is `\x..`. After [`QUOTED`]
/// octets it is cut, between two characters, and `..` follows the last
/// quotation mark. So a reader of the log sees where the client's text ends.
#[derive(Clone, Copy)]
pub struct Quoted<'a>(&'a [u8]);

impl<'a> Quoted<'a> {
    pub fn new<T: AsRef<[u8]> + ?Sized>(text: &'a T) -> Quoted<'a> {
        Quoted(text.as_ref())
    }

    /// Writes the text's start, and says whether that was all.
    fn escaped(&self, to: &mut Text<QUOTED>) -> Result<(), fmt::Error> {
        for chunk in self.0.utf8_chunks() {
            for c in chunk.valid().chars() {
                match c {
                    '"' | '\\' => whole(to, format_args!("\\{c}"))?,
                    c if clean(c) != c => whole(to, format_args!("\\u{{{:x}}}", u32::from(c)))?,
                    c => to.write_char(c)?,
                }
            }
            for octet in chunk.invalid() {
                whole(to, format_args!("\\x{octet:02x}"))?;
            }
        }
        Ok(())
    }
}

/// Writes all of `what` or nothing, so that no escape is cut in two.
fn whole(to: &mut Text<QUOTED>, what: fmt::Arguments<'_>) -> fmt::Result {
    let before = to.len;
    to.write_fmt(what).inspect_err(|_| to.len = before)
}

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = Text::new(QUOTED);
        let all = self.escaped(&mut text).is_ok();
        write!(f, "\"{}\"{}", text.as_str(), if all { "" } else { ".." })
    }
}

impl fmt::Debug for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
