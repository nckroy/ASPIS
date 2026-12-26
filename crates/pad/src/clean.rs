// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is kept of a text that comes in: a program's, a person's, a name, a
//! prompt or a title. **All that a pad stores went through here,** so what is
//! shown, copied and searched is the same clean text.
//!
//! Nothing follows an escape sequence: there is no terminal in here (ADR
//! 0011). A character that a pad doesn't show becomes a mark, [`MARK`], so a
//! person sees that something was there. What stays, whatever it is: letters
//! of every script in the order in which they came, and what joins them.

use alloc::string::String;
use core::str::{Chars, Utf8Chunks};

use crate::{NoMemory, cluster, taste::MARK};

/// Code points that become [`MARK`], from the first to the last of each row.
/// `C` and `Cf` are Unicode's general categories.
///
/// Three that can't be seen stay, since emoji and some scripts need them: the
/// joiner and the non-joiner (U+200D, U+200C) and the variation selectors
/// (U+FE00 to U+FE0F, U+180B to U+180D, U+180F). They belong to the character
/// before them, and one that has none before it is shown as a mark.
pub const MARKED: &[(u32, u32)] = &[
    // Control characters, but for the tab. A line end is `cleaned`'s matter.
    (0x0000, 0x0008),
    (0x000a, 0x001f),
    (0x007f, 0x009f),
    // Not seen: a hyphen that shows only at a line's end, a joiner without
    // effect, and letters that are blank.
    (0x00ad, 0x00ad),
    (0x034f, 0x034f),
    // The writing's direction.
    (0x061c, 0x061c),
    (0x115f, 0x1160),
    (0x17b4, 0x17b5),
    (0x180e, 0x180e),
    // A space without width.
    (0x200b, 0x200b),
    // The writing's direction, and between them the ends of a line and of a
    // paragraph.
    (0x200e, 0x200f),
    (0x2028, 0x202e),
    // Not seen, up to U+2064 and from U+206A on. The writing's direction, from
    // U+2066 to U+2069.
    (0x2060, 0x206f),
    (0x3164, 0x3164),
    // Noncharacters, which wire text can't have (ADR 0062, rule 4). The last
    // two of each plane are below.
    (0xfdd0, 0xfdef),
    // The byte order mark, and a blank letter.
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    // Not given to anything and not to be seen, and notes between lines.
    (0xfff0, 0xfffb),
    // How to put hieroglyphs together, two blank ones, shorthand and notes of
    // music.
    (0x13430, 0x1343f),
    (0x13441, 0x13442),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    // Tags, which can hide a text in a text, and more selectors.
    (0xe0000, 0xe0fff),
];

/// What a pad keeps of `c`: itself, or [`MARK`].
pub fn clean(c: char) -> char {
    let code = u32::from(c);
    // Nearly all that is written.
    if (0x20..0x7f).contains(&code) {
        return c;
    }
    let row = MARKED.partition_point(|(_, last)| *last < code);
    let marked = MARKED.get(row).is_some_and(|(first, _)| *first <= code);
    if marked || code & 0xfffe == 0xfffe {
        MARK
    } else {
        c
    }
}

/// What becomes of a line end inside a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineEnds {
    /// A mark: the text is one line, as a program's is.
    Marked,
    /// It stays, as in what a person types or pastes. A carriage return with
    /// a line feed is one line end. By itself it is a mark.
    Kept,
}

/// The clean text of any octets. Each part that isn't UTF-8 is one [`MARK`].
#[derive(Clone)]
pub struct Cleaned<'a> {
    chunks: Utf8Chunks<'a>,
    chars: Chars<'a>,
    /// Whether a broken part comes after `chars`.
    broken: bool,
    ends: LineEnds,
}

pub fn cleaned(text: &[u8], ends: LineEnds) -> Cleaned<'_> {
    Cleaned {
        chunks: text.utf8_chunks(),
        chars: "".chars(),
        broken: false,
        ends,
    }
}

impl Iterator for Cleaned<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        loop {
            match self.chars.next() {
                Some('\n') if self.ends == LineEnds::Kept => return Some('\n'),
                Some('\r')
                    if self.ends == LineEnds::Kept && self.chars.as_str().starts_with('\n') => {}
                Some(c) => return Some(clean(c)),
                None if self.broken => {
                    self.broken = false;
                    return Some(MARK);
                }
                None => {
                    let chunk = self.chunks.next()?;
                    self.chars = chunk.valid().chars();
                    self.broken = !chunk.invalid().is_empty();
                }
            }
        }
    }
}

/// A clean text without line ends or tabs, for a title or a name.
#[derive(Clone, PartialEq, Eq)]
pub struct OneLine {
    pub text: String,
    /// Whether it was longer. Whoever shows it has to say so.
    pub cut: bool,
}

/// At most `most` octets of `text`, cut between two characters. A tab becomes
/// a space, and a line end a mark.
pub fn one_line(text: &[u8], most: usize) -> Result<OneLine, NoMemory> {
    let mut line = OneLine {
        text: String::new(),
        cut: false,
    };
    // A broken octet becomes a mark of three. And the cut needs the one code
    // point behind it.
    let room = most
        .saturating_add(4)
        .min(text.len().saturating_mul(MARK.len_utf8()));
    line.text.try_reserve_exact(room)?;
    for c in cleaned(text, LineEnds::Marked) {
        line.text.push(if c == '\t' { ' ' } else { c });
        if line.text.len() > most {
            line.text.truncate(cluster::floor(&line.text, most));
            line.cut = true;
            break;
        }
    }
    Ok(line)
}
