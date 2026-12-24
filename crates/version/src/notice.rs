// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The notice, laid out as Apollo's was: the version's name, the copyright
//! line, the legend's title in the middle, its text, and a line of dashes.

use crate::{COPYRIGHT, LEGEND, LEGEND_TITLE, NAME};
use core::fmt;

/// The notice's width where there is room for it. With the tag `kernel: ` in
/// front, a line fits a serial terminal of 80 columns.
pub const WIDTH: usize = 71;

/// The notice's paragraphs, and whether each stands in the middle.
const PARAGRAPHS: [(&str, bool); 4] = [
    (NAME, false),
    (COPYRIGHT, false),
    (LEGEND_TITLE, true),
    (LEGEND, false),
];

/// The notice's lines, none wider than `width` characters. Lines break at
/// spaces, and a word longer than `width` is cut into pieces. With a width of
/// 0 there are no lines. Needs no heap.
pub const fn lines(width: usize) -> Lines {
    Lines {
        width,
        next: 0,
        rest: "",
        middle: false,
        done: width == 0,
    }
}

/// See [`lines`].
#[derive(Clone, Debug)]
pub struct Lines {
    width: usize,
    /// The paragraph after the one in `rest`.
    next: usize,
    /// What is left of the paragraph being written.
    rest: &'static str,
    middle: bool,
    done: bool,
}

/// One line of the notice, without a line end. `Display` writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    indent: usize,
    text: &'static str,
    dashes: usize,
}

impl Iterator for Lines {
    type Item = Line;

    fn next(&mut self) -> Option<Line> {
        if self.done {
            return None;
        }
        if self.rest.is_empty() {
            let Some(&(text, middle)) = PARAGRAPHS.get(self.next) else {
                self.done = true;
                return Some(Line {
                    indent: 0,
                    text: "",
                    dashes: self.width,
                });
            };
            self.next += 1;
            (self.rest, self.middle) = (text, middle);
        }
        let (text, rest) = split(self.rest, self.width);
        self.rest = rest;
        let indent = if self.middle {
            (self.width - text.chars().count()) / 2
        } else {
            0
        };
        Some(Line {
            indent,
            text,
            dashes: 0,
        })
    }
}

/// The first line of `text`, of at most `width` characters, and what follows
/// it. `width` isn't 0, so the line of a text isn't empty.
fn split(text: &str, width: usize) -> (&str, &str) {
    // The octet at which the first character that doesn't fit starts.
    let Some((end, _)) = text.char_indices().nth(width) else {
        return (text, "");
    };
    let (line, rest) = text.split_at(end);
    if let Some(rest) = rest.strip_prefix(' ') {
        return (line, rest);
    }
    match line.rfind(' ') {
        Some(space) => (&text[..space], &text[space + 1..]),
        None => (line, rest),
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:1$}{2}", "", self.indent, self.text)?;
        (0..self.dashes).try_for_each(|_| f.write_str("-"))
    }
}
