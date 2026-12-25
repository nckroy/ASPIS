// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `flen`: counts lines, words and characters.
//!
//! - It counts what the fields say. The tabs between them and the lines' ends
//!   are the pipe's, and no characters of theirs.
//! - A word stands between blanks, or at an end of its field.
//! - A character is what a person sees as one (UAX #29). An octet that isn't
//!   UTF-8 counts as one.

use unicode_segmentation::UnicodeSegmentation;

use super::Decoded;
use crate::{
    NoMemory,
    check::Asked,
    pipe::{Record, Unfit},
};

/// How many there are of each, or none if nobody asked.
#[derive(Default)]
pub(super) struct Count {
    lines: Option<u64>,
    words: Option<u64>,
    characters: Option<u64>,
    line: Decoded,
}

impl Count {
    pub(super) fn new(asked: &Asked) -> Self {
        let any = ["l", "w", "c"].into_iter().any(|option| asked.has(option));
        let count = |option| (!any || asked.has(option)).then_some(0);
        Count {
            lines: count("l"),
            words: count("w"),
            characters: count("c"),
            line: Decoded::default(),
        }
    }

    pub(super) fn take(&mut self, record: &Record) -> Result<(), NoMemory> {
        add(&mut self.lines, 1);
        if self.words.is_none() && self.characters.is_none() {
            return Ok(());
        }
        self.line.read(record)?;
        for field in self.line.fields() {
            let mut in_word = false;
            for chunk in field.utf8_chunks() {
                if self.characters.is_some() {
                    let seen = chunk.valid().graphemes(true).count();
                    add(&mut self.characters, seen + chunk.invalid().len());
                }
                for c in chunk.valid().chars() {
                    let begins = !in_word && !c.is_whitespace();
                    add(&mut self.words, usize::from(begins));
                    in_word = !c.is_whitespace();
                }
                if !chunk.invalid().is_empty() {
                    add(&mut self.words, usize::from(!in_word));
                    in_word = true;
                }
            }
        }
        Ok(())
    }

    /// The counts that somebody asked for, always in this order.
    pub(super) fn shown(&self) -> impl Iterator<Item = u64> {
        let all = [self.lines, self.words, self.characters];
        all.into_iter().flatten()
    }

    pub(super) fn record(&self) -> Result<Record, Unfit> {
        Record::numbers(self.shown())
    }
}

fn add(count: &mut Option<u64>, more: usize) {
    if let Some(count) = count {
        *count = count.saturating_add(more as u64);
    }
}
