// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `fpat`: lines that have a text, or none, or all of several.

use alloc::vec::Vec;

use super::{Decoded, hand_on};
use crate::{
    NoMemory,
    check::{Asked, Value},
    pipe::{Pipe, Record, Unfit},
};

#[derive(Clone, Copy)]
enum Which {
    Any,
    /// `-a`
    All,
    /// `-x`
    None,
}

pub(super) struct Find {
    texts: Vec<Sought>,
    which: Which,
    /// `-c`: only how many.
    counts: bool,
    /// `-i`: capitals or not.
    folds: bool,
    /// `-l`: with the line's number.
    numbers: bool,
    /// `-rm`: no more than so many.
    most: Option<u64>,
    seen: u64,
    found: u64,
    line: Decoded,
    folded: Vec<u8>,
}

impl Find {
    pub(super) fn new(asked: &Asked) -> Result<Self, NoMemory> {
        let folds = asked.has("i");
        let mut texts = Vec::new();
        texts.try_reserve_exact(asked.arguments.len())?;
        for argument in &asked.arguments {
            if let Value::Octets(text) = argument {
                texts.push(Sought::new(text, folds)?);
            }
        }
        Ok(Find {
            texts,
            which: if asked.has("x") {
                Which::None
            } else if asked.has("a") {
                Which::All
            } else {
                Which::Any
            },
            counts: asked.has("c"),
            folds,
            numbers: asked.has("l"),
            most: asked.number("rm").and_then(|n| u64::try_from(n).ok()),
            seen: 0,
            found: 0,
            line: Decoded::default(),
            folded: Vec::new(),
        })
    }

    pub(super) fn counts(&self) -> bool {
        self.counts
    }

    pub(super) fn has_enough(&self) -> bool {
        self.most.is_some_and(|most| self.found >= most)
    }

    /// Looks at a line, and gives what goes on of it.
    pub(super) fn take(&mut self, record: Record) -> Result<Option<Record>, Unfit> {
        self.seen = self.seen.saturating_add(1);
        if !self.fits(&record)? {
            return Ok(None);
        }
        self.found = self.found.saturating_add(1);
        if self.counts {
            return Ok(None);
        }
        if self.numbers {
            return record.numbered(self.seen).map(Some);
        }
        Ok(Some(record))
    }

    pub(super) fn finish(&self, to: &mut Pipe) -> Result<(), Unfit> {
        if self.counts {
            hand_on(to, &Record::numbers(core::iter::once(self.found))?)?;
        }
        Ok(())
    }

    fn fits(&mut self, record: &Record) -> Result<bool, NoMemory> {
        self.line.read(record)?;
        if self.folds {
            // Field by field, since capitals can be longer or shorter.
            self.folded.clear();
            let mut ends = Vec::new();
            ends.try_reserve_exact(self.line.ends.len())?;
            for field in self.line.fields() {
                fold(field, &mut self.folded)?;
                ends.push(self.folded.len());
            }
            core::mem::swap(&mut self.line.text, &mut self.folded);
            self.line.ends = ends;
        }
        let has = |text: &Sought| self.line.fields().any(|field| text.is_in(field));
        Ok(match self.which {
            Which::Any => self.texts.iter().any(has),
            Which::All => self.texts.iter().all(has),
            Which::None => !self.texts.iter().any(has),
        })
    }
}

/// Writes capitals as small letters, by Unicode, as a pad's search does. What
/// isn't UTF-8 stays.
fn fold(text: &[u8], to: &mut Vec<u8>) -> Result<(), NoMemory> {
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars().flat_map(char::to_lowercase) {
            #[cfg(any(test, feature = "steps"))]
            crate::steps::count();
            let mut octets = [0; 4];
            let octets = c.encode_utf8(&mut octets).as_bytes();
            to.try_reserve(octets.len())?;
            to.extend_from_slice(octets);
        }
        to.try_reserve(chunk.invalid().len())?;
        to.extend_from_slice(chunk.invalid());
    }
    Ok(())
}

/// A text to look for, in the manner of Knuth, Morris and Pratt: each octet of a
/// field is looked at once, and what was found of the text up to there tells how
/// much of it can still be its beginning.
struct Sought {
    text: Vec<u8>,
    /// For each beginning of the text, by its length: the length of the longest
    /// shorter one that it ends with.
    back: Vec<usize>,
}

impl Sought {
    fn new(sought: &[u8], folds: bool) -> Result<Self, NoMemory> {
        let mut text = Vec::new();
        if folds {
            fold(sought, &mut text)?;
        } else {
            text.try_reserve_exact(sought.len())?;
            text.extend_from_slice(sought);
        }
        let mut back = Vec::new();
        back.try_reserve_exact(text.len() + 1)?;
        back.extend([0, 0]);
        let mut sought = Sought { text, back };
        let mut found = 0;
        for at in 1..sought.text.len() {
            let octet = sought.text.get(at).copied().unwrap_or(0);
            found = sought.after(found, octet);
            sought.back.push(found);
        }
        Ok(sought)
    }

    /// How much of the text was found once `octet` comes after `found` of it.
    fn after(&self, mut found: usize, octet: u8) -> usize {
        loop {
            #[cfg(any(test, feature = "steps"))]
            crate::steps::count();
            if self.text.get(found) == Some(&octet) {
                return found + 1;
            }
            if found == 0 {
                return 0;
            }
            found = self.back.get(found).copied().unwrap_or(0);
        }
    }

    fn is_in(&self, field: &[u8]) -> bool {
        let mut found = 0;
        // The check refuses an empty text, which would be in every field.
        self.text.is_empty()
            || field.iter().any(|octet| {
                found = self.after(found, *octet);
                found == self.text.len()
            })
    }
}
