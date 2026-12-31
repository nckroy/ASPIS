// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which character is which letter: the table `cmap`, in its forms 4 and 12.

use crate::{
    Part, Refused,
    limits::SPANS,
    octets::{Octets, Span},
};

/// The part of a `cmap` that is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Map {
    form: Form,
    table: Span,
    spans: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// Spans of characters up to U+FFFF.
    Short,
    /// Spans of all characters.
    Long,
}

/// Some characters that follow each other, with their letters.
#[derive(Clone, Copy)]
struct Run {
    first: u32,
    last: u32,
    letters: Letters,
}

#[derive(Clone, Copy)]
enum Letters {
    /// The first one's, and the next ones after it. Its lower 16 bits count.
    From(u32),
    /// From this place in the table on, with a number to be added if one isn't
    /// 0.
    At(usize, u16),
}

impl Map {
    /// Finds the best of the tables: one for all of Unicode before one for its
    /// first 65,536 characters. Its spans must follow each other in order, so
    /// that one can be found by halving.
    pub(crate) fn open(file: &[u8], table: Span) -> Result<Self, Refused> {
        let broken = Refused::Broken(Part::Cmap);
        let cmap = table.of(file);
        let count = usize::from(cmap.u16(2).ok_or(broken)?);
        let mut best = None;
        for i in 0..count {
            let at = 4 + 8 * i;
            let platform = cmap.u16(at).ok_or(broken)?;
            let encoding = cmap.u16(at + 2).ok_or(broken)?;
            let start = cmap.u32(at + 4).ok_or(broken)? as usize;
            let form = match (platform, encoding) {
                (0, 4 | 6) | (3, 10) => Form::Long,
                (0, 0..=3) | (3, 1) => Form::Short,
                _ => continue,
            };
            let form = match (form, cmap.u16(start)) {
                (_, Some(4)) => Form::Short,
                (Form::Long, Some(12)) => Form::Long,
                _ => continue,
            };
            if best.is_none_or(|(best, _)| (best, form) == (Form::Short, Form::Long)) {
                best = Some((form, start));
            }
        }
        let (form, start) = best.ok_or(Refused::NoCharacters)?;
        let map = Self::sized(cmap, table, form, start).ok_or(broken)?;
        // Each span is looked at once, so that later all of them are known to
        // be there and in order.
        let runs = (0..map.spans).map(|i| map.run(file, i));
        let mut before = None;
        for run in runs {
            let run = run.ok_or(broken)?;
            if run.last < run.first || before.is_some_and(|before| before >= run.first) {
                return Err(broken);
            }
            before = Some(run.last);
        }
        Ok(map)
    }

    fn sized(cmap: Octets<'_>, table: Span, form: Form, start: usize) -> Option<Self> {
        let (len, spans) = match form {
            Form::Short => {
                // A table that is longer than its own number says is common,
                // since that has 16 bits. So all to the end is looked at.
                let spans = usize::from(cmap.u16(start.checked_add(6)?)? / 2);
                (table.len.checked_sub(start)?, spans)
            }
            Form::Long => (
                cmap.u32(start.checked_add(4)?)? as usize,
                cmap.u32(start.checked_add(12)?)? as usize,
            ),
        };
        (spans <= SPANS).then_some(Self {
            form,
            table: table.part(start, len)?,
            spans,
        })
    }

    fn run(&self, file: &[u8], i: usize) -> Option<Run> {
        let table = self.table.of(file);
        match self.form {
            Form::Short => {
                // Four lists, with two octets between the first and the second.
                let list = |n: usize| 14 + if n > 0 { 2 } else { 0 } + 2 * (n * self.spans + i);
                let from = table.u16(list(3))?;
                let more = table.u16(list(2))?;
                let first = table.u16(list(1))?.into();
                Some(Run {
                    first,
                    last: table.u16(list(0))?.into(),
                    letters: match from {
                        0 => Letters::From(first + u32::from(more)),
                        _ => Letters::At(list(3) + usize::from(from), more),
                    },
                })
            }
            Form::Long => {
                let at = 16 + 12 * i;
                Some(Run {
                    first: table.u32(at)?,
                    last: table.u32(at + 4)?,
                    letters: Letters::From(table.u32(at + 8)?),
                })
            }
        }
    }

    /// The letter of a character in a span. 0 is none.
    fn letter_in(&self, file: &[u8], run: &Run, character: u32) -> u32 {
        let after = character - run.first;
        match run.letters {
            Letters::From(letter) if self.form == Form::Short => (letter + after) & 0xffff,
            Letters::From(letter) => letter.saturating_add(after),
            Letters::At(at, more) => {
                let letter = self.table.of(file).u16(at + 2 * after as usize);
                match letter {
                    None | Some(0) => 0,
                    Some(letter) => letter.wrapping_add(more).into(),
                }
            }
        }
    }

    /// The number of a character's letter. None if there is none.
    pub(crate) fn letter(&self, file: &[u8], character: char) -> Option<u32> {
        let character = u32::from(character);
        let (mut from, mut until) = (0, self.spans);
        while from < until {
            let middle = from + (until - from) / 2;
            let run = self.run(file, middle)?;
            if character < run.first {
                until = middle;
            } else if character > run.last {
                from = middle + 1;
            } else {
                let letter = self.letter_in(file, &run, character);
                return (letter != 0).then_some(letter);
            }
        }
        None
    }

    pub(crate) const fn spans(&self) -> usize {
        self.spans
    }

    /// Tells the letter of each character of one span, and answers how many
    /// characters it has. One whose letters follow each other and are over
    /// `most` ends there.
    pub(crate) fn letters_of(
        &self,
        file: &[u8],
        span: usize,
        most: u32,
        tell: &mut dyn FnMut(u32),
    ) -> u32 {
        let Some(run) = self.run(file, span) else {
            return 0;
        };
        let mut count = 0;
        for character in run.first..=run.last {
            count += 1;
            let letter = self.letter_in(file, &run, character);
            if letter > most && self.form == Form::Long {
                break;
            }
            if letter != 0 {
                tell(letter);
            }
        }
        count
    }
}
