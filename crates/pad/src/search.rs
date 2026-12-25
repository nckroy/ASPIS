// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Looking for a text in a transcript, Apollo's `/text/` and `\text\`.
//!
//! - It goes from a place to the end or to the beginning, **and not around it.**
//! - Capitals count as small letters unless it is told otherwise, as on Apollo.
//! - **It finds whole characters:** `e` isn't found in an `e` with a mark over
//!   it. Nothing makes one of the two ways to write that `é` the other.
//! - It finds a text that lies across two parts of a long line, but none across
//!   a line end.
//!
//! **Time.** It goes in steps ([`SEARCH_STEP`]), so that whoever runs it can
//! look at the keyboard between two. All steps together take time linear in the
//! transcript, whatever is looked for: it is the search of Knuth, Morris and
//! Pratt, with characters for letters. What was looked at may change between
//! two steps.

use alloc::{collections::VecDeque, vec::Vec};
use core::{fmt, ops::Range};

use crate::{
    NoMemory, Refused,
    clean::LineEnds,
    cluster,
    limits::{LINE_TEXT, SEARCH_STEP, SOUGHT},
    transcript::{Place, Transcript},
    wiped::Wiped,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Forward,
    Backward,
}

/// What came of a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sought {
    /// It isn't at the end yet.
    More,
    /// The nearest place.
    Found(Range<Place>),
    /// There is none.
    Nothing,
}

/// Apollo's signs for patterns, which a plain text can't have.
pub const PATTERN_SIGNS: [char; 9] = ['%', '$', '?', '*', '[', ']', '{', '}', '@'];

/// The plain text that a person means who typed `text` for a search. A sign for
/// patterns is refused unless an `@` is before it, which goes. So patterns can
/// come later, and no text means something else then. `fpat` has the same rule.
pub fn plain(text: &str) -> Result<Wiped, Refused> {
    let mut plain = Wiped::new();
    plain.reserve(text.len())?;
    let sign = |c: char| PATTERN_SIGNS.contains(&c);
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        let (at, c) = match c {
            '@' => chars.next().filter(|(_, c)| sign(*c)),
            c => (!sign(c)).then_some((at, c)),
        }
        .ok_or(Refused::IsPattern)?;
        let end = plain.len();
        plain.splice(end..end, text.get(at..at + c.len_utf8()).unwrap_or(""));
    }
    Ok(plain)
}

/// Where a search is.
#[derive(Clone, Copy)]
struct Run {
    direction: Direction,
    /// The line to look at next, or none after the last.
    line: Option<u64>,
    /// Where to begin in that line, if not at its end that comes first.
    at: Option<usize>,
    /// The last line, forward. Lines that are written meanwhile aren't looked
    /// at, or a program could keep a search going for ever.
    last: u64,
    /// Backward, what is found has to begin before this.
    before: Option<Place>,
    /// The number and the key of the line that was looked at last. If it isn't
    /// there any more, nothing of it counts.
    from: Option<(u64, u64)>,
    /// How many characters of the text were found one after another.
    matched: usize,
}

/// A text, and how far the search for it is.
pub struct Search {
    text: Wiped,
    exact: bool,
    /// Where its characters end.
    ends: Vec<u16>,
    /// For each number of characters that were found and are followed by another
    /// one: how many of them can still be the beginning. For both directions.
    back: [Vec<u16>; 2],
    /// Where the last characters that were found begin and end.
    found: VecDeque<(Place, usize)>,
    /// Where the characters of the line that it is in begin, and its end.
    line: Vec<u16>,
    run: Option<Run>,
}

/// Octets of both are kept in 16 bits.
const _: () = assert!(LINE_TEXT <= u16::MAX as usize);
const _: () = assert!(SOUGHT <= u16::MAX as usize);

impl Search {
    /// Looks for `text`, clean and as it is, with no pattern. `exact` makes
    /// capitals count. An empty text is found nowhere.
    pub fn new(text: &str, exact: bool) -> Result<Self, Refused> {
        let text = Wiped::cleaned(text.as_bytes(), LineEnds::Marked, SOUGHT)?;
        let mut ends = Vec::new();
        ends.try_reserve_exact(text.len())?;
        ends.extend(cluster::ends(&text).map(|end| end as u16));
        let mut line = Vec::new();
        line.try_reserve_exact(LINE_TEXT + 1)?;
        let mut found = VecDeque::new();
        found.try_reserve_exact(ends.len() + 1)?;
        let mut search = Self {
            text,
            exact,
            ends,
            back: [Vec::new(), Vec::new()],
            found,
            line,
            run: None,
        };
        search.back = [
            search.table(Direction::Forward)?,
            search.table(Direction::Backward)?,
        ];
        Ok(search)
    }

    /// The table of Knuth, Morris and Pratt.
    fn table(&self, direction: Direction) -> Result<Vec<u16>, NoMemory> {
        let mut table: Vec<u16> = Vec::new();
        if self.ends.is_empty() {
            return Ok(table);
        }
        table.try_reserve_exact(self.ends.len())?;
        table.push(0);
        let mut matched = 0;
        for nth in 1..self.ends.len() {
            let c = self.character(direction, nth);
            matched = self.on(&table, direction, matched, c);
            table.push(matched as u16);
        }
        Ok(table)
    }

    /// The `nth` character of the text, counted in the direction.
    fn character(&self, direction: Direction, nth: usize) -> &str {
        let nth = match direction {
            Direction::Forward => nth,
            Direction::Backward => self.ends.len().saturating_sub(nth + 1),
        };
        let end = |nth: usize| self.ends.get(nth).map(|end| usize::from(*end));
        let start = nth.checked_sub(1).and_then(end).unwrap_or(0);
        self.text
            .get(start..end(nth).unwrap_or(start))
            .unwrap_or("")
    }

    fn same(&self, a: &str, b: &str) -> bool {
        a == b
            || !self.exact
                && a.chars()
                    .flat_map(char::to_lowercase)
                    .eq(b.chars().flat_map(char::to_lowercase))
    }

    /// How many characters are found after `c`, if it was `matched` before.
    fn on(&self, table: &[u16], direction: Direction, mut matched: usize, c: &str) -> usize {
        loop {
            if self.same(self.character(direction, matched), c) {
                return matched + 1;
            }
            let Some(before) = matched.checked_sub(1) else {
                return 0;
            };
            matched = table.get(before).map_or(0, |m| usize::from(*m));
        }
    }

    /// How much memory it has beside itself.
    pub fn memory(&self) -> usize {
        let numbers = self.ends.capacity()
            + self.back.iter().map(Vec::capacity).sum::<usize>()
            + self.line.capacity();
        self.text.memory()
            + numbers * size_of::<u16>()
            + self.found.capacity() * size_of::<(Place, usize)>()
    }

    /// Whether [`step`](Self::step) has something to do.
    pub fn is_running(&self) -> bool {
        self.run.is_some()
    }

    pub fn stop(&mut self) {
        self.run = None;
        self.found.clear();
    }

    /// Begins to look for the nearest place that begins after `from`, or before
    /// it. Without one it is from the transcript's beginning, or its end.
    pub fn start(&mut self, transcript: &Transcript, from: Option<Place>, direction: Direction) {
        self.stop();
        if transcript.is_empty() || self.ends.is_empty() {
            return;
        }
        let from = from.map(|place| transcript.settle(place));
        let last = transcript.end() - 1;
        let (line, at) = match (direction, from) {
            (Direction::Forward, None) => (transcript.gone(), None),
            (Direction::Backward, None) => (last, None),
            (Direction::Forward, Some(place)) => {
                let text = transcript.line(place.line).map_or("", |l| l.text());
                // At a line's end there is nothing left of it.
                (place.line, Some(cluster::next(text, place.at)))
            }
            (Direction::Backward, Some(place)) => {
                let end = self.reach(transcript, place);
                (end.line, Some(end.at))
            }
        };
        self.run = Some(Run {
            direction,
            line: Some(line),
            at,
            last,
            before: from.filter(|_| direction == Direction::Backward),
            from: None,
            matched: 0,
        });
    }

    /// The last end of what can begin before `place`: one character less than
    /// the text has, from there on in the same line.
    fn reach(&self, transcript: &Transcript, place: Place) -> Place {
        let mut end = place;
        let mut left = self.ends.len() - 1;
        while let Some(line) = transcript.line(end.line) {
            let rest = line.text().get(end.at..).unwrap_or("");
            let ends = cluster::ends(rest).take(left);
            let (count, long) = ends.fold((0, 0), |(count, _), end| (count + 1, end));
            end.at += long;
            left -= count;
            if left == 0 || !line.goes_on() {
                break;
            }
            end = Place {
                line: end.line + 1,
                at: 0,
            };
        }
        end
    }

    /// Looks on, at [`SEARCH_STEP`] octets of the transcript or at one line.
    pub fn step(&mut self, transcript: &Transcript) -> Sought {
        let mut left = SEARCH_STEP;
        while let Some(mut run) = self.run {
            let Some(line) = self.next_line(transcript, &mut run) else {
                break;
            };
            let octets = line.octets();
            if octets > left && left < SEARCH_STEP {
                self.run = Some(run);
                return Sought::More;
            }
            left = left.saturating_sub(octets);
            if let Some(found) = self.look(&mut run, line) {
                self.stop();
                return Sought::Found(found);
            }
            self.run = Some(run);
        }
        self.stop();
        Sought::Nothing
    }

    /// The line that is to be looked at, as the transcript is now.
    fn next_line<'a>(
        &mut self,
        transcript: &'a Transcript,
        run: &mut Run,
    ) -> Option<crate::transcript::Line<'a>> {
        let number = run.line?;
        let there = match run.direction {
            Direction::Forward => number.max(transcript.gone()),
            Direction::Backward => number.min(transcript.end().checked_sub(1)?),
        };
        if there != number {
            run.line = Some(there);
            run.at = None;
        }
        if run.direction == Direction::Forward && there > run.last {
            return None;
        }
        let line = transcript.line(there)?;
        // What was found so far has to go on here.
        let goes_on = match run.direction {
            Direction::Forward => line.continues(),
            Direction::Backward => line.goes_on(),
        };
        let before = run.from.filter(|(number, key)| {
            number.abs_diff(there) == 1 && transcript.line(*number).is_some_and(|l| l.key() == *key)
        });
        if !goes_on || before.is_none() {
            run.matched = 0;
            self.found.clear();
        }
        Some(line)
    }

    /// Looks at one line, whose number is in `run`.
    fn look(&mut self, run: &mut Run, line: crate::transcript::Line<'_>) -> Option<Range<Place>> {
        let number = run.line?;
        let text = line.text();
        let from = run.at.take();
        self.line.clear();
        self.line.push(0);
        self.line.extend(cluster::ends(text).map(|end| end as u16));
        let count = self.line.len() - 1;
        for nth in 0..count {
            let nth = match run.direction {
                Direction::Forward => nth,
                Direction::Backward => count - 1 - nth,
            };
            let edge = |nth: usize| self.line.get(nth).map_or(0, |at| usize::from(*at));
            let (at, end) = (edge(nth), edge(nth + 1));
            let skip = from.is_some_and(|from| match run.direction {
                Direction::Forward => at < from,
                Direction::Backward => end > from,
            });
            if skip {
                continue;
            }
            let table = match run.direction {
                Direction::Forward => &self.back[0],
                Direction::Backward => &self.back[1],
            };
            let c = text.get(at..end).unwrap_or("");
            run.matched = self.on(table, run.direction, run.matched, c);
            self.found.push_back((Place { line: number, at }, end));
            while self.found.len() > run.matched {
                self.found.pop_front();
            }
            if run.matched < self.ends.len() {
                continue;
            }
            let (one, other) = (self.found.front()?, self.found.back()?);
            let (first, last) = match run.direction {
                Direction::Forward => (one, other),
                Direction::Backward => (other, one),
            };
            let found = first.0..Place {
                line: last.0.line,
                at: last.1,
            };
            if run.before.is_none_or(|before| found.start < before) {
                return Some(found);
            }
            // It begins too late. The next one may lie over a part of it.
            run.matched = table.last().map_or(0, |m| usize::from(*m));
            while self.found.len() > run.matched {
                self.found.pop_front();
            }
        }
        run.from = Some((number, line.key()));
        run.line = match run.direction {
            Direction::Forward => number.checked_add(1),
            Direction::Backward => number.checked_sub(1),
        };
        None
    }
}

/// Says how long the text is, and not what it is.
impl fmt::Debug for Search {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Search")
            .field("octets", &self.text.len())
            .field("running", &self.is_running())
            .finish()
    }
}
