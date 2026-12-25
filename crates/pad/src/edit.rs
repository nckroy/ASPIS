// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A text that a person edits: a cursor, words and rows, and the way back.
//!
//! Everything that changes the text is one splice, and one **set** that
//! [`Edit::undo`] takes back whole, as on Apollo. Letters that are typed one
//! after another, with nothing else between, are one set together.
//!
//! The cursor is always between two characters. If an edit joins the letters
//! around it to one character, it moves to that one's end.

use alloc::collections::VecDeque;
use core::{fmt, ops::Range};

use crate::{
    NoMemory, Refused,
    cluster::{self, Ends},
    limits,
    rows::{Layout, Row, rows},
    taste::{WORD_BEGINS, in_word},
    wiped::Wiped,
};

/// Where the cursor can go without knowing how the text is laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    /// Before the character before it.
    Left,
    /// Behind the character at it.
    Right,
    /// To the beginning of the word before it, or of the text.
    WordLeft,
    /// To the beginning of the next word, or to the text's end.
    WordRight,
    /// To the beginning of its line, `tl` on Apollo.
    LineStart,
    /// To the end of its line, `tr` on Apollo.
    LineEnd,
    Start,
    End,
}

/// What a key removes, counted from the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The character before it, `ee` on Apollo. At a line's beginning that is
    /// the line end before it.
    Before,
    /// The character at it, `ed` on Apollo.
    At,
    /// From the beginning of the word before it, or of the line.
    WordBefore,
    /// Up to the end of the word that it is in. Between two words, up to the
    /// next one. Never past the line's end, but at that end the line end
    /// itself.
    WordAt,
    /// Up to the line's end, without the line end.
    ToLineEnd,
    /// The whole line with its line end. The last one has none, and takes the
    /// one before it along.
    Line,
}

/// What takes one change back.
struct Set {
    at: usize,
    /// How many octets were put in there.
    added: usize,
    /// What was there before.
    removed: Wiped,
    /// Where the cursor was.
    cursor: usize,
}

/// See the [module](self).
pub struct Edit {
    text: Wiped,
    cursor: usize,
    /// Most octets of the text.
    most: usize,
    undo: VecDeque<Set>,
    /// The octets that all sets removed.
    undo_octets: usize,
    most_undo: usize,
    most_undo_octets: usize,
    /// Whether the next typed letter belongs to the newest set.
    typing: bool,
    /// The column that the cursor goes for while it moves from row to row.
    goal: Option<usize>,
    /// How often the text changed.
    changes: u64,
}

impl Edit {
    pub fn new(room: &limits::Input) -> Result<Self, NoMemory> {
        let mut undo = VecDeque::new();
        // One more, since the oldest goes after the newest came.
        undo.try_reserve_exact(room.undo.saturating_add(1))?;
        Ok(Self {
            text: Wiped::new(),
            cursor: 0,
            most: room.text,
            undo,
            undo_octets: 0,
            most_undo: room.undo,
            most_undo_octets: room.undo_octets,
            typing: false,
            goal: None,
            changes: 0,
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// How often the text changed: it is still the same if this is.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// How much memory it has beside itself.
    pub fn memory(&self) -> usize {
        let removed: usize = self.undo.iter().map(|set| set.removed.memory()).sum();
        self.text.memory() + self.undo.capacity() * size_of::<Set>() + removed
    }

    /// How many sets can be taken back.
    pub fn sets(&self) -> usize {
        self.undo.len()
    }

    /// Puts the cursor at `at`, or at the beginning of the character that this
    /// is in.
    pub fn go_to(&mut self, at: usize) {
        self.cursor = cluster::floor(&self.text, at);
        self.typing = false;
        self.goal = None;
    }

    pub fn go(&mut self, motion: Motion) {
        let to = match motion {
            Motion::Left => cluster::before(&self.text, self.cursor),
            Motion::Right => cluster::next(&self.text, self.cursor),
            Motion::WordLeft => self.word_before(),
            Motion::WordRight => words(&self.text)
                .find(|w| w.start > self.cursor)
                .map_or(self.text.len(), |w| w.start),
            Motion::LineStart => self.line().start,
            Motion::LineEnd => self.line().end,
            Motion::Start => 0,
            Motion::End => self.text.len(),
        };
        self.go_to(to);
    }

    /// Moves the cursor up or down by one row, and says whether there was one.
    /// Through short rows it keeps its column.
    pub fn go_row(&mut self, layout: Layout, down: bool) -> bool {
        self.typing = false;
        let mut before: Option<Row> = None;
        let mut all = rows(&self.text, layout);
        while let Some(row) = all.next() {
            if !row.holds(self.cursor) {
                before = Some(row).filter(|row| !row.is_empty());
                continue;
            }
            let column = row.column_of(&self.text, &layout, self.cursor);
            let goal = *self.goal.get_or_insert(column);
            let to = if down { all.next() } else { before };
            if let Some(to) = &to {
                self.cursor = to.at_column(&self.text, &layout, goal);
            }
            return to.is_some();
        }
        false
    }

    /// What [`remove`](Self::remove) would have to remove. Whoever wants to
    /// keep it copies it first.
    pub fn reach(&self, reach: Reach) -> Range<usize> {
        let at = self.cursor;
        let line = self.line();
        match reach {
            Reach::Before => cluster::before(&self.text, at)..at,
            Reach::At => at..cluster::next(&self.text, at),
            Reach::WordBefore if at == line.start => self.reach(Reach::Before),
            Reach::WordBefore => self.word_before().max(line.start)..at,
            Reach::WordAt if at == line.end => self.reach(Reach::At),
            Reach::WordAt => {
                let to = words(&self.text)
                    .find(|w| w.end > at)
                    .map_or(line.end, |w| if w.start <= at { w.end } else { w.start });
                at..to.min(line.end)
            }
            Reach::ToLineEnd => at..line.end,
            Reach::Line if line.end < self.text.len() => line.start..line.end + 1,
            Reach::Line => line.start.saturating_sub(1)..line.end,
        }
    }

    /// Removes the characters of `range`, whole ones, and leaves the cursor
    /// there.
    pub fn remove(&mut self, range: Range<usize>) -> Result<(), Refused> {
        self.splice(range, "", false)
    }

    /// Puts a clean text in at the cursor, which goes to its end.
    pub(crate) fn insert(&mut self, text: &str) -> Result<(), Refused> {
        self.splice(self.cursor..self.cursor, text, false)
    }

    /// The same for what a letter's key types.
    pub(crate) fn insert_typed(&mut self, text: &str) -> Result<(), Refused> {
        self.splice(self.cursor..self.cursor, text, true)
    }

    /// Puts a clean text in the place of all.
    pub(crate) fn replace(&mut self, text: &str) -> Result<(), Refused> {
        self.splice(0..self.text.len(), text, false)
    }

    /// The one place where the text changes. If it is refused, nothing did.
    fn splice(&mut self, range: Range<usize>, with: &str, typed: bool) -> Result<(), Refused> {
        let start = cluster::floor(&self.text, range.start);
        let end = cluster::ceil(&self.text, range.end).max(start);
        if start == end && with.is_empty() {
            return Ok(());
        }
        let kept = self.text.len() - (end - start);
        if kept.saturating_add(with.len()) > self.most {
            return Err(Refused::TooLong);
        }
        self.text.reserve(with.len())?;
        let goes_on = self.typing && typed && start == end;
        match self.undo.back_mut() {
            Some(set) if goes_on && set.at + set.added == start => set.added += with.len(),
            _ => {
                let removed = Wiped::of(self.text.get(start..end).unwrap_or(""))?;
                self.undo_octets += removed.len();
                self.undo.push_back(Set {
                    at: start,
                    added: with.len(),
                    removed,
                    cursor: self.cursor,
                });
                while self.undo.len() > self.most_undo || self.undo_octets > self.most_undo_octets {
                    let Some(oldest) = self.undo.pop_front() else {
                        break;
                    };
                    self.undo_octets -= oldest.removed.len();
                }
            }
        }
        self.text.splice(start..end, with);
        self.changes += 1;
        self.go_to_end_of(start + with.len());
        self.typing = typed;
        Ok(())
    }

    /// Takes the newest set back, and says whether there was one.
    pub fn undo(&mut self) -> Result<bool, NoMemory> {
        let Some(set) = self.undo.back() else {
            return Ok(false);
        };
        self.text.reserve(set.removed.len())?;
        if let Some(set) = self.undo.pop_back() {
            self.undo_octets -= set.removed.len();
            self.text.splice(set.at..set.at + set.added, &set.removed);
            self.changes += 1;
            self.go_to(set.cursor);
        }
        Ok(true)
    }

    /// Wipes the text and the way back.
    pub fn clear(&mut self) {
        self.text.clear();
        self.changes += 1;
        self.undo.clear();
        self.undo_octets = 0;
        self.go_to(0);
    }

    fn go_to_end_of(&mut self, at: usize) {
        self.go_to(cluster::ceil(&self.text, at));
    }

    /// The cursor's line, without its line end.
    fn line(&self) -> Range<usize> {
        let (before, after) = self.text.split_at_checked(self.cursor).unwrap_or(("", ""));
        let start = before.rfind('\n').map_or(0, |at| at + 1);
        let end = after.find('\n').unwrap_or(after.len());
        start..self.cursor + end
    }

    /// Where the word before the cursor begins, or the text.
    fn word_before(&self) -> usize {
        // From the front, since every step back may have to look far.
        words(&self.text)
            .take_while(|w| w.start < self.cursor)
            .last()
            .map_or(0, |w| w.start)
    }
}

impl fmt::Debug for Edit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Edit")
            .field("octets", &self.text.len())
            .field("sets", &self.undo.len())
            .finish()
    }
}

/// The words of a text, one after another, in time linear in it.
/// [`taste`](crate::taste) says what a word is.
pub fn words(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut ends = Ends::from(text, 0);
    let mut at = 0;
    core::iter::from_fn(move || {
        // Where the word begins that the walk is in.
        let mut word = None;
        // Where one began that is only its first sign so far.
        let mut sign = None;
        loop {
            let begins = at;
            let here = ends.clone();
            let next = ends.next();
            let c = next.and_then(|end| text.get(begins..end)?.chars().next());
            at = next.unwrap_or(begins);
            match c {
                Some(c) if in_word(c) => {
                    word = word.or(sign).or(Some(begins));
                }
                _ if word.is_some() => {
                    // A sign may begin the next word: look at it again.
                    if c == Some(WORD_BEGINS) {
                        ends = here;
                        at = begins;
                    }
                    return word.map(|start| start..begins);
                }
                Some(c) => sign = (c == WORD_BEGINS).then_some(begins),
                None => return None,
            }
        }
    })
}
