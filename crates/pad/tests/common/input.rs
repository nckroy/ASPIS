// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An input line as one string, a list of what it was before, and lists of
//! lines, everything worked out anew at each step.

use aspis_pad::{
    Refused,
    clean::clean,
    edit::{Motion, Reach},
    input::Input,
    limits::Input as Room,
    rows::{Layout, rows},
};

use super::{Choose, boundaries, ceil, floor, text};

/// What the text was before a change.
#[derive(Clone)]
pub struct Before {
    pub text: String,
    pub cursor: usize,
    /// How many octets the change removed.
    pub removed: usize,
}

pub struct Model {
    pub room: Room,
    pub text: String,
    pub cursor: usize,
    pub undo: Vec<Before>,
    /// Where the next typed letter has to be to belong to the newest set.
    pub typing: Option<usize>,
    pub goal: Option<usize>,
    pub prompt: String,
    pub waiting: Vec<String>,
    pub earlier: Vec<String>,
    pub among: Option<usize>,
    pub begun: String,
    /// How often the text changed, also if it became the same again.
    pub changes: u64,
}

pub fn cleaned(text: &str, line_ends: bool) -> String {
    let text = if line_ends {
        text.replace("\r\n", "\n")
    } else {
        text.into()
    };
    let one = |c| if c == '\n' && line_ends { c } else { clean(c) };
    text.chars().map(one).collect()
}

pub fn long(lines: &[String]) -> usize {
    lines.iter().map(String::len).sum()
}

/// The words of a text, by looking at each character's neighbors.
pub fn plain_words(text: &str) -> Vec<(usize, usize)> {
    let all = boundaries(text);
    let first = |nth: usize| text[*all.get(nth)?..].chars().next();
    let is = |nth: usize| first(nth).is_some_and(|c| c.is_alphanumeric() || c == '$' || c == '_');
    let mut words = Vec::new();
    for nth in (0..all.len()).filter(|n| is(*n) && (*n == 0 || !is(n - 1))) {
        let end = (nth..all.len()).find(|n| !is(*n)).unwrap();
        let sign = nth > 0 && first(nth - 1) == Some('~');
        words.push((all[nth - usize::from(sign)], all[end]));
    }
    words
}

impl Model {
    pub fn new(room: Room) -> Self {
        Self {
            room,
            text: String::new(),
            cursor: 0,
            undo: Vec::new(),
            typing: None,
            goal: None,
            prompt: String::new(),
            waiting: Vec::new(),
            earlier: Vec::new(),
            among: None,
            begun: String::new(),
            changes: 0,
        }
    }

    pub fn go_to(&mut self, at: usize) {
        self.cursor = floor(&self.text, at);
        self.typing = None;
        self.goal = None;
    }

    pub fn splice(
        &mut self,
        from: usize,
        to: usize,
        with: &str,
        typed: bool,
    ) -> Result<(), Refused> {
        if from == to && with.is_empty() {
            return Ok(());
        }
        let mut text = self.text.clone();
        text.replace_range(from..to, with);
        if text.len() > self.room.text {
            return Err(Refused::TooLong);
        }
        if !(typed && from == to && self.typing == Some(from) && !self.undo.is_empty()) {
            self.undo.push(Before {
                text: self.text.clone(),
                cursor: self.cursor,
                removed: to - from,
            });
        }
        while self.undo.len() > self.room.undo
            || self.undo.iter().map(|b| b.removed).sum::<usize>() > self.room.undo_octets
        {
            self.undo.remove(0);
        }
        self.text = text;
        self.changes += 1;
        let end = from + with.len();
        self.cursor = ceil(&self.text, end);
        self.typing = typed.then_some(self.cursor).filter(|c| *c == end);
        self.goal = None;
        Ok(())
    }

    pub fn insert(&mut self, text: &str, typed: bool) -> Result<(), Refused> {
        self.splice(self.cursor, self.cursor, text, typed)
    }

    pub fn replace(&mut self, text: &str) -> Result<(), Refused> {
        self.splice(0, self.text.len(), text, false)
    }

    pub fn line(&self) -> (usize, usize) {
        let start = self.text[..self.cursor].rfind('\n').map_or(0, |at| at + 1);
        let end = self.text[start..]
            .find('\n')
            .map_or(self.text.len(), |at| start + at);
        (start, end)
    }

    pub fn step(&self, forward: bool) -> usize {
        let all = boundaries(&self.text);
        let nth = all.iter().position(|b| *b == self.cursor).unwrap();
        let to = if forward {
            nth + 1
        } else {
            nth.saturating_sub(1)
        };
        all[to.min(all.len() - 1)]
    }

    pub fn target(&self, motion: Motion) -> usize {
        let words = plain_words(&self.text);
        match motion {
            Motion::Left => self.step(false),
            Motion::Right => self.step(true),
            Motion::WordLeft => words.iter().rfind(|w| w.0 < self.cursor).map_or(0, |w| w.0),
            Motion::WordRight => {
                let next = words.iter().find(|w| w.0 > self.cursor);
                next.map_or(self.text.len(), |w| w.0)
            }
            Motion::LineStart => self.line().0,
            Motion::LineEnd => self.line().1,
            Motion::Start => 0,
            Motion::End => self.text.len(),
        }
    }

    pub fn reach(&self, reach: Reach) -> (usize, usize) {
        let at = self.cursor;
        let (start, end) = self.line();
        match reach {
            Reach::Before => (self.step(false), at),
            Reach::At => (at, self.step(true)),
            Reach::WordBefore if at == start => (self.step(false), at),
            Reach::WordBefore => (self.target(Motion::WordLeft).max(start), at),
            Reach::WordAt if at == end => (at, self.step(true)),
            Reach::WordAt => {
                let words = plain_words(&self.text);
                let inside = words.iter().find(|w| w.0 <= at && at < w.1).map(|w| w.1);
                let next = words.iter().find(|w| w.0 > at).map(|w| w.0);
                (at, inside.or(next).unwrap_or(end).min(end))
            }
            Reach::ToLineEnd => (at, end),
            Reach::Line if end < self.text.len() => (start, end + 1),
            Reach::Line => (start.max(1) - 1, end),
        }
    }

    /// Up or down by a row, or to an earlier or later line.
    pub fn vertical(&mut self, layout: Layout, down: bool) -> Result<bool, Refused> {
        let all: Vec<_> = rows(&self.text, layout).filter(|r| !r.is_empty()).collect();
        let nth = all.iter().position(|r| r.holds(self.cursor)).unwrap();
        let column = all[nth].column_of(&self.text, &layout, self.cursor);
        self.typing = None;
        let goal = *self.goal.get_or_insert(column);
        let to = if down { nth + 1 } else { nth.wrapping_sub(1) };
        if let Some(row) = all.get(to) {
            self.cursor = row.at_column(&self.text, &layout, goal);
            return Ok(true);
        }
        if !down {
            let older = self.among.unwrap_or(self.earlier.len());
            if older == 0 {
                return Ok(false);
            }
            let begun = self.text.clone();
            self.replace(&self.earlier[older - 1].clone())?;
            if self.among.is_none() {
                self.begun = begun;
            }
            self.among = Some(older - 1);
        } else {
            let Some(among) = self.among else {
                return Ok(false);
            };
            if among + 1 < self.earlier.len() {
                self.replace(&self.earlier[among + 1].clone())?;
                self.among = Some(among + 1);
            } else {
                self.replace(&self.begun.clone())?;
                self.begun.clear();
                self.among = None;
            }
        }
        Ok(true)
    }

    pub fn undo(&mut self) -> bool {
        let Some(before) = self.undo.pop() else {
            return false;
        };
        self.text = before.text;
        self.changes += 1;
        self.go_to(before.cursor);
        if self.text == self.begun {
            self.begun.clear();
            self.among = None;
        }
        true
    }

    pub fn again(&mut self) -> Result<bool, Refused> {
        let last = self.earlier.last().cloned();
        let last = last.map(|line| self.insert(&line, false)).transpose()?;
        Ok(last.is_some())
    }

    pub fn enter(&mut self) -> Result<(), Refused> {
        let mut lines: Vec<String> = self.text.split('\n').map(String::from).collect();
        if lines.len() > 1 && lines.last().unwrap().is_empty() {
            lines.pop();
        }
        if self.waiting.len() + lines.len() > self.room.waiting
            || long(&self.waiting) + long(&lines) > self.room.waiting_octets
        {
            return Err(Refused::TooManyWait);
        }
        for line in lines {
            if !line.is_empty() && self.earlier.last() != Some(&line) {
                self.earlier.push(line.clone());
            }
            while self.earlier.len() > self.room.earlier
                || long(&self.earlier) > self.room.earlier_octets
            {
                self.earlier.remove(0);
            }
            self.waiting.push(line);
        }
        *self = Model {
            prompt: self.prompt.clone(),
            waiting: std::mem::take(&mut self.waiting),
            earlier: std::mem::take(&mut self.earlier),
            changes: self.changes + 1,
            ..Model::new(self.room)
        };
        Ok(())
    }

    pub fn check(&self, real: &Input, seed: u64) {
        assert_eq!(real.edit().text(), self.text, "seed {seed}");
        assert_eq!(real.edit().cursor(), self.cursor, "seed {seed}");
        assert_eq!(real.edit().sets(), self.undo.len(), "seed {seed}");
        assert_eq!(real.prompt(), self.prompt);
        assert!(real.waiting().eq(&self.waiting), "seed {seed}");
    }
}

pub const MOTIONS: [Motion; 8] = [
    Motion::Left,
    Motion::Right,
    Motion::WordLeft,
    Motion::WordRight,
    Motion::LineStart,
    Motion::LineEnd,
    Motion::Start,
    Motion::End,
];
pub const REACHES: [Reach; 6] = [
    Reach::Before,
    Reach::At,
    Reach::WordBefore,
    Reach::WordAt,
    Reach::ToLineEnd,
    Reach::Line,
];

/// A text as somebody pastes it: also dirty, and of several lines.
pub fn some_text(rng: &mut impl Choose) -> String {
    let mut all = text(rng, 6);
    while rng.one_in(3) {
        all += rng.pick(&["\n", "\n", "\r\n", "\r", "\u{1b}", "\u{202e}"]);
        all += &text(rng, 6);
    }
    all
}
