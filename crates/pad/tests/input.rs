// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The input line against a plain model: one string, a list of what it was
//! before, and lists of lines, everything worked out anew at each step.

mod common;

use aspis_pad::{
    Refused,
    clean::clean,
    edit::{Motion, Reach, words},
    input::Input,
    limits::{Input as Room, PROMPT, Transcript as TranscriptRoom},
    rows::{Layout, rows},
    taste::{INPUT_WRAPS, MARK},
    transcript::{Transcript, Who},
};
use common::{Rng, boundaries, ceil, floor, octets, runs, text};

/// What the text was before a change.
#[derive(Clone)]
struct Before {
    text: String,
    cursor: usize,
    /// How many octets the change removed.
    removed: usize,
}

struct Model {
    room: Room,
    text: String,
    cursor: usize,
    undo: Vec<Before>,
    /// Where the next typed letter has to be to belong to the newest set.
    typing: Option<usize>,
    goal: Option<usize>,
    prompt: String,
    waiting: Vec<String>,
    earlier: Vec<String>,
    among: Option<usize>,
    begun: String,
}

fn cleaned(text: &str, line_ends: bool) -> String {
    let text = if line_ends {
        text.replace("\r\n", "\n")
    } else {
        text.into()
    };
    let one = |c| if c == '\n' && line_ends { c } else { clean(c) };
    text.chars().map(one).collect()
}

fn long(lines: &[String]) -> usize {
    lines.iter().map(String::len).sum()
}

/// The words of a text, by looking at each character's neighbors.
fn plain_words(text: &str) -> Vec<(usize, usize)> {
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
    fn new(room: Room) -> Self {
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
        }
    }

    fn go_to(&mut self, at: usize) {
        self.cursor = floor(&self.text, at);
        self.typing = None;
        self.goal = None;
    }

    fn splice(&mut self, from: usize, to: usize, with: &str, typed: bool) -> Result<(), Refused> {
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
        let end = from + with.len();
        self.cursor = ceil(&self.text, end);
        self.typing = typed.then_some(self.cursor).filter(|c| *c == end);
        self.goal = None;
        Ok(())
    }

    fn insert(&mut self, text: &str, typed: bool) -> Result<(), Refused> {
        self.splice(self.cursor, self.cursor, text, typed)
    }

    fn replace(&mut self, text: &str) -> Result<(), Refused> {
        self.splice(0, self.text.len(), text, false)
    }

    fn line(&self) -> (usize, usize) {
        let start = self.text[..self.cursor].rfind('\n').map_or(0, |at| at + 1);
        let end = self.text[start..]
            .find('\n')
            .map_or(self.text.len(), |at| start + at);
        (start, end)
    }

    fn step(&self, forward: bool) -> usize {
        let all = boundaries(&self.text);
        let nth = all.iter().position(|b| *b == self.cursor).unwrap();
        let to = if forward {
            nth + 1
        } else {
            nth.saturating_sub(1)
        };
        all[to.min(all.len() - 1)]
    }

    fn target(&self, motion: Motion) -> usize {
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

    fn reach(&self, reach: Reach) -> (usize, usize) {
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
    fn vertical(&mut self, layout: Layout, down: bool) -> Result<bool, Refused> {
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

    fn enter(&mut self) -> Result<(), Refused> {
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
            ..Model::new(self.room)
        };
        Ok(())
    }

    fn check(&self, real: &Input, seed: u64) {
        assert_eq!(real.edit().text(), self.text, "seed {seed}");
        assert_eq!(real.edit().cursor(), self.cursor, "seed {seed}");
        assert_eq!(real.edit().sets(), self.undo.len(), "seed {seed}");
        assert_eq!(real.prompt(), self.prompt);
        assert!(real.waiting().eq(&self.waiting), "seed {seed}");
    }
}

const MOTIONS: [Motion; 8] = [
    Motion::Left,
    Motion::Right,
    Motion::WordLeft,
    Motion::WordRight,
    Motion::LineStart,
    Motion::LineEnd,
    Motion::Start,
    Motion::End,
];
const REACHES: [Reach; 6] = [
    Reach::Before,
    Reach::At,
    Reach::WordBefore,
    Reach::WordAt,
    Reach::ToLineEnd,
    Reach::Line,
];

/// A text as somebody pastes it: also dirty, and of several lines.
fn some_text(rng: &mut Rng) -> String {
    let mut all = text(rng, 6);
    while rng.one_in(3) {
        all += rng.pick(&["\n", "\n", "\r\n", "\r", "\u{1b}", "\u{202e}"]);
        all += &text(rng, 6);
    }
    all
}

#[test]
fn it_is_a_string_and_its_past() {
    let mut refused = [0; 2];
    let (mut entered, mut undone, mut recalled) = (0, 0, 0);
    for seed in 0..runs(600) {
        let rng = &mut Rng(seed);
        let small = Room {
            text: 40 + rng.below(400),
            waiting: 1 + rng.below(6),
            waiting_octets: 1 + rng.below(300),
            earlier: rng.below(8),
            earlier_octets: rng.below(300),
            undo: rng.below(30),
            undo_octets: rng.below(400),
        };
        let room = if rng.one_in(4) { Room::PAD } else { small };
        let mut real = Input::new(room).unwrap();
        let mut model = Model::new(room);
        let mut transcript = Transcript::new(TranscriptRoom {
            octets: 1 << 17,
            lines: 99,
        })
        .unwrap();
        for _ in 0..150 {
            let columns = 2 + rng.below(30);
            let (a, b) = match rng.below(20) {
                0..=6 => {
                    let letter = rng.pick(common::PIECES);
                    let ours = model.insert(&cleaned(letter, false), true);
                    (real.type_text(letter), ours)
                }
                7 => (real.new_line(), model.insert("\n", false)),
                8 => {
                    let text = some_text(rng);
                    (
                        real.paste(&text),
                        model.insert(&cleaned(&text, true), false),
                    )
                }
                9 => {
                    let text = some_text(rng);
                    (
                        real.bring(&text),
                        model.insert(&cleaned(&text, false), false),
                    )
                }
                10 => {
                    let last = model.earlier.last().cloned();
                    let ours = last.map(|l| model.insert(&l, false)).transpose();
                    let ours = ours.map(|l| l.is_some());
                    assert_eq!(real.again(), ours, "seed {seed}");
                    (Ok(()), Ok(()))
                }
                11 | 12 => {
                    let motion = *rng.pick(&MOTIONS);
                    real.go(motion);
                    model.go_to(model.target(motion));
                    (Ok(()), Ok(()))
                }
                13 => {
                    let at = rng.below(model.text.len() + 3);
                    real.go_to(at);
                    model.go_to(at);
                    (Ok(()), Ok(()))
                }
                14 => {
                    let reach = *rng.pick(&REACHES);
                    let range = real.edit().reach(reach);
                    let (from, to) = model.reach(reach);
                    assert_eq!(range, from..to, "seed {seed} {reach:?}");
                    (real.remove(range), model.splice(from, to, "", false))
                }
                15 => {
                    // Any range at all, also one that is none.
                    let (from, to) = (rng.below(90), rng.below(90));
                    let start = floor(&model.text, from);
                    let end = ceil(&model.text, to).max(start);
                    let ours = model.splice(start, end, "", false);
                    (real.remove(from..to), ours)
                }
                16 => {
                    let there = model.undo.pop();
                    if let Some(before) = &there {
                        model.text = before.text.clone();
                        model.go_to(before.cursor);
                        if model.text == model.begun {
                            model.begun.clear();
                            model.among = None;
                        }
                        undone += 1;
                    }
                    assert_eq!(real.undo(), Ok(there.is_some()), "seed {seed}");
                    (Ok(()), Ok(()))
                }
                17 => {
                    let down = rng.one_in(2);
                    let layout = real.layout(columns, rng.one_in(2));
                    let ours = model.vertical(layout, down);
                    recalled += usize::from(model.among.is_some());
                    let theirs = if down {
                        real.down(layout)
                    } else {
                        real.up(layout)
                    };
                    assert_eq!(theirs, ours, "seed {seed}");
                    (Ok(()), Ok(()))
                }
                18 => (real.enter(), model.enter()),
                _ => {
                    if rng.one_in(2) {
                        let prompt = octets(rng, 4);
                        let line = String::from_utf8_lossy(&prompt).replace('\t', " ");
                        let line = cleaned(&line, false);
                        let fits = line.len() <= PROMPT;
                        assert_eq!(real.set_prompt(&prompt).is_ok(), fits);
                        if fits {
                            model.prompt = line;
                        }
                    }
                    let number = transcript.end();
                    let line = real.read(&mut transcript);
                    let ours = (!model.waiting.is_empty()).then(|| model.waiting.remove(0));
                    assert_eq!(line.as_deref(), ours.as_deref(), "seed {seed}");
                    if let Some(ours) = ours {
                        // A long one is several lines there.
                        let (mut text, mut said) = (String::new(), String::new());
                        for number in number..transcript.end() {
                            let stored = transcript.line(number).unwrap();
                            assert_eq!(stored.who(), Who::Person);
                            assert_eq!(stored.goes_on(), number + 1 < transcript.end());
                            text += stored.text();
                            said += stored.entered();
                        }
                        assert_eq!(text, model.prompt.clone() + &ours);
                        assert_eq!(said, ours);
                        entered += 1;
                    } else {
                        assert_eq!(transcript.end(), number);
                    }
                    (Ok(()), Ok(()))
                }
            };
            assert_eq!(a, b, "seed {seed}");
            match a {
                Err(Refused::TooLong) => refused[0] += 1,
                Err(Refused::TooManyWait) => refused[1] += 1,
                _ => {}
            }
            model.check(&real, seed);
        }
    }
    let least = refused[0]
        .min(refused[1])
        .min(entered)
        .min(undone)
        .min(recalled);
    assert!(least > 200, "{refused:?} {entered} {undone} {recalled}");
}

/// Undo to the beginning gives the first text back, whatever was done.
#[test]
fn undo_goes_back_to_the_beginning() {
    for seed in 0..runs(500) {
        let rng = &mut Rng(seed);
        let mut input = Input::new(Room::PAD).unwrap();
        let mut texts = vec![(String::new(), 0)];
        for _ in 0..100 {
            let cursor = input.edit().cursor();
            let sets = input.edit().sets();
            match rng.below(6) {
                0..=2 => input.type_text(rng.pick(common::PIECES)).unwrap(),
                3 => input.paste(&some_text(rng)).unwrap(),
                4 => input.go(*rng.pick(&MOTIONS)),
                _ => {
                    let range = input.edit().reach(*rng.pick(&REACHES));
                    input.remove(range).unwrap();
                }
            }
            // The text and the cursor before each set.
            if input.edit().sets() > sets {
                texts.last_mut().unwrap().1 = cursor;
                texts.push((String::new(), 0));
            }
            texts.last_mut().unwrap().0 = input.edit().text().into();
        }
        while let Some((text, _)) = texts.pop() {
            assert_eq!(input.edit().text(), text, "seed {seed}");
            assert_eq!(input.undo(), Ok(!texts.is_empty()));
            if let Some((_, cursor)) = texts.last() {
                assert_eq!(input.edit().cursor(), *cursor, "seed {seed}");
            }
        }
        assert_eq!(input.edit().text(), "");
    }
}

#[test]
fn only_enter_hands_a_line_over() {
    let mut input = Input::new(Room::PAD).unwrap();
    let mut transcript = Transcript::new(TranscriptRoom::PAD).unwrap();
    input.set_prompt(b"$ ").unwrap();
    input.paste("ld\r\npst -s\n").unwrap();
    input.bring("rm\n-all\n").unwrap();
    assert!(input.read(&mut transcript).is_none());
    assert_eq!(input.edit().text(), "ld\npst -s\nrm\u{fffd}-all\u{fffd}");
    input.undo().unwrap();
    input.enter().unwrap();
    assert!(input.waiting().eq(["ld", "pst -s"]));
    // Nothing is in the transcript before a program takes it.
    assert!(transcript.is_empty());
    input.set_prompt(b"2$ ").unwrap();
    assert_eq!(input.read(&mut transcript).as_deref(), Some("ld"));
    let line = transcript.line(0).unwrap();
    assert_eq!(
        (line.text(), line.entered(), line.who()),
        ("2$ ld", "ld", Who::Person)
    );

    // An empty line is one. Three times the same is one earlier line.
    for _ in 0..3 {
        input.enter().unwrap();
        input.type_text("date").unwrap();
        input.enter().unwrap();
    }
    assert_eq!(input.waiting().filter(|l| l.is_empty()).count(), 3);
    for expected in ["date", "pst -s", "ld", "ld"] {
        input.up(input.layout(80, INPUT_WRAPS)).unwrap();
        assert_eq!(input.edit().text(), expected);
    }
}

#[test]
fn a_line_that_was_begun_comes_back() {
    let mut input = Input::new(Room::PAD).unwrap();
    for line in ["one", "two"] {
        input.type_text(line).unwrap();
        input.enter().unwrap();
    }
    input.type_text("begun").unwrap();
    assert_eq!(input.up(input.layout(80, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.up(input.layout(80, INPUT_WRAPS)), Ok(true));
    // Something was changed in an earlier line, and taken back.
    input.type_text("!").unwrap();
    input.undo().unwrap();
    assert_eq!(input.edit().text(), "one");
    assert_eq!(input.down(input.layout(80, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.edit().text(), "two");
    assert_eq!(input.down(input.layout(80, INPUT_WRAPS)), Ok(true));
    assert_eq!((input.edit().text(), input.edit().cursor()), ("begun", 5));
    assert_eq!(input.down(input.layout(80, INPUT_WRAPS)), Ok(false));
}

/// In a text of several rows the arrows move in it, through a short row to
/// the same column, and bring an earlier line only from its edge.
#[test]
fn rows_come_before_earlier_lines() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text("old").unwrap();
    input.enter().unwrap();
    input.paste("abcdef\nx\nghijkl").unwrap();
    for (at, moved) in [(8, "x"), (6, "abcdef")] {
        assert_eq!(input.up(input.layout(80, INPUT_WRAPS)), Ok(true));
        assert_eq!(input.edit().cursor(), at, "{moved}");
    }
    assert_eq!(input.up(input.layout(80, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.edit().text(), "old");
}

#[test]
fn what_doesnt_fit_changes_nothing() {
    let mut input = Input::new(Room::PAD).unwrap();
    let most = "x".repeat(Room::PAD.text);
    input.type_text("a").unwrap();
    assert_eq!(input.paste(&most), Err(Refused::TooLong));
    assert_eq!(input.edit().text(), "a");
    input.undo().unwrap();
    input.paste(&most).unwrap();
    assert_eq!(input.type_text("b"), Err(Refused::TooLong));
    assert_eq!(input.new_line(), Err(Refused::TooLong));
    input.enter().unwrap();
    input.type_text("b").unwrap();
    // Its octets would be past what may wait.
    assert_eq!(input.enter(), Err(Refused::TooManyWait));
    assert_eq!(input.edit().text(), "b");

    let mut input = Input::new(Room::PAD).unwrap();
    input.paste(&"x\n".repeat(17)).unwrap();
    assert_eq!(input.enter(), Err(Refused::TooManyWait));
    assert_eq!(input.waiting().len(), 0);
    input.go(Motion::End);
    input.remove(input.edit().reach(Reach::Before)).unwrap();
    input.remove(input.edit().reach(Reach::Before)).unwrap();
    input.remove(input.edit().reach(Reach::Before)).unwrap();
    input.enter().unwrap();
    assert_eq!(input.waiting().len(), 16);
    assert_eq!(input.set_prompt(&[b'x'; PROMPT + 1]), Err(Refused::TooLong));
    assert_eq!(input.prompt(), "");
}

/// A letter that joins with the one after the cursor moves the cursor behind
/// both.
#[test]
fn an_edit_can_join_characters() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text("🇱").unwrap();
    input.go(Motion::Start);
    input.type_text("🇳").unwrap();
    assert_eq!(input.edit().cursor(), "🇳🇱".len());
    input.undo().unwrap();
    assert_eq!((input.edit().text(), input.edit().cursor()), ("🇱", 0));
}

/// Apollo's words: letters, digits, `$` and `_`, and a `~` before them.
#[test]
fn a_word_is_apollos() {
    let text = "$file, my_file3 ~report/x~y ~ é漢";
    let all: Vec<_> = words(text).map(|w| &text[w]).collect();
    assert_eq!(all, ["$file", "my_file3", "~report", "x", "~y", "é漢"]);
    for seed in 0..runs(500) {
        let text = common::text(&mut Rng(seed), 30);
        let all: Vec<_> = words(&text).map(|w| (w.start, w.end)).collect();
        assert_eq!(all, plain_words(&text), "seed {seed}");
    }
}

#[test]
fn what_is_typed_is_clean_too() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text("a\nb\u{202e}\u{7}").unwrap();
    assert_eq!(input.edit().text().matches(MARK).count(), 3);
    input.set_prompt(b"\x1b[1m$\t").unwrap();
    assert_eq!(input.prompt(), "\u{fffd}[1m$ ");
}

/// A prompt can leave no room for the first character. That row is none that
/// the cursor goes to.
#[test]
fn an_empty_first_row_is_no_row() {
    let mut input = Input::new(Room::PAD).unwrap();
    input.type_text("old").unwrap();
    input.enter().unwrap();
    input.set_prompt(b"$").unwrap();
    input.type_text("漢").unwrap();
    // The end of the line has a row of its own.
    assert_eq!(input.up(input.layout(2, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.edit().cursor(), 0);
    assert_eq!(input.up(input.layout(2, INPUT_WRAPS)), Ok(true));
    assert_eq!(input.edit().text(), "old");
}
