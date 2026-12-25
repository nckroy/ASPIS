// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the seeded tests share: a generator, hostile text, and the plain way
//! to find characters, which keeps nothing and works everything out anew.

#![allow(dead_code, reason = "not every test uses all of it")]

use aspis_pad::{limits::CLUSTER_CHARS, taste::TAB_STOP};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub mod input;
pub mod lines;
pub mod pad;

/// How often a seeded test runs. `KSCHED_RUNS_SCALE` multiplies it, as for the
/// other seeded tests.
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// Who makes the choices of a run: a generator here, and the octets of an input
/// in the fuzz target.
pub trait Choose {
    /// Below `n`, which isn't 0.
    fn below(&mut self, n: usize) -> usize;

    fn one_in(&mut self, n: usize) -> bool {
        // The last, so that an input that is at its end chooses the plain way.
        self.below(n) == n - 1
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

/// SplitMix64.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Choose for Rng {
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Pieces of text that join, that take two columns or none, that run from
/// right to left, or that a pad doesn't show.
pub const PIECES: &[&str] = &[
    "a",
    "b",
    "Z",
    "7",
    "_",
    "$",
    "~",
    " ",
    " ",
    ".",
    "/",
    "-",
    "word",
    "two words",
    "\t",
    // Marks, joiners and variation selectors.
    "\u{301}",
    "\u{308}\u{323}",
    "e\u{301}",
    "\u{200d}",
    "\u{200c}",
    "\u{fe0f}",
    "\u{fe0e}",
    // Wide.
    "漢",
    "字",
    "ｗ",
    "한",
    "\u{1112}\u{1161}\u{11ab}",
    "\u{1161}",
    // Emoji: one, with a color, a family, a flag, half a flag.
    "🙂",
    "👍🏽",
    "👩\u{200d}👩\u{200d}👧\u{200d}👦",
    "🇳🇱",
    "🇳",
    "❤\u{fe0f}",
    "🏽",
    // From right to left.
    "שלום",
    "مرحبا",
    "لا",
    // Letters that join with what follows, and scripts with rules of their own.
    "\u{600}",
    "क्षि",
    "\u{94d}",
    "நி",
    "\u{0e33}",
    "\u{17d8}",
    // The mark itself, and what is private or not given to anything.
    "\u{fffd}",
    "\u{e000}",
    "\u{378}",
];

/// What cleaning takes away, for texts that come from outside.
pub const DIRTY: &[&str] = &[
    "\0",
    "\u{7}",
    "\u{8}",
    "\r",
    "\u{1b}[2J",
    "\u{1b}]0;dm\u{7}",
    "\u{7f}",
    "\u{9b}",
    "\u{85}",
    "\u{2028}",
    "\u{2029}",
    "\u{202e}",
    "\u{2066}",
    "\u{200f}",
    "\u{200b}",
    "\u{feff}",
    "\u{ad}",
    "\u{fdd0}",
    "\u{10ffff}",
    "\u{e0041}",
    "\u{3164}",
    "\n",
    "\r\n",
];

/// A text of up to `most` pieces, now and then with one piece many times.
pub fn text(rng: &mut impl Choose, most: usize) -> String {
    let mut text = String::new();
    for _ in 0..rng.below(most + 1) {
        let piece = rng.pick(PIECES);
        let times = if rng.one_in(20) { rng.below(40) } else { 1 };
        for _ in 0..times {
            text.push_str(piece);
        }
    }
    text
}

/// Octets as a hostile program sends them: text, what cleaning takes away,
/// and broken UTF-8.
pub fn octets(rng: &mut impl Choose, most: usize) -> Vec<u8> {
    let mut all = Vec::new();
    for _ in 0..rng.below(most + 1) {
        match rng.below(12) {
            0 => all.extend_from_slice(rng.pick(DIRTY).as_bytes()),
            1 => all.push(rng.below(256) as u8),
            2 => {
                let piece = rng.pick(PIECES).as_bytes();
                all.extend_from_slice(&piece[..rng.below(piece.len() + 1)]);
            }
            _ => all.extend_from_slice(rng.pick(PIECES).as_bytes()),
        }
    }
    all
}

/// Every boundary between two characters, the text's beginning and end too.
pub fn boundaries(text: &str) -> Vec<usize> {
    let mut all = vec![0];
    let mut at = 0;
    for whole in text.graphemes(true) {
        for (nth, c) in whole.chars().enumerate() {
            if nth > 0 && nth % CLUSTER_CHARS == 0 {
                all.push(at);
            }
            at += c.len_utf8();
        }
        all.push(at);
    }
    all
}

pub fn floor(text: &str, at: usize) -> usize {
    *boundaries(text).iter().rfind(|b| **b <= at).unwrap()
}

pub fn ceil(text: &str, at: usize) -> usize {
    let all = boundaries(text);
    *all.iter().find(|b| **b >= at).unwrap_or(&text.len())
}

/// Each place in a text with the row and the column of its cell.
pub fn cells(text: &str, columns: usize, indent: usize, wraps: bool) -> Vec<(usize, usize, usize)> {
    let (mut row, mut column) = (0, indent);
    let mut all = Vec::new();
    let places = boundaries(text);
    for (nth, at) in places.iter().enumerate() {
        let c = places.get(nth + 1).map_or("\n", |end| &text[*at..*end]);
        let wide = match c {
            // Its place needs a cell.
            "\n" => 1,
            "\t" => TAB_STOP - column % TAB_STOP,
            c => c.width().clamp(1, 2),
        };
        let needs = if c == "\t" { 1 } else { wide };
        if wraps && column + needs > columns {
            (row, column) = (row + 1, 0);
        }
        all.push((*at, row, column));
        if c == "\n" {
            (row, column) = (row + 1, 0);
        } else if c == "\t" && column == 0 {
            column = TAB_STOP;
        } else {
            column += wide;
        }
        if wraps && c == "\t" {
            column = column.min(columns);
        }
    }
    all
}
