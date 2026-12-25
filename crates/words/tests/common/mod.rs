// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share.
#![allow(dead_code)]

pub mod dm;
pub mod filters;
pub mod hold;
pub mod node;
pub mod slow;

pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

pub struct Rng(pub u64);

impl Rng {
    pub fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }

    pub fn of<'x, T>(&mut self, v: &'x [T]) -> &'x T {
        &v[self.below(v.len())]
    }
}

/// What makes trouble for somebody who reads or writes a line.
pub const PARTS: &[&str] = &[
    " ",
    " ",
    "\t",
    "@",
    "@",
    "@@",
    "@:",
    "@:0a",
    "@:09",
    "@:00",
    "@:41",
    "@:7c",
    "@:f0",
    "@:fF",
    "0",
    "a",
    "f",
    ":",
    "'",
    "'",
    "\"",
    "\"",
    "@\"",
    "@^",
    "^",
    "|",
    "@|",
    "#",
    "@#",
    "-",
    "@-",
    "-1",
    "-20",
    "-x",
    ".",
    "..",
    "...",
    "@...",
    "/",
    "/",
    "/a",
    "ld",
    "x",
    "_",
    "Z",
    "é",
    "e\u{301}",
    "\u{301}",
    "\u{600}",
    "\u{1112}",
    "\u{1161}",
    "\u{11a8}",
    "\u{1f1e6}",
    "字",
    ";",
    "&",
    "(",
    ")",
    "<",
    ">",
    "*",
    "?",
    "%",
    "[",
    "]",
    "{",
    "}",
    "=",
    "!",
    "~",
    "$",
    "\\",
    "`",
    "\n",
    "\u{1b}",
    "\u{202e}",
    "\u{200d}",
    "\u{fffd}",
    "\u{a0}",
    ",",
    "+",
];

/// Any octets, most of them such parts, and never a zero.
pub fn octets(rng: &mut Rng, most: usize) -> Vec<u8> {
    let mut text = Vec::new();
    for _ in 0..rng.below(most + 1) {
        match rng.below(8) {
            0 => text.push(1 + rng.below(255) as u8),
            1 => {
                let c = char::from_u32(1 + rng.below(0x11_0000) as u32).unwrap_or('x');
                text.extend(c.encode_utf8(&mut [0; 4]).bytes());
            }
            _ => text.extend(rng.of(PARTS).bytes()),
        }
    }
    text.retain(|c| *c != 0);
    text
}

/// A line of such parts.
pub fn line(rng: &mut Rng, most: usize) -> String {
    (0..rng.below(most + 1)).map(|_| *rng.of(PARTS)).collect()
}
