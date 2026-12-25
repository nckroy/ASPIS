// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of a window's text, `pad-content` (C46; ADR 0068, rules 1, 4 and
//! 5): whatever programs write and a person does, over `aspis-pad`.
//!
//! An input is a list of choices ([`Input`]): one octet for each choice among
//! 256 things or fewer, two octets, the higher first, for one among more, each
//! modulo their number. When it is at its end, every choice is the first. The
//! first choices are the pad's rooms, its size and its kinds of long lines. Then
//! come up to [`MOST_STEPS`] steps, each with an octet that says what it is,
//! modulo 8:
//!
//! | Octet | Step |
//! |---|---|
//! | [`LINE`] | A program writes a line: a length, and so many octets as they are |
//! | [`TYPED`] | A person types: the same, as text |
//! | Another | A step of the crate's own seeded runs, which makes choices of its own |
//!
//! What is held is the model of `crates/pad/tests/common`, which keeps nothing
//! and works everything out anew:
//!
//! - **Nothing panics,** and each error is the one that the plain pad has.
//! - **What a window shows is what the plain pad says,** cell for cell, with who
//!   wrote it, the cursor and the mark. No letter is outside of its row.
//! - **A drawer who is told only the differences** has the same picture as one
//!   who draws from nothing.
//! - **Copies and finds are the plain pad's,** and so are the line that is typed,
//!   what waits, and what a program reads.
//! - **The heap has a bound,** the target's own.
//!
//! The model has the crate's tables of characters and its list of what a pad
//! takes away, so those aren't judged here: `crates/pad/tests` does that.

use aspis_pad::transcript::Kind;

#[path = "../../../crates/pad/tests/common/mod.rs"]
mod common;

use common::{
    Choose, Rng,
    lines::Said,
    pad::{KINDS_REACHED, Setting, World},
};

/// The longest input.
pub const PAD_MAX: usize = 2_048;

/// The most heap at once, in MiB.
pub const HEAP_MIB: u32 = 8;

/// A run has no more steps, since each looks at the whole window.
pub const MOST_STEPS: usize = 64;

/// The steps that take octets as they are.
pub const LINE: u8 = 7;
pub const TYPED: u8 = 6;

/// What a run reaches.
pub const PAD_KINDS: &[&str] = KINDS_REACHED;

/// The octets of an input, as choices.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn octet(&mut self) -> usize {
        let octet = self.0.split_off_first();
        octet.copied().unwrap_or(0).into()
    }
}

impl Choose for Input<'_> {
    fn below(&mut self, n: usize) -> usize {
        let high = if n > 256 { self.octet() << 8 } else { 0 };
        (high | self.octet()) % n
    }
}

/// `pad-content`'s entry.
pub fn pad_content(data: &[u8]) {
    pad_kinds(data);
}

/// What an input reaches.
pub fn pad_kinds(data: &[u8]) -> Vec<&'static str> {
    let input = &mut Input(data);
    let mut world = World::new(Setting::some(input));
    world.check();
    for _ in 0..MOST_STEPS {
        if input.0.is_empty() {
            break;
        }
        let step = input.octet() % 8;
        if step < usize::from(TYPED) {
            world.step(input);
            continue;
        }
        let length = input.octet().min(input.0.len());
        let (octets, rest) = input.0.split_at(length);
        input.0 = rest;
        if step == usize::from(LINE) {
            world.write(&[Said {
                text: octets.to_vec(),
                kind: Kind::Plain,
                names: None,
            }]);
        } else {
            // Too much is refused, and the model says when.
            let _ = world.type_text(&String::from_utf8_lossy(octets));
        }
        world.check();
    }
    world.reached.sort_unstable();
    world.reached.dedup();
    world.reached
}

/// A generator that notes its choices, as an input has them.
struct Noted {
    rng: Rng,
    octets: Vec<u8>,
}

impl Choose for Noted {
    fn below(&mut self, n: usize) -> usize {
        let chosen = self.rng.below(n);
        if n > 256 {
            self.octets.push((chosen >> 8) as u8);
        }
        self.octets.push(chosen as u8);
        chosen
    }
}

/// The input of a seeded run.
fn run(seed: u64, steps: usize) -> Vec<u8> {
    let mut noted = Noted {
        rng: Rng(seed),
        octets: Vec::new(),
    };
    let mut world = World::new(Setting::some(&mut noted));
    for _ in 0..steps {
        noted.octets.push(0);
        world.step(&mut noted);
    }
    noted.octets
}

/// The shortest input that reaches a kind, of the first seeds' runs. It is how
/// [`RUNS`] was made: `tests/oracles.rs` prints it anew.
pub fn first_runs() -> Vec<(&'static str, u64, usize)> {
    let mut best = vec![None::<(usize, u64, usize)>; PAD_KINDS.len()];
    for seed in 0..400 {
        let mut noted = Noted {
            rng: Rng(seed),
            octets: Vec::new(),
        };
        let mut world = World::new(Setting::some(&mut noted));
        for steps in 1..=30 {
            noted.octets.push(0);
            world.step(&mut noted);
            for kind in &world.reached {
                let nth = PAD_KINDS.iter().position(|k| k == kind).expect("a kind");
                let this = (noted.octets.len(), seed, steps);
                if this.0 <= PAD_MAX && best[nth].is_none_or(|best| this < best) {
                    best[nth] = Some(this);
                }
            }
        }
    }
    let all = PAD_KINDS.iter().zip(best);
    all.filter_map(|(kind, best)| best.map(|(_, seed, steps)| (*kind, seed, steps)))
        .collect()
}

/// For each kind a seeded run that reaches it, and how many steps it has.
const RUNS: &[(&str, u64, usize)] = &[
    ("gone", 387, 3),
    ("long-line", 64, 1),
    ("replaced", 0, 1),
    ("not-replaced", 216, 1),
    ("held", 82, 1),
    ("stands", 338, 3),
    ("follows", 0, 1),
    ("marked", 183, 7),
    ("marked-in-input", 33, 2),
    ("copied", 317, 6),
    ("too-long", 87, 29),
    ("cut", 317, 6),
    ("found", 174, 6),
    ("not-found", 71, 1),
    ("too-many-wait", 313, 9),
    ("read", 255, 7),
    ("scrolled-sideways", 184, 5),
    ("tall-input", 333, 1),
    ("one-new-row", 283, 4),
    ("rest-in-one-piece", 387, 5),
    ("wide-at-the-edge", 387, 3),
    ("only-read", 277, 1),
    ("named", 387, 14),
    ("mark-lost", 248, 15),
    ("not-whole", 387, 13),
    ("search-stopped", 136, 5),
];

/// The choices of a usual pad: rooms that are nearly the largest, 40 columns,
/// 9 rows, lines that aren't cut, and an input line whose text is.
const USUAL: &[u8] = &[255, 5, 255, 5, 255, 19, 255, 255, 39, 0, 0, 0, 40, 9, 0, 0];

/// The seeds.
pub fn pad_seeds() -> Vec<(String, Vec<u8>)> {
    let mut all = vec![("nothing".into(), Vec::new())];
    for (kind, seed, steps) in RUNS {
        all.push((kind.to_string(), run(*seed, *steps)));
    }
    for seed in 0..4 {
        let mut input = run(seed, 40);
        input.truncate(PAD_MAX);
        all.push((format!("long-run-{seed}"), input));
    }
    let mut add = |name: &str, steps: &[(u8, &[u8])]| {
        let mut input = USUAL.to_vec();
        for (step, octets) in steps {
            input.extend([*step, octets.len() as u8]);
            input.extend(*octets);
        }
        all.push((name.into(), input));
    };
    add("a-line", &[(LINE, b"hello, world"), (TYPED, b"ld")]);
    add("lines", &[(LINE, b"one\ntwo\r\nthree"), (LINE, b"")]);
    let escapes = b"\x1b[2J\x1b]0;dm\x07\x9b1m\0\x08";
    add("escapes", &[(LINE, escapes), (TYPED, escapes)]);
    let marks = "e\u{301}\u{202e}\u{200d}\u{1f1f3}\u{1f1f1}漢\u{fe0f}\t.".as_bytes();
    add("marks", &[(LINE, marks), (TYPED, marks)]);
    add("not-text", &[(LINE, b"\xff\xc0\x80\xed\xa0\x80\xf0\x9f")]);
    let many = "\u{301}".repeat(120);
    add("many-marks", &[(LINE, many.as_bytes()), (TYPED, b"ab")]);
    let wide = "漢a".repeat(60);
    add("many-pieces", &[(LINE, wide.as_bytes()); 3]);
    all
}
