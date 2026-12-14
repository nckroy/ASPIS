// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A capability's name is `grammars/names.abnf`'s `label`, at most 32
//! octets (C17b): `is_name` against the grammar's constrained matcher,
//! on the grammar's own vectors and on generated inputs.

use std::{fs, path::Path};

use abnf::{Context, Grammar, LoadOptions, vectors};
use aspis_startup_block::{MAX_NAME, is_name};

fn grammars() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../grammars")
}

fn load_names() -> Grammar {
    let dir = grammars();
    let text = fs::read(dir.join("names.abnf")).unwrap();
    let mut resolve = |n: &str| fs::read(dir.join(format!("{n}.abnf"))).ok();
    Grammar::load("names", &text, &mut resolve, &LoadOptions::default()).unwrap()
}

/// The grammar's answer, with the block's tighter length bound.
fn grammar_says(g: &Grammar, cx: &Context, s: &[u8]) -> bool {
    s.len() <= MAX_NAME
        && g.matches_constrained(g.rule("label").unwrap(), s, cx)
            .unwrap()
}

#[test]
fn agrees_with_the_label_vectors() {
    let g = load_names();
    let cx = Context::default();
    let vf = vectors::parse(&fs::read(grammars().join("names.vectors")).unwrap()).unwrap();
    let mut checked = 0;
    for v in vf.vectors.iter().filter(|v| v.rule == "label") {
        assert_eq!(
            is_name(&v.octets),
            grammar_says(&g, &cx, &v.octets),
            "{:?}",
            String::from_utf8_lossy(&v.octets)
        );
        checked += 1;
    }
    assert!(checked > 5, "only {checked} label vectors");
}

/// A small deterministic generator, so a failure replays.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> usize {
        (self.next() % n) as usize
    }
}

#[test]
fn agrees_with_the_grammar_on_generated_inputs() {
    let g = load_names();
    let cx = Context::default();
    let mut rng = Rng(0x7374_6172_7462);
    const ALPHABET: &[u8] = b"abcxyz019_.-A \x00\xff";
    let mut accepted = 0;
    for _ in 0..4000 {
        let len = 1 + rng.below(36);
        let s: Vec<u8> = (0..len)
            .map(|_| ALPHABET[rng.below(ALPHABET.len() as u64)])
            .collect();
        let want = grammar_says(&g, &cx, &s);
        assert_eq!(is_name(&s), want, "{:?}", String::from_utf8_lossy(&s));
        accepted += usize::from(want);
    }
    // And the edges, which random strings seldom reach.
    for s in [
        &b"a"[..],
        b"_1",
        b"_",
        b"__a",
        b"1a",
        b"self",
        b"crate",
        b"selfish",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        b"",
    ] {
        assert_eq!(is_name(s), grammar_says(&g, &cx, s), "{s:?}");
    }
    assert!(accepted > 100, "only {accepted} generated names accepted");
}
