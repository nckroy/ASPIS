// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The parser against `grammars/object-id.abnf` (ADR 0070, rule 2; ADR
//! 0013, rule 6): it agrees with every vector, and every ID's text
//! matches the grammar.

mod common;

use std::fs;

use abnf::{Grammar, LoadOptions, vectors};
use aspis_object_id::{ObjectId, Uuid};
use common::{Rng, grammars};

fn load() -> Grammar {
    let dir = grammars();
    let text = fs::read(dir.join("object-id.abnf")).unwrap();
    let mut resolve = |n: &str| fs::read(dir.join(format!("{n}.abnf"))).ok();
    Grammar::load("object-id", &text, &mut resolve, &LoadOptions::default()).unwrap()
}

/// What the crate's parsers say about a rule's input, for the two rules
/// they cover.
fn ours(rule: &str, s: &[u8]) -> Option<bool> {
    match rule {
        "object-id-text" => Some(ObjectId::parse_text(s).is_ok()),
        "id-authority-text" => Some(Uuid::parse_text(s).is_ok()),
        _ => None,
    }
}

#[test]
fn parsers_agree_with_the_vectors() {
    let g = load();
    let vf = vectors::parse(&fs::read(grammars().join("object-id.vectors")).unwrap()).unwrap();
    let report = vectors::check(&g, &vf);
    assert_eq!(report.disagree, 0, "the grammar disagrees with its vectors");
    let mut checked = 0;
    for v in &vf.vectors {
        let Some(got) = ours(&v.rule, &v.octets) else {
            continue;
        };
        assert_eq!(
            got,
            v.tag == vectors::Tag::Ok,
            "line {}: {} {:?}",
            v.line,
            v.rule,
            String::from_utf8_lossy(&v.octets)
        );
        checked += 1;
    }
    assert!(checked >= 50, "only {checked} vectors reached the parsers");
}

#[test]
fn every_text_matches_the_grammar() {
    let g = load();
    let id_rule = g.rule("object-id-text").unwrap();
    let uuid_rule = g.rule("id-authority-text").unwrap();
    let mut rng = Rng(0x6762_6e66);
    for _ in 0..2_000 {
        let id = rng.id();
        assert!(g.matches(id_rule, &id.to_text()).unwrap(), "{id}");
        assert!(g.matches(uuid_rule, &id.authority().to_text()).unwrap());
    }
}

#[test]
fn the_grammar_agrees_on_near_misses() {
    // Valid texts with one octet changed, against the grammar's own
    // verdict.
    let g = load();
    let rule = g.rule("object-id-text").unwrap();
    let mut rng = Rng(0x6e65_6172);
    const ALPHABET: &[u8] = b"0189afgAF-_. ";
    for _ in 0..2_000 {
        let mut t = rng.id().to_text().to_vec();
        let at = rng.below(t.len() as u64) as usize;
        t[at] = ALPHABET[rng.below(ALPHABET.len() as u64) as usize];
        if rng.below(10) == 0 {
            t.truncate(rng.below(t.len() as u64) as usize);
        }
        assert_eq!(
            ObjectId::parse_text(&t).is_ok(),
            g.matches(rule, &t).unwrap(),
            "{:?}",
            String::from_utf8_lossy(&t)
        );
    }
}
