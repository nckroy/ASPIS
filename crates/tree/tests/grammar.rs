// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The decoders against `grammars/authorization-tree.abnf` (ADR 0013, rule
//! 6; ADR 0068, rule 5): they agree with every vector of a rule they
//! decode, and with the grammar on changed vectors. The rules' inputs that
//! are too long for a line of the vector file are here.

mod common;

use std::collections::BTreeMap;

use abnf::{Context, Grammar, LoadOptions, vectors};
use aspis_tree::{Key, Path};
use common::{Rng, read};

fn load() -> Grammar {
    let mut resolve = |n: &str| Some(read(&format!("grammars/{n}.abnf")));
    let text = read("grammars/authorization-tree.abnf");
    Grammar::load(
        "authorization-tree",
        &text,
        &mut resolve,
        &LoadOptions::default(),
    )
    .unwrap()
}

fn load_vectors() -> Vec<vectors::Vector> {
    vectors::parse(&read("grammars/authorization-tree.vectors"))
        .unwrap()
        .vectors
}

/// Whether the decoder of `rule` takes `b`. None for the rules that no
/// decoder here reads.
fn ours(rule: &str, b: &[u8]) -> Option<bool> {
    let path = || Path::from_octets(b.try_into().ok()?);
    Some(match rule {
        "tree-path" => path().is_some(),
        "tree-key-path" => path().is_some_and(|p| Key::parse(&p).is_some()),
        _ => return None,
    })
}

#[test]
fn decoders_agree_with_the_vectors() {
    let mut checked: BTreeMap<String, usize> = BTreeMap::new();
    for v in load_vectors() {
        let Some(got) = ours(&v.rule, &v.octets) else {
            continue;
        };
        *checked.entry(v.rule.clone()).or_default() += 1;
        assert_eq!(
            got,
            v.tag == vectors::Tag::Ok,
            "line {}: {}",
            v.line,
            v.rule
        );
    }
    assert_eq!(checked.len(), 2, "{checked:?}");
    assert!(checked.values().all(|&n| n >= 7), "{checked:?}");
}

/// Every vector cut short at each length, and 500 changed copies of it,
/// against the grammar's own verdict.
#[test]
fn decoders_agree_on_near_misses() {
    let g = load();
    let mut rng = Rng(0x00C2_7001);
    let (mut accepted, mut rejected) = (0, 0);
    for v in load_vectors() {
        if ours(&v.rule, &v.octets).is_none() {
            continue;
        }
        let rule = g.rule(&v.rule).unwrap();
        let mut check = |b: &[u8]| {
            let want = g.matches_constrained(rule, b, &Context::default()).unwrap();
            assert_eq!(ours(&v.rule, b), Some(want), "{}: {b:02x?}", v.rule);
            *(if want { &mut accepted } else { &mut rejected }) += 1;
        };
        for n in 0..v.octets.len() {
            check(&v.octets[..n]);
        }
        for _ in 0..500 {
            let mut b = v.octets.clone();
            for _ in 0..=rng.below(3) {
                if b.is_empty() {
                    break;
                }
                let at = rng.below(b.len() as u64) as usize;
                b[at] = [0, 1, 4, 5, 0xff, rng.next() as u8][rng.below(6) as usize];
            }
            check(&b);
        }
    }
    assert!(
        accepted > 5_000 && rejected > 5_000,
        "{accepted}, {rejected}"
    );
}

/// Inputs that the vector file leaves out for their length.
#[test]
fn long_inputs() {
    let g = load();
    let matches = |rule: &str, b: &[u8]| {
        g.matches_constrained(g.rule(rule).unwrap(), b, &Context::default())
            .unwrap()
    };
    // The deepest proof: a step at every bit from 4 to 263, and a record.
    let proof = |bits: std::ops::Range<u16>| {
        let mut p = vec![1];
        p.extend((bits.len() as u16).to_be_bytes());
        for bit in bits {
            p.extend(bit.to_be_bytes());
            p.extend([bit as u8; 32]);
        }
        p.push(1);
        p.extend([7; 32]);
        p
    };
    let deepest = proof(4..264);
    assert_eq!(deepest.len(), 8_876, "ADR 0084, rule 8");
    assert!(matches("tree-proof", &deepest));
    assert!(!matches("tree-proof", &proof(3..264)));
    assert!(!matches("tree-proof", &proof(4..265)));
    // A whole signed root.
    let body = load_vectors()
        .into_iter()
        .find(|v| v.rule == "root-body" && v.tag == vectors::Tag::Ok)
        .unwrap()
        .octets;
    assert_eq!(body.len(), 193);
    let signed = |n: usize| [&body[..], &vec![0x5a; n]].concat();
    assert!(matches("signed-root", &signed(3_693)));
    assert!(!matches("signed-root", &signed(3_692)));
    assert!(!matches("signed-root", &signed(3_694)));
    // A key ID's input.
    let key_id = |n: usize| [&b"aspis.tree/1\x06"[..], &body[10..20], &vec![9; n]].concat();
    assert!(matches("tree-hash-input", &key_id(2_350)));
    assert!(!matches("tree-hash-input", &key_id(2_349)));
    assert!(!matches("tree-hash-input", &key_id(2_351)));
}
