// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The decoders against `grammars/authorization-tree.abnf` (ADR 0013, rule
//! 6; ADR 0068, rule 5): they agree with every vector of a rule they
//! decode, and with the grammar on changed vectors. The rules' inputs that
//! are too long for a line of the vector file are here.

mod common;

use std::collections::BTreeMap;

use abnf::{Context, Grammar, LoadOptions, vectors};
use aspis_tree::{Key, Path, Proof, ProofError};
use common::{Rng, model, read};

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

/// What the decoder of `rule` says about `b`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    Taken,
    Refused,
    /// For a reason that the grammar can't give: a bit set after a
    /// prefix's end.
    Padding,
    /// For another: octets that aren't a composite signature's.
    #[cfg(feature = "root")]
    Signature,
}

/// None for the rules that no decoder here reads.
fn ours(rule: &str, b: &[u8]) -> Option<Verdict> {
    let path = || Path::from_octets(b.try_into().ok()?);
    let taken = match rule {
        "tree-path" => path().is_some(),
        "tree-key-path" => path().is_some_and(|p| Key::parse(&p).is_some()),
        "tree-proof" => match Proof::decode(b) {
            Ok(proof) => {
                assert_eq!(proof.encode(), b);
                true
            }
            Err(ProofError::Padding) => return Some(Verdict::Padding),
            Err(_) => false,
        },
        #[cfg(feature = "root")]
        "root-body" => match aspis_tree::root::RootBody::decode(b) {
            Ok(body) => {
                assert_eq!(body.octets(), b);
                true
            }
            Err(_) => false,
        },
        #[cfg(feature = "root")]
        "signed-root" => match aspis_tree::root::SignedRoot::decode(b) {
            Ok(root) => {
                assert_eq!(root.encode(), b);
                true
            }
            Err(aspis_tree::root::RootError::Signature) => return Some(Verdict::Signature),
            Err(_) => false,
        },
        _ => return None,
    };
    Some(if taken {
        Verdict::Taken
    } else {
        Verdict::Refused
    })
}

/// Whether a proof that the grammar takes ends in a prefix with a bit set
/// after its end, worked out from the layout alone.
fn padded(proof: &[u8]) -> bool {
    let steps = usize::from(u16::from_be_bytes([proof[1], proof[2]]));
    let end = &proof[3 + 34 * steps..];
    let (bits, place) = match end[0] {
        4 => (8 * usize::from(end[1]), &end[2..35]),
        5 => (
            usize::from(u16::from_be_bytes([end[1], end[2]])),
            &end[3..36],
        ),
        _ => return false,
    };
    model::bits(place)[bits..].contains('1')
}

#[test]
fn decoders_agree_with_the_vectors() {
    let mut checked: BTreeMap<String, usize> = BTreeMap::new();
    let mut refused = Vec::new();
    for v in load_vectors() {
        let Some(got) = ours(&v.rule, &v.octets) else {
            continue;
        };
        *checked.entry(v.rule.clone()).or_default() += 1;
        if v.tag == vectors::Tag::Ok && got == Verdict::Padding {
            assert!(padded(&v.octets));
            refused.push(v.line);
            continue;
        }
        assert_eq!(
            got == Verdict::Taken,
            v.tag == vectors::Tag::Ok,
            "line {}: {}",
            v.line,
            v.rule
        );
    }
    // The vectors under "Refused by the decoder", and no others.
    let text = String::from_utf8(read("grammars/authorization-tree.vectors")).unwrap();
    let mut listed = Vec::new();
    let mut under = false;
    for (n, line) in (1..).zip(text.lines()) {
        if line.starts_with("# Refused by the decoder") {
            under = true;
        } else if line.is_empty() {
            under = false;
        } else if under && !line.starts_with('#') {
            listed.push(n);
        }
    }
    assert_eq!((refused.len(), &refused), (4, &listed));
    let rules = if cfg!(feature = "root") { 5 } else { 3 };
    assert_eq!(checked.len(), rules, "{checked:?}");
    // The file's one signed root is cut short, for its length.
    checked.remove("signed-root");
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
            let expected = match want {
                true if v.rule == "tree-proof" && padded(b) => Verdict::Padding,
                true => Verdict::Taken,
                false => Verdict::Refused,
            };
            // What both refuse may also have a bit set after a prefix.
            let got = match ours(&v.rule, b).unwrap() {
                Verdict::Padding if !want => Verdict::Refused,
                got => got,
            };
            assert_eq!(got, expected, "{}: {b:02x?}", v.rule);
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
    assert_eq!(ours("tree-proof", &deepest), Some(Verdict::Taken));
    for long in [proof(3..264), proof(4..265)] {
        assert!(!matches("tree-proof", &long));
        assert_eq!(ours("tree-proof", &long), Some(Verdict::Refused));
    }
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

/// The golden file's signed root, whole, cut short, longer and changed.
#[cfg(feature = "root")]
#[test]
fn signed_roots() {
    let g = load();
    let rule = g.rule("signed-root").unwrap();
    let matches = |b: &[u8]| g.matches_constrained(rule, b, &Context::default()).unwrap();
    let golden = String::from_utf8(read("crates/tree/tests/data/golden.txt")).unwrap();
    let line = golden.lines().find(|l| l.starts_with("signed-root"));
    let root = common::octets(line.unwrap().split_once(" = ").unwrap().1);
    assert_eq!(root.len(), 205 + 3_693);
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut check = |b: &[u8]| {
        let got = ours("signed-root", b).unwrap();
        assert_eq!(got != Verdict::Refused, matches(b), "{:02x?}", &b[..193]);
        *seen.entry(format!("{got:?}")).or_default() += 1;
    };
    check(&root);
    check(&[&root[..], &[0]].concat());
    for n in (193..root.len()).step_by(37) {
        check(&root[..n]);
    }
    let mut rng = Rng(0x00C2_7002);
    for _ in 0..1_000 {
        let mut b = root.clone();
        // In the body, in the whole root, or in the last 61 octets of the
        // ML-DSA half, its hint, which has one form.
        let hint = 205 + 3_309 - 61;
        let parts = [(0, 20), (0, 205), (0, b.len()), (hint, 61)];
        let (start, length) = *rng.pick(&parts);
        let at = start + rng.below(length as u64) as usize;
        b[at] ^= 1 << rng.below(8);
        check(&b);
    }
    assert!(
        seen.len() == 3 && seen.values().all(|&n| n > 20),
        "{seen:?}"
    );
}
