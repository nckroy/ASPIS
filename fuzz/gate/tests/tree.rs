// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the `tree-` targets rest on (C27): the reference model is the
//! golden file's tree and shares no code with the library, the committed
//! signatures are the test keys', the seeds hold every vector, and a
//! follower agrees with the model on every short history.

mod common;

use std::collections::BTreeSet;

use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN};
use fuzz_gate::{
    repo, seeds,
    tree_model::{self as model, Answer, PathOctets},
    tree_targets::{self as targets, FIXED, KNOWN, TREES},
};

fn unhex(text: &str) -> Vec<u8> {
    let octet = |i| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(octet).collect()
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

/// `tools/ci/check-tree-golden.py` works out the same file on its own, from
/// ADR 0084's text.
#[test]
fn the_model_is_the_golden_files() {
    let tree = |name: &str| &FIXED[TREES.iter().position(|t| *t == name).unwrap()].model;
    let mut roots = BTreeSet::new();
    for (words, root) in targets::golden("root") {
        assert_eq!(hex(&tree(words[0]).root()), root, "{}", words[0]);
        roots.insert(words[0]);
    }
    // Every fixed tree but `deep`, which the library's proofs check.
    let golden = TREES.iter().filter(|name| **name != "deep");
    assert_eq!(roots, golden.copied().collect());
    let path = |text| -> PathOctets { unhex(text).try_into().unwrap() };
    let mut proofs = 0;
    for (words, proof) in targets::golden("proof") {
        let got = tree(words[0]).proof(&path(words[1]));
        assert_eq!(hex(&got), proof, "{words:?}");
        proofs += 1;
    }
    let mut answers = 0;
    for (words, answer) in targets::golden("answer") {
        let got = match tree(words[0]).answer(&path(words[1])) {
            Answer::Present(record) => format!("present {}", hex(&record)),
            Answer::Revoked(_, epoch) => format!("revoked {epoch}"),
            Answer::Absent => "absent".into(),
        };
        assert_eq!(got, answer, "{words:?}");
        answers += 1;
    }
    assert!(proofs > 20 && answers == proofs, "{proofs}, {answers}");
    for kind in ["key-id", "body-hash", "record"] {
        for (words, want) in targets::golden(kind) {
            let input = targets::golden_octets(words[0]);
            let hash = match kind {
                "key-id" => model::key_id(&input),
                "body-hash" => model::body_hash(&input),
                _ => model::record_hash(&input),
            };
            assert_eq!(hex(&hash), want, "{kind}");
        }
    }
    let mut links = 0;
    for (words, want) in targets::golden("audit-part") {
        let salt = unhex(words[1]).try_into().unwrap();
        let octets = targets::golden_octets(words[2]);
        let hash = model::audit_part(words[0].parse().unwrap(), &salt, &octets);
        assert_eq!(hex(&hash), want, "{words:?}");
        links += 1;
    }
    for (words, want) in targets::golden("audit-link") {
        let [previous, what, who] = [2, 3, 4].map(|n| unhex(words[n]).try_into().unwrap());
        let (kind, number) = (words[0].parse().unwrap(), words[1].parse().unwrap());
        let hash = model::audit_link(kind, number, &previous, [&what, &who]);
        assert_eq!(hex(&hash), want, "{words:?}");
        links += 1;
    }
    assert_eq!(links, 5 + 3);
    // Each kind of key.
    for (_, octets) in targets::golden("path") {
        assert!(model::kind(&path(octets)).is_some(), "{octets}");
    }
}

/// The longest proof there can be is in the deepest tree.
#[test]
fn the_deepest_tree_has_the_longest_proof() {
    let deep = &FIXED[6].model;
    let longest = deep.items.iter().map(|item| match item {
        model::Item::Leaf(path, _) => deep.proof(path).len(),
        model::Item::Marker(..) => 0,
    });
    assert_eq!(longest.max(), Some(aspis_tree::proof::MAX_LEN));
}

/// The model takes no code from the library, nor from the crate that the
/// library hashes with.
#[test]
fn the_model_stands_alone() {
    let text = std::fs::read_to_string(common::root().join("fuzz/gate/src/tree_model.rs")).unwrap();
    let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
    for line in code {
        for name in ["aspis_", "crate::", "super::"] {
            assert!(!line.contains(name), "{line}");
        }
    }
}

/// The committed signatures are what the test keys make of the bodies.
/// `ASPIS_WRITE_TREE_ROOTS=1` writes them, for a change to
/// `tree_targets::bodies`.
#[test]
fn the_known_roots_are_the_test_keys() {
    let keys: Vec<CompositeSigningKey> = targets::TEST_KEYS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let (private, public) = l.split_once(' ').unwrap();
            let public = CompositeVerifyingKey::from_bytes(&unhex(public)).unwrap();
            CompositeSigningKey::from_bytes(&unhex(private), &public).unwrap()
        })
        .collect();
    // The tags' names are apart from "SPDX-", or the REUSE check reads them
    // here as this file's own.
    let mut text = format!(
        "# SPDX-{}: 2026 Nicole Roy\n\
         # SPDX-{}: MPL-2.0\n\
         #\n\
         # The signatures of tree_targets::bodies(), one a line, after the root's\n\
         # name. tests/tree.rs signs them again and compares, and writes this file\n\
         # with ASPIS_WRITE_TREE_ROOTS=1.\n",
        "FileCopyrightText", "License-Identifier",
    );
    for (n, (name, key, body)) in targets::bodies().into_iter().enumerate() {
        let randomness = [0x30 + n as u8; RANDOMNESS_LEN];
        let signature = keys[key]
            .sign(&body.octets(), aspis_tree::root::CONTEXT, &randomness)
            .unwrap();
        text += &format!("{name} {}\n", hex(&signature.to_bytes()));
    }
    if std::env::var_os("ASPIS_WRITE_TREE_ROOTS").is_some() {
        let path = common::root().join("fuzz/gate/src/tree_roots.txt");
        std::fs::write(path, &text).unwrap();
        return;
    }
    assert!(text == targets::SIGNATURES, "tree_roots.txt isn't current");
    // Two signatures of one body, and every signer that has a root.
    let named = |n: &str| KNOWN.iter().find(|k| k.name == n).unwrap();
    let (one, two) = (named("second"), named("second-again"));
    assert!(one.body == two.body && one.octets != two.octets);
    let keys: BTreeSet<usize> = KNOWN.iter().map(|k| k.key).collect();
    assert_eq!(keys, [0, 1].into());
}

/// Every line of `grammars/authorization-tree.vectors` is a seed, or is of
/// the rule for what is hashed, which no decoder reads.
#[test]
fn every_vector_is_a_seed() {
    let all: BTreeSet<String> = [targets::proof_seeds(), targets::root_seeds()]
        .into_iter()
        .flatten()
        .map(|(name, _)| name)
        .collect();
    let grammar = repo::GRAMMARS
        .iter()
        .find(|g| g.name == "authorization-tree")
        .unwrap();
    let mut without = BTreeSet::new();
    for v in seeds::vector_lines(grammar) {
        if !all.contains(&seeds::name(grammar, v.line)) {
            without.insert(v.rule);
        }
    }
    assert_eq!(without, ["tree-hash-input".to_string()].into());
}

/// Every history of three known roots, with and without a restart before
/// the last.
#[test]
fn followers_agree_on_every_short_history() {
    let n = KNOWN.len() as u8;
    let mut reached = BTreeSet::new();
    for a in 0..n {
        for b in 0..n {
            for c in 0..n {
                for restart in [0, 0x80] {
                    reached.extend(targets::root_kinds(&[2, a, b, c | restart]));
                }
            }
        }
    }
    let orders = [
        "first",
        "newer",
        "same",
        "resumed",
        "shown-other-realm",
        "shown-old-key",
        "shown-older",
        "shown-fork",
        "shown-after-fork",
    ];
    assert_eq!(reached, orders.into());
}

/// The records' seeds mean what their names say: only those that are cut,
/// or past a limit, can't be read.
#[test]
fn record_seeds_are_read() {
    const KINDS: [&str; 13] = [
        "realm",
        "object",
        "grant",
        "principal",
        "group",
        "template",
        "policy",
        "schema",
        "issuer-head",
        "certificate",
        "token-key",
        "realm-settings",
        "node-settings",
    ];
    common::on_big_stack(|| {
        let mut accepted = 0;
        for (name, input) in targets::record_seeds() {
            let kinds = targets::record_kinds(&input);
            let past = ["empty", "template-over"].contains(&&*name)
                || name.starts_with("realm-emergency-key-1217");
            let bad = name.ends_with("-cut") || past;
            if !name.starts_with("vectors-") {
                assert_eq!(kinds == ["malformed"], bad, "{name}: {kinds:?}");
            }
            let taken = kinds.iter().any(|k| KINDS.contains(k));
            if name.starts_with("golden-") {
                assert!(taken, "{name}: {kinds:?}");
            }
            accepted += usize::from(taken);
        }
        assert!(accepted > 40, "{accepted}");
    });
}

/// `RootError::Signing` shares a name in `ROOT_KINDS`, since nothing signs
/// here. The checks refuse it wherever it could come from.
#[test]
fn seeds_reach_every_part() {
    let seeds = targets::root_seeds();
    let kinds = |name: &str| {
        let (_, input) = seeds.iter().find(|(n, _)| n == name).unwrap();
        targets::root_kinds(input)
    };
    // What a root's signature is refused for: its form, then its value.
    for (name, want) in [
        ("signed-first-0", "verified"),
        ("signed-golden-2", "verified"),
        ("signed-first-1", "key"),
        ("signed-first-3", "key"),
        ("signed-other-realm-0", "realm"),
        ("changed-tree", "signature"),
        ("others-signature", "signature"),
        ("response-under", "signature"),
        ("response-low", "signature"),
        ("hint-count", "signature"),
    ] {
        assert_eq!(kinds(name), [want], "{name}");
    }
    // How the last root but one of a history is taken, and the one before.
    for (name, at, want) in [
        ("shown-fork-from-behind", 2, "shown-older"),
        ("shown-fork-from-behind", 3, "shown-fork"),
        ("shown-fork-from-behind", 5, "newer"),
        ("shown-late", 2, "shown-older"),
        ("shown-late", 4, "shown-fork"),
        ("shown-other-key", 1, "shown-fork"),
        ("shown-other-key-late", 1, "shown-fork"),
    ] {
        assert_eq!(kinds(name)[at], want, "{name}, {at}");
    }
    // A node's ID, and what a reserved object's markers may be.
    let named = |seeds: Vec<(String, Vec<u8>)>, name: &str| {
        let found = seeds.into_iter().find(|(n, _)| n == name);
        found.unwrap_or_else(|| panic!("no seed {name}")).1
    };
    common::on_big_stack(move || {
        for (name, want) in [
            ("node-as-person", "class"),
            ("node-as-service", "class"),
            ("node-as-external", "class"),
            ("node-as-later-kind", "principal"),
            ("node-other-authority", "genesis-key"),
            ("node-other-number", "genesis-key"),
            ("node-other-random", "genesis-key"),
        ] {
            let input = named(targets::record_seeds(), name);
            assert_eq!(targets::record_kinds(&input), [want], "{name}");
        }
        for (name, want) in [
            ("node-marker-reserved-1-25", "marker-unset"),
            ("node-marker-reserved-1-26", "marker-unset"),
            ("node-marker-reserved-1-26-254", "marker-set"),
            ("node-marker-reserved-1-29", "marker-set"),
        ] {
            let input = named(targets::proof_seeds(), name);
            let kinds = targets::proof_kinds(&input);
            assert!(kinds.contains(&want), "{name}: {kinds:?}");
        }
    });
    let known = KNOWN.iter().find(|k| k.name == "first").unwrap();
    let at = known.body.octets().len();
    let formed = |name: &str| {
        let (_, input) = seeds.iter().find(|(n, _)| n == name).unwrap();
        model::signature_form(&input[2 + at..])
    };
    for (name, want) in [
        ("signed-first-0", true),
        ("changed-challenge", true),
        ("changed-last", true),
        ("response-low", true),
        ("response-under", false),
        ("response-high", true),
        ("response-over", false),
        ("hint-count", false),
        ("hint-order", false),
        ("hint-places", false),
    ] {
        assert_eq!(formed(name), want, "{name}");
    }
}
