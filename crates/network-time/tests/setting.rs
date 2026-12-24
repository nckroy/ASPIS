// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The setting's parser against `grammars/time-settings.abnf` (ADR 0013, rule
//! 6): it agrees with every vector, and with the grammar on changed ones. The
//! setting can be given as a kernel argument.

use std::{fs, path::PathBuf};

use abnf::{Context, Grammar, LoadOptions, vectors};
use aspis_network_time::Asked;

fn read(file: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../grammars");
    fs::read(dir.join(file)).unwrap()
}

fn load(name: &str) -> Grammar {
    let mut resolve = |n: &str| Some(read(&format!("{n}.abnf")));
    let text = read(&format!("{name}.abnf"));
    Grammar::load(name, &text, &mut resolve, &LoadOptions::default()).unwrap()
}

/// Whether the program takes a variable of its environment.
fn taken(variable: &[u8]) -> bool {
    let value = variable.strip_prefix(b"servers=");
    match value.and_then(Asked::parse) {
        Some(Asked::Nobody) => true,
        None => false,
        other => panic!("{other:?}: no value asks for the list"),
    }
}

#[test]
fn the_parser_agrees_with_the_vectors() {
    let grammar = load("time-settings");
    let text = read("time-settings.vectors");
    let file = vectors::parse(&text).unwrap();
    let report = vectors::check(&grammar, &file);
    assert_eq!(report.disagree, 0, "the grammar disagrees with its vectors");
    for v in &file.vectors {
        assert_eq!(v.rule, "time-setting");
        assert_eq!(
            taken(&v.octets),
            v.tag == vectors::Tag::Ok,
            "line {}",
            v.line
        );
    }
    assert!(file.vectors.len() >= 20);
}

/// The one text with an octet changed, put in or taken out.
#[test]
fn the_grammar_agrees_on_near_misses() {
    let grammar = load("time-settings");
    let rule = grammar.rule("time-setting").unwrap();
    let whole = b"servers=none";
    let mut agreed = [0; 2];
    for at in 0..=whole.len() {
        for octet in 0..=255 {
            for (cut, put) in [(1, true), (0, true), (1, false)] {
                if at + cut > whole.len() || (!put && octet > 0) {
                    continue;
                }
                let mut t = whole.to_vec();
                t.splice(at..at + cut, put.then_some(octet));
                let theirs = grammar.matches_constrained(rule, &t, &Context::default());
                assert_eq!(
                    taken(&t),
                    theirs.unwrap(),
                    "{:?}",
                    String::from_utf8_lossy(&t)
                );
                agreed[usize::from(taken(&t))] += 1;
            }
        }
    }
    // Each octet can be changed to itself.
    assert_eq!(agreed[1], whole.len());
    assert!(agreed[0] > 6_000, "{agreed:?}");
}

/// An operator gives it as `root.network-time.servers=none` (ADR 0073, rule
/// 10), and the kernel's parser gives the same value back.
#[test]
fn it_is_a_kernel_argument() {
    let line = b"quiet root.network-time.servers=none";
    let grammar = load("kernel-args");
    let rule = grammar.rule("kernel-args").unwrap();
    let good = grammar.matches_constrained(rule, line, &Context::default());
    assert!(good.unwrap());
    let arg = kargs::parse(line).nth(1).unwrap().unwrap();
    assert_eq!(arg.key, "root.network-time.servers");
    let value = arg.value.expect("a value").raw();
    assert_eq!(Asked::parse(value.as_bytes()), Some(Asked::Nobody));
}
