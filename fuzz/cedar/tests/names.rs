// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The names of ADR 0063 against Cedar's own parsers
//! (docs/design/call-language.md, "Differential tests"): every type name
//! that `idl_rt::names` takes is a Cedar entity type once each `.` is
//! `::`, and every action string is a Cedar entity ID that needs no escape.
//! `crates/idl-rt/tests/names.rs` checks the same against a recognizer
//! written by hand.

mod common;

use std::{collections::BTreeSet, str::FromStr};

use cedar_policy::{EntityId, EntityTypeName, EntityUid, Schema, SchemaFragment};
use common::{Rng, action, type_name};
use fuzz_cedar::texts;
use fuzz_gate::idl_repo;
use idl::{Checked, Limits, parse::BUILTIN_TYPES};
use idl_rt::names::{
    CEDAR_RESERVED, MAX_ACTION_REF, RUST_RESERVED, is_label, is_member_name, is_name,
    parse_action_ref,
};

/// Words that mean something to Cedar's policies or schemas, to Rust, or
/// nearly do.
const WORDS: &[&str] = &[
    "action",
    "aspis",
    "attributes",
    "bool",
    "boolean",
    "cedar",
    "context",
    "crate",
    "datetime",
    "decimal",
    "duration",
    "else",
    "entity",
    "enum",
    "extension",
    "external",
    "false",
    "forbid",
    "group",
    "has",
    "if",
    "in",
    "ipaddr",
    "is",
    "like",
    "long",
    "namespace",
    "permit",
    "principal",
    "record",
    "resource",
    "self",
    "set",
    "string",
    "super",
    "tags",
    "then",
    "true",
    "type",
    "unknown",
    "unless",
    "when",
    "in_",
    "_in",
    "_7",
    "__cedar",
    "__cedar_x",
    "cedar__x",
    "applies_to",
    "a",
    "x9_",
];

fn text(rng: &mut Rng, first: &[u8], rest: &[u8], max: usize) -> String {
    let len = rng.below(max);
    let mut s = String::from(first[rng.below(first.len())] as char);
    s.extend((0..len).map(|_| rest[rng.below(rest.len())] as char));
    s
}

/// A label: a word above, or letters. Most are valid.
fn label(rng: &mut Rng) -> String {
    match rng.below(8) {
        0 | 1 => rng.pick(WORDS).to_string(),
        2 => format!("_{}", text(rng, b"az09", b"az09_", 12)),
        3 => "q".repeat(1 + rng.below(64)),
        _ => text(rng, b"abinxyz", b"abinxyz019_", 14),
    }
}

/// A member name, for a method or a group. Most are valid.
fn member(rng: &mut Rng) -> String {
    match rng.below(4) {
        0 => rng.pick(WORDS).to_string(),
        _ => text(rng, b"abinxyz", b"abinxyz019_", 14),
    }
}

/// Changes one or two characters, into what a parser is most likely to
/// take by mistake.
fn mutate(rng: &mut Rng, s: &str) -> String {
    const INTO: [char; 22] = [
        '.', ':', '_', '-', '/', '@', '*', '!', '"', '\\', '\'', ' ', '\n', '\0', '\t', 'A', 'Z',
        '0', '\u{e9}', '\u{430}', '\u{200b}', '\u{ff0e}',
    ];
    let mut c: Vec<char> = s.chars().collect();
    for _ in 0..1 + rng.below(2) {
        let with = INTO[rng.below(INTO.len())];
        let at = rng.below(c.len() + 1);
        match rng.below(3) {
            0 => c.insert(at, with),
            1 if at < c.len() => c[at] = with,
            _ if at < c.len() && c.len() > 1 => {
                c.remove(at);
            }
            _ => c.push(with),
        }
    }
    c.into_iter().collect()
}

/// 20,000 names, a third of them changed by a character or two.
#[test]
fn every_name_is_a_cedar_type_and_every_action_a_cedar_id() {
    let mut rng = Rng(0x6331_3a6e);
    let (mut names, mut refused, mut changed, mut actions) = (0, 0, 0, 0);
    for n in 0..20_000 {
        let labels: Vec<String> = (0..1 + rng.below(4)).map(|_| label(&mut rng)).collect();
        let mut name = labels.join(".");
        let mutated = n % 3 == 0;
        if mutated {
            name = mutate(&mut rng, &name);
        }
        let path = name.replace('.', "::");
        let cedar = EntityTypeName::from_str(&path);
        if !is_name(name.as_bytes()) {
            refused += 1;
            continue;
        }
        names += 1;
        changed += u32::from(mutated);
        // Cedar reads the path back as it was written, label by label.
        let cedar = cedar.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(cedar.to_string(), path);
        let (space, last) = name.rsplit_once('.').unwrap();
        assert_eq!(cedar.basename(), last, "{name}");
        assert!(cedar.namespace_components().eq(space.split('.')), "{name}");

        let major = [0, 1, 9, 10, 65_535][rng.below(5)];
        let member = member(&mut rng);
        for mut a in [
            format!("{name}/{major}/{member}"),
            format!("{name}/{major}/@{member}"),
            format!("{name}/{major}/*"),
        ] {
            if mutated {
                a = mutate(&mut rng, &a);
            }
            if parse_action_ref(a.as_bytes()).is_err() {
                continue;
            }
            actions += 1;
            as_cedar_id(&a);
        }
    }
    // Each kind is well covered, whatever the generator becomes.
    eprintln!("{names} names, {changed} of them changed, {refused} refused, {actions} actions");
    assert!(names > 8_000, "{names}");
    assert!(changed > 500, "{changed}");
    assert!(refused > 4_000, "{refused}");
    assert!(actions > 15_000, "{actions}");

    // The longest of each.
    let long = [&"a".repeat(63)[..]; 4].join(".");
    assert_eq!((long.len(), is_name(long.as_bytes())), (255, true));
    assert_eq!(type_name(&long).to_string(), long.replace('.', "::"));
    let longest = format!("{long}/65535/@{}", "b".repeat(63));
    assert_eq!(longest.len(), MAX_ACTION_REF);
    as_cedar_id(&longest);
}

/// An action string stands between quotes in a policy as it is, and is the
/// same string once Cedar has read it.
#[track_caller]
fn as_cedar_id(a: &str) {
    let id = EntityId::new(a);
    assert_eq!(id.escaped(), a, "{a} needs an escape");
    let built = EntityUid::from_type_name_and_id(type_name("aspis.Action"), id);
    let written = format!("aspis::Action::\"{a}\"");
    assert_eq!(built.to_string(), written);
    let read = action(a);
    assert_eq!(read, built);
    assert_eq!(read.id().unescaped(), a);
}

/// Our list of Cedar's reserved words is Cedar's: it refuses each of them
/// as a label, and none of the other words we take. The words we refuse
/// for Rust's sake mean nothing to it.
#[test]
fn the_reserved_words_are_cedars() {
    let takes = |w: &str| EntityTypeName::from_str(&format!("org::{w}::x")).is_ok();
    for w in CEDAR_RESERVED {
        assert!(!takes(w) && !is_label(w.as_bytes()), "{w}");
    }
    for w in RUST_RESERVED {
        assert!(takes(w) && !is_label(w.as_bytes()), "{w}");
    }
    let mut taken = 0;
    for w in WORDS {
        if is_label(w.as_bytes()) {
            assert!(takes(w), "{w}");
            taken += 1;
        } else {
            // Nothing is refused by chance: for Cedar, for Rust, or for
            // its own `__cedar`.
            assert!(
                CEDAR_RESERVED.contains(w) || RUST_RESERVED.contains(w) || w.starts_with("__"),
                "{w}"
            );
        }
    }
    assert!(taken > 30, "{taken}");
}

/// Checks an interface with these object types, each with an attribute, a
/// method and a group of the type's own last label.
fn interface(types: &[String]) -> Checked {
    let last = |t: &'_ String| t.rsplit_once('.').unwrap().1.to_string();
    let groups: Vec<String> = types.iter().map(last).collect();
    let mut body = String::new();
    for (n, t) in types.iter().enumerate() {
        let (w, n) = (last(t), n + 1);
        body += &format!(
            "[type({t}), parents({t}), implements(org.example.words/1)]
             object {w} {{ {w}: u8, [entity({t})] of: id }}
             [group({w})] @{n} {w}();\n"
        );
    }
    let src = format!(
        "edition 2026;
         [id(org.example.words), object_id(reserved(1)), version(1.0), groups({})]
         interface words {{ {body} }}",
        groups.join(", ")
    );
    idl::check(src.as_bytes(), &mut idl_repo::resolve, &Limits::default())
        .unwrap_or_else(|d| panic!("{src}\n{d:#?}"))
}

/// Names go through Cedar's schema parser too, whose words are not the
/// policy parser's. Every word that the IDL takes for a declared type is a
/// type, a namespace, an attribute, a method and a group of a schema that
/// joins.
#[test]
fn every_name_stands_in_a_schema() {
    // Cedar warns about a type that has the name of one of its extensions'.
    const WARNS: [&str; 4] = ["datetime", "decimal", "duration", "ipaddr"];
    let mut rng = Rng(0x6331_3a73);
    // In small sets, since every method lists every type.
    let words: Vec<String> = WORDS.iter().map(|w| w.to_string()).collect();
    let mut sets: Vec<Vec<String>> = words.chunks(20).map(<[String]>::to_vec).collect();
    for _ in 0..40 {
        sets.push(
            (0..20)
                .map(|_| text(&mut rng, b"abinxyz", b"abinxyz019_", 14))
                .collect(),
        );
    }
    let mut count = 0;
    for set in sets {
        // One interface's members have distinct names.
        let names: BTreeSet<String> = set
            .into_iter()
            .filter(|w| is_member_name(w.as_bytes()) && !BUILTIN_TYPES.contains(&w.as_str()))
            .filter(|w| w != "of" && w != "words")
            .collect();
        let types: Vec<String> = names
            .iter()
            // The word is a namespace of its own type, or a random name is.
            .map(|w| match rng.below(2) {
                0 => format!("org.{w}.{w}"),
                _ => loop {
                    let space = format!("{}.{}", label(&mut rng), label(&mut rng));
                    let t = format!("{space}.{w}");
                    if is_name(t.as_bytes()) && !t.starts_with("aspis.") {
                        break t;
                    }
                },
            })
            .collect();
        count += types.len();
        let checked = interface(&types);
        let mut fragments = Vec::new();
        for t in texts(&[&checked]) {
            let (f, warnings) = SchemaFragment::from_cedarschema_str(&t.text)
                .unwrap_or_else(|e| panic!("{}: {e:?}\n{}", t.of, t.text));
            for w in warnings.map(|w| w.to_string()) {
                assert!(WARNS.iter().any(|n| w.contains(n)), "{w}\n{}", t.text);
            }
            fragments.push(f);
        }
        let schema = Schema::from_schema_fragments(fragments).unwrap_or_else(|e| panic!("{e}"));
        let got: BTreeSet<String> = schema.entity_types().map(|t| t.to_string()).collect();
        let mut want: BTreeSet<String> = types.iter().map(|t| t.replace('.', "::")).collect();
        for w in &names {
            for a in [
                format!("org.example.words/1/{w}"),
                format!("org.example.words/1/@{w}"),
            ] {
                assert!(schema.resources_for_action(&action(&a)).is_some(), "{a}");
            }
            let of = schema.resources_for_action(&action(&format!("org.example.words/1/{w}")));
            let of: BTreeSet<String> = of.unwrap().map(|t| t.to_string()).collect();
            assert_eq!(of, want);
        }
        want.extend(["aspis::principal".to_string(), "aspis::group".to_string()]);
        assert_eq!(got, want);
    }
    assert!(count > 400, "{count}");
}
