// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a new fragment gives that the one before it didn't, and what it may
//! not take away.

mod common;

use aspis_policy_load::{
    TEXT,
    growth::{Growth, Joined, Lost, actions},
    schema::{FRAGMENT_WORDS, Fault, scan},
    widened,
};
use common::{committed, fixtures};

/// A fragment of `org.example.a/1` with these actions, as the IDL compiler
/// writes them, and this below them.
fn fragment(actions: &[(&str, &[&str], &[&str])], below: &str) -> String {
    let mut text = "namespace aspis {\n".to_string();
    for (name, groups, kinds) in actions {
        let list = |names: &[&str], quote: &str| {
            let names = names.iter().map(|n| match quote {
                "" => n.to_string(),
                _ => format!("\"org.example.a/1/{n}\""),
            });
            names.collect::<Vec<_>>().join(", ")
        };
        text += &format!("  action \"org.example.a/1/{name}\"");
        if !groups.is_empty() {
            text += &format!(" in [{}]", list(groups, "\""));
        }
        if !kinds.is_empty() {
            text += &format!(
                " appliesTo {{ principal: [aspis::principal], resource: [{}], context: \
                 aspis::Context }}",
                list(kinds, "")
            );
        }
        text += ";\n";
    }
    format!("{text}}}\n{below}")
}

const THING: &str = "namespace org::example { entity thing = { \"size\": Long }; }";
const A: &str = "org::example::thing";
const B: &str = "org::example::other";

fn joined(all: &[(&str, &str)]) -> Vec<Joined> {
    let name = |n: &str| format!("org.example.a/1/{n}");
    let one = |(method, group): &(&str, &str)| Joined {
        method: name(method),
        group: name(group),
    };
    all.iter().map(one).collect()
}

/// `look` in `@read`, `put` in `@write`, `tick` in neither.
fn before() -> String {
    fragment(
        &[
            ("@read", &[], &[]),
            ("@write", &[], &[]),
            ("look", &["@read"], &[A]),
            ("put", &["@write"], &[A]),
            ("tick", &[], &[A]),
        ],
        THING,
    )
}

#[test]
fn a_method_that_joins_a_group_is_named() {
    let after = fragment(
        &[
            ("@read", &[], &[]),
            ("@write", &[], &[]),
            ("@new", &[], &[]),
            // In another group too, and so in one that is new.
            ("look", &["@read", "@write", "@new"], &[A]),
            ("put", &["@write"], &[A]),
            // One that was there, and joins.
            ("tick", &["@read"], &[A]),
            // New ones: in a group that was there, in a new one, in none.
            ("peek", &["@read"], &[A]),
            ("turn", &["@new"], &[A]),
            ("wave", &[], &[A]),
        ],
        THING,
    );
    assert_eq!(
        widened(&before(), &after),
        Ok(Growth {
            joined: joined(&[("look", "@write"), ("peek", "@read"), ("tick", "@read")]),
            only_types: false,
        })
    );
}

#[test]
fn nothing_may_be_taken_away() {
    let actions: [(&str, &[&str], &[&str]); 5] = [
        ("@read", &[], &[]),
        ("@write", &[], &[]),
        ("look", &["@read"], &[A]),
        ("put", &["@write"], &[A]),
        ("tick", &[], &[A]),
    ];
    assert_eq!(fragment(&actions, THING), before());
    let name = |n: &str| format!("org.example.a/1/{n}");
    // Each action in turn, but a group that a method is still in: Cedar's own
    // check of one fragment doesn't see that, and the join does.
    for left_out in 0..actions.len() {
        let mut fewer = actions.to_vec();
        let (gone, ..) = fewer.remove(left_out);
        for (_, groups, _) in &mut fewer {
            if groups.contains(&gone) {
                *groups = &[];
            }
        }
        assert_eq!(
            widened(&before(), &fragment(&fewer, THING)),
            Err(Lost::Action(name(gone)))
        );
    }
    // A method out of its group, into none and into another one.
    for groups in [&[][..], &["@write"]] {
        let mut moved = actions;
        moved[2].1 = groups;
        assert_eq!(
            widened(&before(), &fragment(&moved, THING)),
            Err(Lost::Group(joined(&[("look", "@read")]).remove(0)))
        );
    }
    // A method that applies to nothing any more, or to something else.
    for (kinds, lost) in [(&[][..], "aspis.principal"), (&[B], "org.example.thing")] {
        let mut other = actions;
        other[3].2 = kinds;
        let found = widened(&before(), &fragment(&other, THING));
        let Err(Lost::Type { method, kind }) = found else {
            panic!("{found:?}");
        };
        assert_eq!(method, name("put"));
        if !kinds.is_empty() {
            assert_eq!(kind, lost);
        }
    }
}

/// What an interface's fragment does when another interface declares a type.
#[test]
fn more_types_of_objects_are_no_new_minor() {
    let same = widened(&before(), &before()).unwrap();
    assert_eq!(
        same,
        Growth {
            joined: Vec::new(),
            only_types: true
        }
    );

    let with = |put: &[&str], tick: &[&str], below: &str| {
        let after = fragment(
            &[
                ("@read", &[], &[]),
                ("@write", &[], &[]),
                ("look", &["@read"], &[A]),
                ("put", &["@write"], put),
                ("tick", &[], tick),
            ],
            below,
        );
        let growth = widened(&before(), &after).unwrap();
        assert!(growth.joined.is_empty());
        growth.only_types
    };
    assert!(with(&[A, B], &[B, A], THING));
    // Anything else needs one: an attribute, a type, a name of a value.
    assert!(!with(&[A], &[A], &THING.replace("Long", "String")));
    assert!(!with(
        &[A],
        &[A],
        &THING.replace(" }; }", ", \"b\"?: Bool }; }")
    ));
    assert!(!with(
        &[A],
        &[A],
        &THING.replace("thing =", "thing in [org::example::other] =")
    ));
    assert!(!with(
        &[A],
        &[A],
        &format!("{THING}\nnamespace org::other {{ entity one; }}")
    ));
    let shade = |values: &str| {
        let shade = format!("@values(\"{values}\") \"size\": String");
        before().replace("\"size\": Long", &shade)
    };
    let grown = widened(&shade("1=red"), &shade("1=red,2=blue")).unwrap();
    assert!(!grown.only_types);
    assert!(
        widened(&shade("1=red"), &shade("1=red"))
            .unwrap()
            .only_types
    );
    // So does a method.
    let more = before().replace(
        "  action \"org.example.a/1/tick\"",
        "  action \"org.example.a/1/wave\";\n  action \"org.example.a/1/tick\"",
    );
    assert!(!widened(&before(), &more).unwrap().only_types);
    // And another sort of principal, or another context.
    let who = before().replacen(
        "principal: [aspis::principal]",
        "principal: [aspis::principal, aspis::group]",
        1,
    );
    assert!(!widened(&before(), &who).unwrap().only_types);
    let context = |of: &str| format!("namespace aspis {{ type Context = {{ a: {of} }}; }}");
    assert!(
        !widened(&context("Long"), &context("String"))
            .unwrap()
            .only_types
    );
}

/// One text over a limit, or with a form that nobody writes, is refused on
/// either side.
#[test]
fn both_texts_have_the_limits() {
    let good = before();
    let long = "x".repeat(TEXT + 1);
    let many = format!(
        "namespace a {{ {} }}",
        "entity b; ".repeat(FRAGMENT_WORDS / 3)
    );
    let odd = "namespace aspis { action \"a/1/b\" in [\"c/1/@d\"]; }";
    for (bad, is_it) in [
        (
            &*long,
            (|f| matches!(f, Fault::TooLong(_))) as fn(&Fault) -> bool,
        ),
        (&many, |f| matches!(f, Fault::TooManyWords(_))),
        ("entity", |f| matches!(f, Fault::Unreadable(_))),
        (odd, |f| matches!(f, Fault::Form(..))),
    ] {
        match (widened(bad, &good), widened(&good, bad)) {
            (Err(Lost::Before(one)), Err(Lost::After(other))) => {
                assert!(is_it(&one) && is_it(&other), "{one}, {other}");
            }
            other => panic!("{other:?}"),
        }
    }
}

/// **Every committed fragment is short enough for a PDP to load it.** The
/// compiler can write longer ones, and a realm with one would have no schema.
#[test]
fn every_committed_fragment_is_within_the_limit() {
    let mut most = 0;
    for text in committed().iter().chain(&fixtures()) {
        let words = scan(text).unwrap().words;
        let first = text.lines().find(|l| l.contains("aspis")).unwrap();
        assert!(
            text.len() <= TEXT && words < FRAGMENT_WORDS,
            "{first}: {words} words"
        );
        most = most.max(words);
        assert!(widened(text, text).unwrap().only_types, "{first}");
    }
    assert!(most > 100);
}

/// What the policy service tells an interface's fragment by. One alone has an
/// action of another interface: the decision point's has `discover`.
#[test]
fn a_fragment_says_whose_actions_it_has() {
    let text = before();
    let names = ["@read", "@write", "look", "put", "tick"];
    let all: Vec<_> = names
        .iter()
        .map(|n| format!("org.example.a/1/{n}"))
        .collect();
    assert_eq!(actions(&text), Ok(all));
    assert_eq!(actions(THING), Ok(Vec::new()));
    assert!(matches!(actions("namespace"), Err(Fault::Unreadable(_))));
    let mut strangers = Vec::new();
    for text in committed() {
        let names = actions(&text).unwrap();
        // The interface of a fragment, by its first line.
        let line = text
            .lines()
            .find(|l| l.contains("the Cedar schema fragment"));
        let (version, _) = line.unwrap()[3..].split_once(": ").unwrap();
        let own = format!("{}/", version.rsplit_once('.').unwrap().0);
        strangers.extend(names.into_iter().filter(|n| !n.starts_with(&own)));
    }
    assert_eq!(strangers, ["aspis.catalog/1/discover"]);
}
