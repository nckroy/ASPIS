// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The largest sets of schema fragments, one for each limit and for each sort
//! of declaration, and the policies that take longest to validate (C32).

use std::fmt::Write as _;

use super::{INSIDE, most, words as fill_words};
use crate::{
    DEPTH, Kind, TEXT,
    schema::{ALL_FRAGMENT_WORDS, ALL_FRAGMENTS, CHECKS, FRAGMENT_WORDS, MEMBERSHIPS, scan},
};

/// Octets of heap that nothing may pass: while all fragments are joined, what
/// stays of them, and one policy's strict validation.
pub const JOIN: usize = 9_000_000;
pub const JOINED: usize = 5_000_000;
pub const VALIDATION: usize = super::LOAD;

/// What every realm's schema has: principals, groups and the context.
pub const BASE: &str = r#"namespace aspis {
  type Context = {
    "token"?: { "iss": String, "scopes": Set<String>, "exp": Long, "acr"?: String, "auth_time"?: Long },
    "channel": String, "node"?: aspis::principal, "action_scopes": Set<String>
  };
  entity principal in [aspis::group] = { "kind": String };
  entity group in [aspis::group];
}"#;

/// The base, `first`, and then as many of `item` as all limits let there be,
/// each made from its number, in fragments of the namespace `space`.
fn filled(space: &str, first: &[String], item: impl Fn(usize) -> String) -> Vec<String> {
    let mut all = vec![BASE.to_string()];
    all.extend(first.iter().cloned());
    let words = |text: &str| scan(text).expect("within the limits of one").words;
    let mut octets_left = ALL_FRAGMENTS - all.iter().map(String::len).sum::<usize>();
    let mut words_left = ALL_FRAGMENT_WORDS - all.iter().map(|t| words(t)).sum::<usize>();
    let (open, close) = (format!("namespace {space} {{"), "}");
    let around = open.len() + close.len();
    let mut n = 0;
    loop {
        let (mut text, room) = (open.clone(), octets_left.min(TEXT));
        words_left = words_left.saturating_sub(4);
        let (start, mut here) = (n, 4);
        loop {
            let next = item(n);
            let more = words(&next);
            here += more;
            let full = text.len() + next.len() + close.len() > room;
            if full || more > words_left || here > FRAGMENT_WORDS {
                break;
            }
            words_left -= more;
            text += &next;
            n += 1;
        }
        if n == start || room <= around {
            return all;
        }
        text += close;
        octets_left -= text.len();
        all.push(text);
    }
}

/// As many attributes as fit, 64 in each type.
fn attributes(name: &str, kind: &str) -> Vec<String> {
    let fields: String = (0..64).map(|n| format!("{name}{n}: {kind},")).collect();
    filled("a", &[], |n| format!("entity b{n} = {{{fields}}};"))
}

/// Types that are in one another, and actions in groups, to the limit.
fn memberships() -> Vec<String> {
    let long = (0..)
        .find(|n| n * (n + 1) / 2 + 2 > MEMBERSHIPS)
        .expect("one");
    let chain: String = (1..long).fold("entity b0;".into(), |mut all, n| {
        let _ = write!(all, "entity b{n} in [a::b{}];", n - 1);
        all
    });
    vec![BASE.into(), format!("namespace a {{ {chain} }}")]
}

/// Types of which each may be in every other one.
fn circle() -> Vec<String> {
    let n = (1..)
        .find(|n| (n + 1) * (n + 1) + 2 > MEMBERSHIPS)
        .expect("one");
    let kinds: String = (0..n)
        .map(|m| format!("entity b{m} in [a::b{}];", (m + 1) % n))
        .collect();
    vec![BASE.into(), format!("namespace a {{ {kinds} }}")]
}

/// Actions for `types` types, each of which may be in `above` others, as many
/// as the limits let there be. Each type has one large struct.
fn checks(types: usize, above: usize) -> Vec<String> {
    let list: Vec<_> = (0..types).map(|n| format!("a::b{n}")).collect();
    let applies = format!(
        "in [\"@g\"] appliesTo {{principal: [aspis::principal], resource: [{}], context: aspis::Context}};",
        list.join(",")
    );
    let field = |n: usize| format!("f{n}: {{a: Long, b: Set<String>, c: {{d: String}}}},");
    let fields: String = (0..64).map(field).collect();
    let mut kinds = String::from("namespace a {entity c0;");
    for n in 1..above {
        let _ = write!(kinds, "entity c{n} in [a::c{}];", n - 1);
    }
    let within = match above {
        0 => String::new(),
        n => format!("in [a::c{}]", n - 1),
    };
    for kind in 0..types {
        let of = if kind == 0 { &*fields } else { "" };
        let _ = write!(
            kinds,
            "entity b{kind} {within} = {{s: {{{of}}}, o: aspis::principal}};"
        );
    }
    let most = CHECKS / (types * 2 * (1 + above));
    filled("aspis", &[kinds + "}"], |n| match n {
        0 => "action \"@g\";".into(),
        n if n <= most => format!("action \"{n}\" {applies}"),
        // Nothing that applies to anything.
        n => format!("action \"{n}\";"),
    })
}

/// Each set of fragments, by what it is made to have most of.
pub fn sets() -> Vec<(&'static str, Vec<String>)> {
    let nested = |inner: &str, times: usize| {
        let (before, behind) = ("Set<{a: ".repeat(times), "}>".repeat(times));
        format!("{before}{inner}{behind}")
    };
    let long = "x".repeat(50);
    // Short names, each of its own: most of them for their octets.
    let letter = |n: u32| char::from_digit(10 + n % 26, 36).expect("a letter");
    let name = |n: u32| [n / 676, n / 26, n].map(letter);
    let values: String = (0..4_000)
        .map(|n| format!("{n}={},", String::from_iter(name(n))))
        .collect();
    let values = values.trim_end_matches(',');
    vec![
        ("types", filled("a", &[], |n| format!("entity b{n};"))),
        ("attributes", attributes("a", "Long")),
        ("attributes that are sets", attributes("a", "Set<Long>")),
        ("attributes with long names", attributes(&long, "String")),
        (
            "one attribute in each type",
            filled("a", &[], |n| format!("entity b{n} = {{a: Long}};")),
        ),
        (
            "structs inside structs",
            attributes("a", &nested("Long", 4)),
        ),
        ("principals", attributes("a", "aspis::principal")),
        (
            "names of values",
            filled("a", &[], |n| {
                format!("entity b{n} = {{@values(\"{values}\") a: String}};")
            }),
        ),
        (
            "actions",
            filled("aspis", &[], |n| format!("action \"{n}\";")),
        ),
        (
            "actions in a group",
            filled("aspis", &[], |n| {
                if n == 0 {
                    "action \"@g\";".into()
                } else {
                    format!("action \"{n}\" in [\"@g\"];")
                }
            }),
        ),
        ("types in one another", memberships()),
        ("types in a circle", circle()),
        ("checks, by actions", checks(1, 15)),
        ("checks, by types", checks(128, 0)),
    ]
}

/// The fragments that a policy's validation takes longest with.
pub fn to_validate() -> Vec<String> {
    checks(1, 15)
}

/// Policies that are valid with [`to_validate`], each as large as one may be.
pub fn valid() -> Vec<(&'static str, Kind, String)> {
    let members = [
        ("numbers", "1<1"),
        ("attributes", "context.channel==\"a\""),
        (
            "whether there is one",
            "(context has token&&context.token has acr)",
        ),
        ("large structs", "resource.s==resource.s"),
        (
            "either of two structs",
            "(if 1<1 then resource.s else resource.s).f0.a<1",
        ),
        ("principals", "resource.o==principal"),
        ("groups", "principal in aspis::group::\"a\""),
        (
            "scopes",
            "context.action_scopes.containsAny(context.action_scopes)",
        ),
        ("actions", "action in [aspis::Action::\"@g\"]"),
    ];
    let mut all = Vec::new();
    for (name, member) in members {
        for (kind, head) in [
            (Kind::Policy, INSIDE),
            (
                Kind::Template,
                "permit(principal in ?principal, action, resource in ?resource) when { ",
            ),
        ] {
            let text = most(kind, |n| {
                let members = vec![member; n].join(",");
                format!("{head}[{members}].contains(true) }};")
            });
            all.push((name, kind, text));
        }
    }
    all
}

/// Policies that aren't valid: the first error ends it.
pub fn invalid() -> Vec<(&'static str, String)> {
    let list = |member: &str| {
        most(Kind::Policy, |n| {
            format!("{INSIDE}[{}] }};", vec![member; n].join(","))
        })
    };
    let long = |n: usize| "x".repeat(n);
    vec![
        ("no truth value", list("1")),
        ("an unknown attribute in each member", list("resource.x==1")),
        ("nothing that fits", list("1+true")),
        (
            "two long names",
            format!("{INSIDE}{{{}: 1}}.{} == 1 }};", long(24_000), long(24_001)),
        ),
        (
            "a long action",
            format!(
                "permit(principal, action == aspis::Action::\"{}\", resource);",
                long(48_000)
            ),
        ),
        ("open brackets", fill_words(INSIDE, "(")),
    ]
}

/// A grant's template with these conditions.
pub fn template(conditions: &str) -> String {
    format!(
        "permit(principal in ?principal, action in [aspis::Action::\"@g\"], resource in ?resource) {conditions};"
    )
}

/// Two templates of which the first doesn't narrow the second, and that is
/// known only at the end. Cedar joins conditions with "and", each inside the
/// next, so there are fewer of them than levels.
pub fn compared() -> Vec<(&'static str, String, String)> {
    let clauses = |n: usize, last: &str| {
        let list = |last: &str| format!("when {{[{}{last}]==1}}", "1<1,".repeat((200 - 2 * n) / n));
        template(&(list(last) + &list("1").repeat(n - 1)))
    };
    let deep = |last: &str| {
        let n = DEPTH - 6;
        let list = "1<1,".repeat(200);
        let (before, behind) = ("[".repeat(n), "]".repeat(n));
        template(&format!("when {{{before}[{list}{last}]{behind}==1}}"))
    };
    let ands = |last: &str| {
        // As many parts, all by "and", in groups within groups.
        let by_eight = |one: &str| format!("({})", [one; 8].join("&&"));
        let all = vec![by_eight(&by_eight("1<1")); 2].join("&&");
        template(&format!("when {{{all}&&{last}}}"))
    };
    vec![
        ("one long condition", clauses(1, "3"), clauses(1, "2")),
        ("many conditions", clauses(25, "3"), clauses(25, "2")),
        ("one deep condition", deep("3"), deep("2")),
        ("many parts by and", ands("1<3"), ands("1<2")),
    ]
}
