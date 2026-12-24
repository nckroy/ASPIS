// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worst inputs that are known (C26a), for tests: `tests/worst.rs`
//! measures them on a host, the policy decision point's test build on QEMU,
//! and the fuzz target `policy-text` begins with some of them. They were
//! searched for. Nothing proves that there are none worse.
//!
//! The feature `worst` has this module. No product build turns it on.

use std::fmt::Write as _;

use crate::{
    ALL_LISTED, ALL_PATTERNS, ALL_WORDS, LISTED, PATTERNS, REQUEST, STRING, TEXT, VALUES, WORDS,
    count, shape,
};

/// Octets of heap that nothing may pass, worked out from Cedar's types: one
/// load, all that a full set keeps, what the word finder keeps for good, all
/// three, and one request. The policy decision point's heap has 24 MiB.
pub const LOAD: usize = 11_100_000;
pub const KEPT: usize = 10_500_000;
pub const FINDER: usize = 2_100_000;
pub const TOGETHER: usize = 23_700_000;
pub const REQUEST_HEAP: usize = 6_200_000;

pub const INSIDE: &str = "permit(principal, action, resource) when { ";

/// `start` and as many of `more` as there may be words and signs.
pub fn words(start: &str, more: &str) -> String {
    let n = (WORDS - count(start.as_bytes())) / count(more.as_bytes());
    let text = start.to_string() + &more.repeat(n);
    assert!(text.len() <= TEXT && count(text.as_bytes()) > WORDS - 8);
    text
}

/// `start` and `more` up to `octets`.
pub fn fill(start: &str, more: &str, octets: usize) -> String {
    start.to_string() + &more.repeat((octets - start.len()) / more.len())
}

/// A whole policy: `first`, and `more` as often as fits into `most` words.
pub fn closed(first: &str, more: &str, most: usize) -> String {
    let (start, end) = (format!("{INSIDE}{first}"), " };");
    let used = count(start.as_bytes()) + count(end.as_bytes());
    let n = (most - used) / count(more.as_bytes());
    start + &more.repeat(n) + end
}

pub fn chain(operands: usize) -> String {
    format!("{INSIDE}{} }};", vec!["true"; operands].join("||"))
}

/// Whether a list holds a number, with a long list. It stands for itself: a
/// condition that isn't a truth value is an error only when it is evaluated.
pub fn flat(most: usize) -> String {
    let text = closed("[1", ",1", most - 1);
    text.replace(" };", "] };")
}

pub fn records(most: usize) -> String {
    let text = closed("[{a:1}", ",{a:1}", most - 1);
    text.replace(" };", "] };")
}

/// What an expression can be inside of: what comes before it and behind it, and
/// the innermost one. For the stack: Cedar goes down one level for each.
pub const NESTS: &[(&str, &str, &str)] = &[
    ("(", "true", ")"),
    ("!(", "true", ")"),
    ("-(", "1", ")"),
    ("1+(", "1", ")"),
    ("true&&(", "true", ")"),
    ("1==(", "1", ")"),
    ("[", "1", "]"),
    ("[", "1", "].contains(1)"),
    ("{a:", "true", "}"),
    ("{a:", "true", "}.a"),
    ("if true then ", "true", " else true"),
    ("if ", "true", " then true else false"),
    ("{a:[", "true", "]}"),
    ("(", "context", ").a"),
    ("(", "context", " has a)"),
    ("(", "\"a\"", " like \"a\")"),
];

/// The expression inside `times` of one of [`NESTS`].
pub fn nested((before, inner, behind): (&str, &str, &str), times: usize) -> String {
    let (before, behind) = (before.repeat(times), behind.repeat(times));
    format!("{INSIDE}{before}{inner}{behind} }};")
}

/// The same as often as the words let it.
pub fn nested_most(nest: (&str, &str, &str)) -> String {
    let words = |times| count(nested(nest, times).as_bytes());
    nested(nest, (WORDS - words(0)) / (words(1) - words(0)))
}

/// Short clauses, each a node of its own: `!` and a comparison.
pub fn comparisons() -> String {
    let text = closed("[1<1", ",1<1", WORDS - 1);
    text.replace(" };", "] };")
}

/// Objects inside one another, as deep as a list in a request can hold them.
/// Each is a map of its own in all of Cedar's forms, so they cost most.
pub const NESTED: &str = r#"{"":{"":{"":{"":{"":{"":{}}}}}}}"#;

/// The same with names too long for a `SmolStr` to hold them itself. There is
/// room for them within a request's octets.
pub fn long_names() -> String {
    NESTED.replace(r#""":"#, &format!("\"{}\":", "a".repeat(24)))
}

/// What a list in a request is filled with, again and again.
pub const SHAPES: &[&str] = &[
    "1",
    "\"\"",
    "\"aaaaaaaaaaaaaaaaaaaaaaaa\"",
    "[]",
    "{}",
    "[1]",
    r#"{"":1}"#,
    r#"{"":{}}"#,
    r#"{"":[]}"#,
    r#"{"":[1]}"#,
    r#"{"":"aaaaaaaaaaaaaaaaaaaaaaaa"}"#,
    r#"{"":{"":1}}"#,
    r#"{"":{"":{"":{}}}}"#,
    NESTED,
    r#"{"":[{"":[{"":[{}]}]}]}"#,
    "[[[[[[[]]]]]]]",
    r#"{"a":{},"b":{}}"#,
    r#"{"a":{"a":{},"b":{},"c":{}},"b":{"a":{},"b":{},"c":{}},"c":{"a":{},"b":{},"c":{}}}"#,
    // Cedar's own forms of an entity's name.
    r#"{"__entity":{"type":"A::B::C::D::E::F::G","id":"b"}}"#,
    r#"{"type":"A","id":"b"}"#,
];

/// An object with one list of `part`, as many as fit into the limits.
pub fn filled(part: &str) -> String {
    let one = shape(part);
    let n = ((VALUES - 2) / one.values).min((REQUEST - 7) / (part.len() + 1));
    format!("{{\"a\":[{}]}}", vec![part; n].join(","))
}

/// Policies and a request's context whose decision takes long.
pub struct Slow {
    pub name: String,
    pub policies: Vec<String>,
    pub context: String,
}

/// All the patterns that fit, over the longest string: a few as long as they
/// can be, where each place of the text begins like the pattern and differs at
/// its end, and many short ones.
pub fn patterns() -> Vec<Slow> {
    let long = "a".repeat(STRING);
    let context = format!(r#"{{"s":"{long}"}}"#);
    let pattern = format!("*{}c", "a".repeat(PATTERNS - 2));
    let one = |text: &str| {
        let policy = format!("{INSIDE}{text} like \"{pattern}\" }};");
        vec![policy; ALL_PATTERNS / PATTERNS]
    };
    let many = |stars: usize| {
        let more = format!("context.s like \"{}c\"", "*".repeat(stars));
        vec![either("false", &more); ALL_WORDS / WORDS]
    };
    [
        ("over a string of the request", one("context.s")),
        ("over a string of the policy", one(&format!("\"{long}\""))),
        ("short ones", many(1)),
        ("stars alone, but for the end", many(6)),
    ]
    .into_iter()
    .map(|(name, policies)| Slow {
        name: name.into(),
        policies,
        context: context.clone(),
    })
    .collect()
}

/// An object with as many members `part` as fit, each with a name of its own,
/// and `z` at its end.
pub fn object(part: &str, values: usize, octets: usize, end: &str) -> String {
    let n = ((values - 2) / shape(part).values).min((octets - end.len() - 7) / (part.len() + 8));
    let mut text = String::from("{");
    for i in 0..n {
        let _ = write!(text, "\"{i:04}\":{part},");
    }
    text + "\"z\":" + end + "}"
}

/// Two large objects, `a` and `b`, that differ at their end alone, and `s`, if
/// there is any.
pub fn halves(part: &str, s: &str) -> String {
    let more = if s.is_empty() {
        String::new()
    } else {
        format!(",\"s\":\"{s}\"")
    };
    let (values, octets) = ((VALUES - 2) / 2, (REQUEST - 12 - more.len()) / 2);
    let one = |end| object(part, values, octets, end);
    format!(r#"{{"a":{},"b":{}{more}}}"#, one("1"), one("2"))
}

/// Two long lists of the same `member`s, `a` and `b`.
pub fn lists(member: impl Fn(usize) -> String) -> String {
    let each = shape(&member(0)).values;
    let n = ((VALUES / 2 - 2) / each).min((REQUEST / 2 - 10) / (member(1000).len() + 1));
    let list: Vec<_> = (0..n).map(member).collect();
    let list = list.join(",");
    format!(r#"{{"a":[{list}],"b":[{list}]}}"#)
}

/// The most that one "or" joins in [`either`].
const JOINED: usize = 8;

/// `more`, `n` times, all by "or", in groups within groups, so that they aren't
/// too deep.
fn joined(more: &str, n: usize) -> String {
    if n <= JOINED {
        return vec![more; n].join("||");
    }
    let mut groups = Vec::new();
    let mut left = n;
    while left > 0 {
        // Full groups, whose size is a power of the most.
        let mut each = JOINED;
        while each * JOINED < n {
            each *= JOINED;
        }
        let each = each.min(left);
        groups.push(format!("({})", joined(more, each)));
        left -= each;
    }
    groups.join("||")
}

/// A policy with `first`, and with `more` as often as the words let it, all
/// by "or". Each of them is evaluated, since none is true.
pub fn either(first: &str, more: &str) -> String {
    let text = |n| format!("{INSIDE}{first}||{} }};", joined(more, n));
    let words = |n| count(text(n).as_bytes());
    let mut n = (WORDS - words(1)) / count(more.as_bytes()) + 1;
    while words(n) > WORDS {
        n -= 1;
    }
    text(n)
}

/// A list whose members differ only behind all of the request, as many times
/// as a policy may name it in one: Cedar sorts them. `each` times in a member.
pub fn sorted(each: usize) -> String {
    let member = |n: usize| {
        let mut text = String::from("{");
        for i in 0..each {
            let _ = write!(text, "a{i:02}:context,");
        }
        // Not in order.
        let _ = write!(text, "z:{}}}", (n * 7_919 + 13) % 10_007);
        text
    };
    let all: Vec<_> = (0..LISTED / each).map(member).collect();
    format!("[{}]==1", all.join(","))
}

/// Comparisons of large values, as many as fit into all policies: of objects
/// that differ at their end, of lists that are the same, and lists that Cedar
/// sorts. The last ones have the longest patterns as well.
pub fn large() -> Vec<Slow> {
    const EQUAL: &str = "context.a==context.b";
    // Of what is the same, so that these aren't true either.
    const UNEQUAL: &str = "context.a!=context.b";
    const NOT_ALL_OF: &str = "!context.a.containsAll(context.b)";
    let slow = |name: String, first: &str, more: &str, context: String| Slow {
        name,
        policies: vec![either(first, more); ALL_WORDS / WORDS],
        context,
    };
    let mut all = Vec::new();
    for part in [&long_names(), NESTED, "\"\"", "1"] {
        let short = part.get(..12).unwrap_or(part);
        all.push(slow(
            format!("objects of {short}, =="),
            "false",
            EQUAL,
            halves(part, ""),
        ));
        for each in [1, 4] {
            all.push(slow(
                format!("objects of {short}, sorted by {each}, =="),
                &sorted(each),
                EQUAL,
                halves(part, ""),
            ));
        }
    }
    for (name, context) in [
        ("numbers", lists(|n| n.to_string())),
        ("strings", lists(|n| format!("\"{n:040}\""))),
        ("lists of one", lists(|n| format!("[{n}]"))),
    ] {
        for form in [UNEQUAL, NOT_ALL_OF] {
            let name = format!("the same {name}, {form}");
            all.push(slow(name, "false", form, context.clone()));
        }
    }
    let pattern = format!("context.s like \"*{}c\"", "a".repeat(PATTERNS - 2));
    all.push(slow(
        "patterns, sorted by 1, ==".into(),
        &format!("{pattern}||{}", sorted(1)),
        EQUAL,
        halves(&long_names(), &"a".repeat(STRING)),
    ));
    assert_eq!(ALL_PATTERNS / PATTERNS, ALL_WORDS / WORDS);
    assert_eq!(ALL_LISTED / LISTED, ALL_WORDS / WORDS);
    all
}
