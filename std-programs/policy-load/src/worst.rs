// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worst inputs that are known (C26a), for tests: `tests/worst.rs`
//! measures them on a host, the policy decision point's test build on QEMU,
//! and the fuzz target `policy-text` begins with some of them. They were
//! searched for. Nothing proves that there are none worse.
//!
//! The feature `worst` has this module. No product build turns it on.

pub mod schemas;

use std::fmt::Write as _;

use crate::{
    Kind, LISTED, PARTS, PATTERNS, Policies, REQUEST, Refused, STRING, Size, TEXT, VALUES, WORDS,
    count, shape,
};

/// Octets of heap that nothing may pass, worked out from Cedar's types: one
/// load, all that a full set keeps, what the word finder keeps for good, all
/// three, and one request. The policy decision point's heap has 48 MiB, of which
/// two trees take most of a half.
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
    ("(", "principal", " is User)"),
    // These double what is inside, so the parts end them, not the depth.
    TWICE,
];

/// Cedar evaluates what is inside of it twice. The principal is a `User`.
pub const TWICE: (&str, &str, &str) = (
    "(if ",
    "true",
    " then principal else principal) is User in principal",
);

/// `inner` inside `times` of [`TWICE`].
pub fn twice(inner: &str, times: usize) -> String {
    let (before, _, behind) = TWICE;
    before.repeat(times) + inner + &behind.repeat(times)
}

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

/// Short clauses, each a node of its own, as many as the parts let.
pub fn comparisons() -> String {
    comparisons_of(Kind::Policy, INSIDE)
}

/// The same behind another head.
pub fn comparisons_of(kind: Kind, head: &str) -> String {
    most(kind, |n| format!("{head}[1<1{}] }};", ",1<1".repeat(n)))
}

/// An expression of `n` parts, in few words: a list of comparisons, and of
/// numbers for the rest.
pub fn of_parts(n: usize) -> String {
    let list = |n: usize| {
        let mut members = vec!["1<1"; (n - 1) / 3];
        members.extend(vec!["1"; (n - 1) % 3]);
        format!("[{}]", members.join(","))
    };
    if n < 100 {
        return list(n);
    }
    // One list wouldn't fit into the words. Of one inside [`TWICE`] each part
    // counts twice, and ten more.
    let half = n / 2 - 10;
    let rest = n - 2 * half - 11;
    format!("[{},{}]", twice(&list(half), 1), vec!["1"; rest].join(","))
}

/// What a text takes of the limits, if it is within them.
fn size(kind: Kind, text: &str) -> Result<Size, Refused> {
    let mut p = Policies::new();
    p.load(kind, "p", text).map(|()| p.sizes())
}

/// The longest of the texts that `text` makes for a number from 1 on that is
/// within every limit. Each step costs the same.
fn most(kind: Kind, text: impl Fn(usize) -> String) -> String {
    let size = |n: usize| size(kind, &text(n));
    let [one, two] = [1, 2].map(|n| size(n).expect("a small one"));
    let left = |of: fn(Size) -> usize, all: usize| {
        let each = of(two) - of(one);
        (all - of(one)).checked_div(each).unwrap_or(usize::MAX)
    };
    // One more, since the first few can cost more than the rest.
    let mut n = 2 + left(|s| s.words, WORDS).min(left(|s| s.parts, PARTS));
    while size(n).is_err() {
        n -= 1;
    }
    text(n)
}

/// As many of a text as fit into one set, by whichever limit comes first.
pub fn a_set(text: &str) -> Vec<String> {
    let mut p = Policies::new();
    let mut n = 0;
    while p.load(Kind::Policy, &n.to_string(), text).is_ok() {
        n += 1;
    }
    assert!(n > 1);
    vec![text.into(); n]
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
        a_set(&policy)
    };
    let many = |stars: usize| {
        let more = format!("context.s like \"{}c\"", "*".repeat(stars));
        a_set(&either("false", &more))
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

/// A policy with `first`, and with `more` as often as the limits let it, all
/// by "or". Each of them is evaluated, since none is true.
pub fn either(first: &str, more: &str) -> String {
    most(Kind::Policy, |n| {
        format!("{INSIDE}{first}||{} }};", joined(more, n))
    })
}

/// A policy with `first`, and with `more` as often as the limits let it, as
/// the members of an object, which takes fewer parts than "or" and no depth.
/// That is inside `times` of [`TWICE`], which evaluates it 2 to the power of
/// `times` times. None of it is true.
pub fn doubled(first: &str, more: &str, times: usize) -> String {
    most(Kind::Policy, |n| {
        let members: Vec<_> = (0..n).map(|i| format!("a{i}:{more}")).collect();
        let object = format!("{{{}}}==1", members.join(","));
        let inside = twice(&object, times);
        // What doubles is true in the end.
        let not = if times > 0 { "!" } else { "" };
        format!("{INSIDE}{first}||{not}({inside}) }};")
    })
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

/// A list with one member that has all of the values that fit, in `a`, and
/// `s`, if there is any.
pub fn whole(part: &str, s: &str) -> String {
    let more = if s.is_empty() {
        String::new()
    } else {
        format!(",\"s\":\"{s}\"")
    };
    let (values, octets) = (VALUES - 3, REQUEST - 9 - more.len());
    format!(r#"{{"a":[{}]{more}}}"#, object(part, values, octets, "1"))
}

/// Comparisons of large values, as many as fit into all policies: of objects
/// that differ at their end, of lists that are the same, and lists that Cedar
/// sorts. The last ones have the longest patterns as well, and are inside of
/// what evaluates them more than once.
///
/// **`containsAll` costs most:** it compares the first and the last member of
/// both lists, and an order between two values isn't quicker if they are one
/// and the same, as `==` is.
pub fn large() -> Vec<Slow> {
    const EQUAL: &str = "context.a==context.b";
    // Of what is the same, so that these aren't true either.
    const UNEQUAL: &str = "context.a!=context.b";
    const NOT_ALL_OF: &str = "!context.a.containsAll(context.b)";
    const ALL_OF_ITSELF: &str = "context.a.containsAll(context.a)";
    let slow = |name: String, first: &str, more: &str, context: String| Slow {
        name,
        policies: a_set(&either(first, more)),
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
    let everything = format!("{pattern}||{}", sorted(1));
    let long = "a".repeat(STRING);
    all.push(slow(
        "patterns, sorted by 1, ==".into(),
        &everything,
        EQUAL,
        halves(&long_names(), &long),
    ));
    // One level less, since they are in a list too.
    let names = long_names();
    let (_, names) = names.split_once(':').expect("a name");
    let names = names.strip_suffix('}').expect("an object");
    for (what, first, part, times) in [
        ("numbers", "false", "1", 0),
        ("long names", "false", names, 0),
        ("long names", "false", names, 1),
        ("long names", "false", names, 3),
        ("long names", "false", names, 5),
        ("long names, patterns, sorted by 1", &everything, names, 0),
        ("long names, patterns, sorted by 1", &everything, names, 1),
    ] {
        all.push(Slow {
            name: format!("one member of {what}, containsAll, doubled {times} times"),
            policies: a_set(&doubled(first, ALL_OF_ITSELF, times)),
            context: whole(part, &long),
        });
    }
    all
}
