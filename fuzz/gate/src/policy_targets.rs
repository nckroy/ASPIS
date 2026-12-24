// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of what the policy decision point reads, `policy-text`: the
//! text of a policy or a template, and the context of a request (ADR 0090,
//! rule 9; ADR 0068, rule 4; C26a).
//!
//! `aspis-policy-load` stands between that text and Cedar, and this fuzzes
//! the two together. Cedar's project fuzzes its parser itself. The first
//! octet of an input picks what the rest is, by its remainder ([`What`]).
//!
//! **Each input runs on a thread of its own with a stack of 1 MiB,** as the
//! program has, and with a heap of [`HEAP_MIB`]. The frames of this build are
//! larger than those of the shipped one.
//!
//! What must hold:
//!
//! - The same text gets the same answer twice.
//! - [`slow_count`] and [`slow_shape`], written apart from the crate's own
//!   functions, agree with them for any text. No JSON tree has more values,
//!   more levels or a longer string than `shape` says.
//! - What is accepted is within every limit. For what the crate counts in
//!   Cedar's tree, which are parts, patterns, long strings and variables in
//!   lists, and for the depth, which Cedar counts, [`Seen`] counts a second
//!   time, in the JSON form that Cedar makes of the policy.
//! - A new version that is refused leaves the old one as it was.
//! - What is refused leaves nothing behind.
//! - A decision over what was accepted ends.
//!
//! **What no input reaches:** [`Refused::Full`], since one text never fills
//! what all policies together may have, and [`Refused::NameTaken`] and
//! [`Refused::NotThere`], since the target picks the names. `tests/load.rs`
//! of the crate has those.
//!
//! **The `stacker` here is the published one.** Cedar asks it how much stack
//! is left. It knows the stacks of Linux and macOS. ASPIS's own, which knows
//! the stack of a program on ASPIS, is in the programs with `std` alone, and
//! no fuzz target runs it.
//!
//! **Its time isn't linear in the length of its input,** so `tests/linear.rs`
//! holds it to something else: after an error Cedar's parser takes time that
//! grows a little faster than the square of the number of words, and the limit
//! on those bounds it.

use aspis_policy_load::{
    DEPTH, Kind, LEVELS, LISTED, NoContext, PARTS, PATTERNS, Policies, REQUEST, Refused, STRING,
    Shape, Size, TEXT, VALUES, WORDS, context, count, shape, worst,
};
use cedar_policy::{Authorizer, Entities, EntityUid, Request};
use serde_json::Value;

/// The stack that the program has.
const STACK: usize = 1 << 20;

/// The target's bound on memory, in MiB.
pub const HEAP_MIB: u32 = 16;

/// The longest input: what it is, the longest text, and 1 KiB.
pub const TEXT_MAX: usize = 1 + REQUEST + (1 << 10);

/// The kinds `policy-text` reaches: what was accepted, an input that isn't
/// UTF-8, and so no text at all, and each refusal but those that the file's
/// header names.
pub const TEXT_KINDS: &[&str] = &[
    "policy",
    "template",
    "new-policy",
    "new-template",
    "context",
    "not-utf8",
    "too-long",
    "too-many-words",
    "many-parts",
    "long-string",
    "long-patterns",
    "many-listed",
    "unreadable",
    "context-too-long",
    "too-many-values",
    "too-deep",
    "context-long-string",
    "unusable",
];

/// What an input's text is to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// One that is loaded.
    New(Kind),
    /// One that takes the place of [`OLD`].
    Replace(Kind),
    /// The context of a request.
    Context,
}

impl What {
    fn of(octet: u8) -> What {
        match octet % 5 {
            0 => What::New(Kind::Policy),
            1 => What::New(Kind::Template),
            2 => What::Replace(Kind::Policy),
            3 => What::Replace(Kind::Template),
            _ => What::Context,
        }
    }
}

/// The least policies, and one that [`What::Replace`] replaces.
const ALL: &str = "permit(principal, action, resource);";
const OLD: &str = "forbid(principal, action, resource == A::\"c\");";
const NAME: &str = "p";

/// The count of [`count`], from the text cut at each octet that isn't in a
/// word.
pub(crate) fn slow_count(text: &[u8]) -> usize {
    let word = |b: &u8| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_');
    let runs: usize = text
        .split(|b| !word(b))
        .map(|run| match run.first() {
            None => 0,
            Some(b'0'..=b'9') if !run.iter().all(u8::is_ascii_digit) => 2,
            Some(_) => 1,
        })
        .sum();
    let signs = text
        .iter()
        .filter(|b| !word(b) && !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c));
    runs + signs.count()
}

/// The shape of a text as [`shape`] says it, in two steps: the strings and
/// the white space are taken out first, with a `"` for each string.
fn slow_shape(text: &str) -> Shape {
    let (mut left, mut longest) = (Vec::new(), 0);
    let mut rest = text.as_bytes();
    while let Some((&b, after)) = rest.split_first() {
        rest = after;
        if !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c) {
            left.push(b);
        }
        if b == b'"' {
            let mut end = 0;
            while end < rest.len() && rest[end] != b'"' {
                end += if rest[end] == b'\\' { 2 } else { 1 };
            }
            let end = end.min(rest.len());
            longest = longest.max(end);
            rest = rest.get(end + 1..).unwrap_or_default();
        }
    }
    let opens = |b: &u8| matches!(b, b'[' | b'{');
    let closes = |b: &u8| matches!(b, b']' | b'}');
    // `[,` is no JSON, and its comma counts once.
    let first = |b: &u8| !closes(b) && *b != b',';
    let filled = left.windows(2).filter(|w| opens(&w[0]) && first(&w[1]));
    let mut level = 0usize;
    let mut levels = 0;
    for b in &left {
        if opens(b) {
            level += 1;
        } else if closes(b) {
            level = level.saturating_sub(1);
        }
        levels = levels.max(level);
    }
    Shape {
        values: 1 + filled.count() + left.iter().filter(|b| **b == b',').count(),
        levels,
        longest,
    }
}

/// The values of a tree, its levels and its longest string.
fn of_tree(v: &Value) -> (usize, usize, usize) {
    let (mut values, mut levels, mut longest) = (1, 0, 0);
    let mut inside = |v: &Value| {
        let of = of_tree(v);
        values += of.0;
        levels = levels.max(of.1);
        longest = longest.max(of.2);
    };
    match v {
        Value::String(s) => return (1, 0, s.len()),
        Value::Array(list) => list.iter().for_each(&mut inside),
        Value::Object(members) => {
            members.values().for_each(&mut inside);
            for name in members.keys() {
                longest = longest.max(name.len());
            }
        }
        _ => return (1, 0, 0),
    }
    (values, levels + 1, longest)
}

/// The levels of a policy's own form around its conditions: principal, action
/// and resource, each with "and".
const FORM: usize = 3;

/// What a policy's conditions hold, counted in Cedar's JSON form of it. What
/// Cedar evaluates twice counts twice.
#[derive(Debug, Default)]
struct Seen {
    parts: usize,
    patterns: usize,
    listed: usize,
    longest: usize,
    /// Expressions around the innermost one.
    depth: usize,
}

/// The parts of an expression.
#[derive(Clone, Copy)]
enum Parts {
    /// `true` or `false`, one part.
    Constant,
    Of(usize),
}

impl Parts {
    fn count(self) -> usize {
        match self {
            Parts::Constant => 1,
            Parts::Of(n) => n,
        }
    }

    /// Both, by "and" or "or", of which Cedar makes one if they are constant.
    fn joined(self, other: Parts) -> Parts {
        match (self, other) {
            (Parts::Constant, Parts::Constant) => Parts::Constant,
            _ => Parts::Of(1 + self.count() + other.count()),
        }
    }
}

impl Seen {
    fn of(policy: &Value) -> Seen {
        let mut seen = Seen::default();
        let conditions = policy["conditions"].as_array().expect("its conditions");
        let parts = conditions.iter().rev().map(|c| {
            let parts = seen.walk(&c["body"], 0, 0);
            match c["kind"].as_str().expect("when or unless") {
                "when" => parts,
                _ => Parts::Of(1 + parts.count()),
            }
        });
        // Joined from the last one on, `a && (b && c)`.
        let all = parts.reduce(|behind, one| one.joined(behind));
        seen.parts = all.map_or(0, Parts::count);
        seen
    }

    /// An expression inside `lists` lists and `depth` expressions: an object
    /// with one member, the name of what it is and what that has.
    fn walk(&mut self, e: &Value, lists: usize, depth: usize) -> Parts {
        self.depth = self.depth.max(depth);
        let (name, of) = e
            .as_object()
            .and_then(|o| o.iter().next())
            .expect("an expression");
        let mut inside = |e: &Value, lists| self.walk(e, lists, depth + 1);
        let of_all = |parts: &mut dyn Iterator<Item = Parts>| {
            Parts::Of(1 + parts.map(Parts::count).sum::<usize>())
        };
        match name.as_str() {
            "Value" => {
                self.longest = self.longest.max(of.as_str().map_or(0, str::len));
                match of {
                    Value::Bool(_) => Parts::Constant,
                    _ => Parts::Of(1),
                }
            }
            "Var" => {
                self.listed += lists;
                Parts::Of(1)
            }
            "Slot" => Parts::Of(1),
            "Set" => {
                let members = of.as_array().expect("its members");
                of_all(&mut members.iter().map(|e| inside(e, lists + 1)))
            }
            "Record" => {
                let members = of.as_object().expect("its members");
                of_all(&mut members.values().map(|e| inside(e, lists)))
            }
            "&&" | "||" => inside(&of["left"], lists).joined(inside(&of["right"], lists)),
            // Cedar's tree has "not" and the opposite.
            "!=" | ">" | ">=" => {
                let both = [&of["left"], &of["right"]].map(|e| inside(e, lists).count());
                Parts::Of(2 + both[0] + both[1])
            }
            // `e is T in f` is `e is T && e in f` in Cedar's tree.
            "is" if of.get("in").is_some() => {
                let twice = [&of["left"], &of["left"], &of["in"]];
                let all = twice.map(|e| inside(e, lists).count());
                Parts::Of(3 + all.iter().sum::<usize>())
            }
            "like" => {
                let left = inside(&of["left"], lists).count();
                for part in of["pattern"].as_array().expect("a pattern") {
                    // A star, or a run of characters.
                    self.patterns += part["Literal"].as_str().map_or(1, |s| s.chars().count());
                }
                Parts::Of(1 + left)
            }
            _ => match of {
                // The function or method of one of Cedar's extensions, such as
                // `ip`, and what it is called with.
                Value::Array(of) => of_all(&mut of.iter().map(|e| inside(e, lists))),
                // Its operands, beside names of attributes and types.
                Value::Object(of) => {
                    let of = of.values().filter(|v| v.is_object());
                    of_all(&mut of.map(|e| inside(e, lists)))
                }
                _ => panic!("no operands: {e}"),
            },
        }
    }
}

/// Holds what was accepted to every limit.
fn within(p: &Policies, kind: Kind, text: &str) {
    let of = p.sizes();
    assert_eq!(
        (of.policies, of.words, of.octets),
        (1, slow_count(text.as_bytes()), text.len())
    );
    assert!(of.octets <= TEXT && of.words <= WORDS);
    assert!(
        of.parts <= PARTS && of.patterns <= PATTERNS && of.listed <= LISTED,
        "{of:?}"
    );
    let json = match kind {
        Kind::Policy => {
            assert_eq!(p.set().policies().count(), 1);
            p.set().policies().next().expect("the policy").to_json()
        }
        Kind::Template => {
            assert_eq!(p.set().templates().count(), 1);
            p.set().templates().next().expect("the template").to_json()
        }
    };
    let seen = Seen::of(&json.expect("Cedar's JSON form"));
    assert_eq!(
        (of.parts, of.patterns, of.listed),
        (seen.parts, seen.patterns, seen.listed),
        "{of:?}, but {seen:?}"
    );
    assert!(
        seen.longest <= STRING && (seen.parts == 0 || seen.depth + FORM <= DEPTH),
        "{seen:?}"
    );
}

/// One decision over what was accepted.
fn decide(p: &Policies) {
    let uid = |s: &str| s.parse::<EntityUid>().expect("a constant");
    let of = context(r#"{"a":[1,"b"],"b":{"c":"abc"},"s":"aaaaab"}"#).expect("a constant");
    let request = Request::new(uid("A::\"a\""), uid("A::\"b\""), uid("A::\"c\""), of, None)
        .expect("a request without a schema");
    let answer = Authorizer::new().is_authorized(&request, p.set(), &Entities::empty());
    std::hint::black_box(answer.decision());
}

fn empty(p: &Policies) {
    assert_eq!(p.sizes(), Size::default());
    assert!(p.set().is_empty());
}

fn refused_kind(r: &Refused) -> &'static str {
    match r {
        Refused::TooLong(_) => "too-long",
        Refused::TooManyWords(_) => "too-many-words",
        Refused::ManyParts => "many-parts",
        Refused::LongString(_) => "long-string",
        Refused::LongPatterns(_) => "long-patterns",
        Refused::ManyListed(_) => "many-listed",
        Refused::Unreadable(_) => "unreadable",
        Refused::Full(_) | Refused::NameTaken | Refused::NotThere => {
            panic!("one text can't be refused as: {r}")
        }
    }
}

/// A text's own limits, those that are known before Cedar sees it.
fn known(text: &str) -> Result<(), Refused> {
    let words = slow_count(text.as_bytes());
    if text.len() > TEXT {
        Err(Refused::TooLong(text.len()))
    } else if words > WORDS {
        Err(Refused::TooManyWords(words))
    } else {
        Ok(())
    }
}

fn load(kind: Kind, text: &str) -> &'static str {
    let mut p = Policies::new();
    let answer = p.load(kind, NAME, text);
    let Err(refused) = answer else {
        assert_eq!(known(text), Ok(()));
        within(&p, kind, text);
        decide(&p);
        let sizes = p.sizes();
        assert_eq!(p.load(kind, NAME, text), Err(Refused::NameTaken));
        assert_eq!(p.sizes(), sizes);
        assert!(p.remove(NAME));
        empty(&p);
        assert_eq!(p.load(kind, NAME, text), Ok(()), "the second time");
        return match kind {
            Kind::Policy => "policy",
            Kind::Template => "template",
        };
    };
    if let Err(first) = known(text) {
        assert_eq!(refused, first);
    }
    empty(&p);
    assert_eq!(p.load(kind, NAME, text).as_ref(), Err(&refused));
    empty(&p);
    assert_eq!(p.load(Kind::Policy, NAME, ALL), Ok(()));
    refused_kind(&refused)
}

fn replace(kind: Kind, text: &str) -> &'static str {
    let mut p = Policies::new();
    p.load(Kind::Policy, NAME, OLD).expect("the old one");
    let sizes = p.sizes();
    match p.replace(kind, NAME, text) {
        Ok(()) => {
            within(&p, kind, text);
            assert!(p.remove(NAME));
            empty(&p);
            match kind {
                Kind::Policy => "new-policy",
                Kind::Template => "new-template",
            }
        }
        Err(refused) => {
            // A policy of its own is refused for the same reason.
            assert_eq!(
                Policies::new().load(kind, NAME, text).as_ref(),
                Err(&refused)
            );
            assert_eq!(p.sizes(), sizes);
            let left: Vec<_> = p.set().policies().map(ToString::to_string).collect();
            assert_eq!(left, [OLD]);
            refused_kind(&refused)
        }
    }
}

fn read(text: &str) -> &'static str {
    let of = shape(text);
    if let Ok(tree) = serde_json::from_str::<Value>(text) {
        // A name that comes twice is once in the tree.
        let (values, levels, longest) = of_tree(&tree);
        assert!(
            values <= of.values && levels <= of.levels && longest <= of.longest,
            "{of:?}, but the tree has {values}, {levels} and {longest}"
        );
    }
    let answer = context(text);
    assert_eq!(answer, context(text), "the second time");
    let want = if text.len() > REQUEST {
        Some(NoContext::TooLong(text.len()))
    } else if of.values > VALUES {
        Some(NoContext::TooManyValues(of.values))
    } else if of.levels > LEVELS {
        Some(NoContext::TooDeep(of.levels))
    } else if of.longest > STRING {
        Some(NoContext::LongString(of.longest))
    } else {
        None
    };
    match (answer, want) {
        (Err(e), Some(w)) => {
            assert_eq!(e, w);
            match e {
                NoContext::TooLong(_) => "context-too-long",
                NoContext::TooManyValues(_) => "too-many-values",
                NoContext::TooDeep(_) => "too-deep",
                NoContext::LongString(_) => "context-long-string",
                NoContext::Unusable(_) => unreachable!("not among those that are wanted"),
            }
        }
        (Err(NoContext::Unusable(_)), None) => "unusable",
        (Ok(_), None) => "context",
        (a, w) => panic!("{a:?}, not {w:?}"),
    }
}

/// Runs the checks, and returns the kind that was reached.
fn run(data: &[u8]) -> &'static str {
    let (&octet, rest) = data.split_first().unwrap_or((&0, &[]));
    assert_eq!(count(rest), slow_count(rest));
    let Ok(text) = core::str::from_utf8(rest) else {
        return "not-utf8";
    };
    assert_eq!(shape(text), slow_shape(text));
    match What::of(octet) {
        What::New(kind) => load(kind, text),
        What::Replace(kind) => replace(kind, text),
        What::Context => read(text),
    }
}

/// Runs something on a thread with a stack of the program's size.
pub(crate) fn on_a_programs_stack<T: Send>(run: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        let thread = std::thread::Builder::new().stack_size(STACK);
        let running = thread.spawn_scoped(s, run).expect("a thread");
        match running.join() {
            Ok(done) => done,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
}

/// The kinds an input reaches in `policy-text`, on a stack of the program's
/// size.
pub fn text_kinds(data: &[u8]) -> Vec<&'static str> {
    on_a_programs_stack(|| vec![run(data)])
}

/// `policy-text`: an octet that says what the rest is, then a text.
pub fn text(data: &[u8]) {
    text_kinds(data);
}

/// An input: its first octet, by the order of [`What::of`], and the text.
pub fn frame(what: u8, text: &str) -> Vec<u8> {
    let mut out = vec![what];
    out.extend_from_slice(text.as_bytes());
    out
}

/// Two of the policies that ship, the second with a group's identifier in its
/// place.
pub(crate) fn shipped() -> [String; 2] {
    let ask = include_str!("../../../crates/ceremony/policies/administrators-ask.cedar");
    [
        include_str!("../../../crates/ceremony/policies/token-ceiling.cedar").into(),
        ask.replace("{{administrators}}", "0197b1a0-0000-7000-8000-000000000001"),
    ]
}

/// `policy-text`'s generated seeds: the policies that ship, small texts of
/// each sort, each limit and one past it, and the worst texts and contexts
/// that `aspis_policy_load::worst` knows.
pub fn text_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, what: u8, text: &str| out.push((name.into(), frame(what, text)));
    let when = |e: &str| format!("{}{e} }};", worst::INSIDE);
    let template = "permit(principal == ?principal, action, resource in ?resource)";

    let [ceiling, ask] = shipped();
    add("token-ceiling", 0, &ceiling);
    add("administrators-ask", 0, &ask);
    add("least", 0, ALL);
    add("template", 1, &format!("{template};"));
    add(
        "template-when",
        1,
        &format!("{template} when {{ context.a like \"*b\" }};"),
    );
    add("template-of-a-policy", 1, ALL);
    add("policy-of-a-template", 0, &format!("{template};"));
    add("new-policy", 2, ALL);
    add("new-template", 3, &format!("{template};"));
    add("new-refused", 2, &when("["));
    add("new-template-refused", 3, "forbid(");
    add("empty", 0, "");
    add("comment", 0, &format!("// a \"b\"\n@id(\"a\") {ALL}"));
    add(
        "each-operator",
        0,
        &when(
            "if context has b.c && !(context.a == 1) || principal is A in A::\"b\" \
             then [1, -2 + 3 * 4].contains(context.b[\"c\"]) \
             else {a: resource, \"b\": \"\\u{61}\\n\"}.a in [action] && context.a.isEmpty() && 1 < 2 >= false",
        ),
    );
    add(
        "sets-and-patterns",
        0,
        &when(
            "[context.a, [principal is A in resource]].containsAny([\"a\"]) || \
             (context.s like \"a\\**\" && context.a.containsAll([1, \"b\"])) || context.b != {c: \"abc\"}",
        ),
    );
    // Cedar's extensions, as functions and as methods.
    for (name, text) in [
        (
            "ip",
            "ip(\"10.0.0.0/8\").isLoopback() || ip(\"::1\").isInRange(ip(\"::/0\"))",
        ),
        ("ip-refused", "ip(\"a\").isIpv4()"),
        (
            "decimal",
            "decimal(\"1.0\").lessThan(decimal(\"2.5\")) && [decimal(\"1.0\")] != context.a",
        ),
        (
            "datetime",
            "datetime(\"2024-01-01\") < context.a || \
             datetime(\"2024-01-01\").offset(duration(\"1h\")).toDate() == 1",
        ),
        ("duration", "duration(\"1d2h\").toHours() == 26"),
        (
            "extension-of-a-list",
            "ip([context.a, [resource]]).isInRange([{a: context}])",
        ),
    ] {
        add(name, 0, &when(text));
    }
    // What Cedar puts together, or takes apart, before it counts as a tree.
    for (name, text) in [
        ("constants", when("true && false || (true && !true)")),
        (
            "conditions",
            "permit(principal, action, resource) when { true } when { false } unless { 1 > 2 };"
                .into(),
        ),
        (
            "is-in",
            when("[context.s like \"a*\", principal] is A in resource"),
        ),
    ] {
        add(name, 0, &text);
    }
    out.push(("not-utf8".into(), vec![0, b'"', 0xff, b'"']));

    // Each limit, and one past it.
    let mut add = |name: &str, what: u8, text: &str| out.push((name.into(), frame(what, text)));
    let comment = |n: usize, part: &str, of: &dyn Fn(&str) -> usize| {
        let base = format!("{ALL} // ");
        let more = n - of(&base);
        base + &part.repeat(more)
    };
    let octets = |n| comment(n, "a", &|s| s.len());
    let words = |n| comment(n, "a ", &|s| count(s.as_bytes()));
    let like = |n: usize| when(&format!("context.s like \"*{}\"", "a".repeat(n - 1)));
    let string = |n: usize| when(&format!("context.s == \"{}\"", "a".repeat(n)));
    let list = |n: usize| when(&format!("[{}1] == 1", "context,".repeat(n)));
    let parts = |n: usize| when(&worst::of_parts(n));
    // 694 parts with 6 of them inside one another, and 1,398 with 7.
    let doubled = |times: usize| when(&worst::twice("true", times));
    for (name, at, past) in [
        ("octets", octets(TEXT), octets(TEXT + 1)),
        ("words", words(WORDS), words(WORDS + 1)),
        ("parts", parts(PARTS), parts(PARTS + 1)),
        ("doubled", doubled(6), doubled(7)),
        ("pattern", like(PATTERNS), like(PATTERNS + 1)),
        ("string", string(STRING), string(STRING + 1)),
        ("listed", list(LISTED), list(LISTED + 1)),
        ("depth", worst::chain(DEPTH - 2), worst::chain(DEPTH - 1)),
    ] {
        add(&format!("{name}-at"), 0, &at);
        add(&format!("{name}-past"), 0, &past);
        add(&format!("new-{name}-past"), 2, &past);
    }
    let brackets = |n: usize| when(&format!("{}1{}", "(".repeat(n), ")".repeat(n)));
    add("brackets", 0, &brackets(20));
    add("brackets-past", 0, &brackets(4 * DEPTH));

    // The worst texts of policies (`policy-load/tests/worst.rs`).
    let inside = worst::INSIDE;
    let open = worst::words(inside, "(");
    let half = &open[..inside.len() + (open.len() - inside.len()) / 2];
    for (name, text) in [
        ("worst-open", worst::words("", "(")),
        ("worst-open-inside", open.clone()),
        ("worst-commas", worst::words(&format!("{inside}["), ",")),
        ("worst-commas-alone", worst::words("", ",")),
        ("worst-signs", worst::words(inside, "; ")),
        ("worst-open-then-numbers", worst::words(half, "1 ")),
        (
            "worst-few-open-then-numbers",
            worst::words(&format!("{inside}{}", "(".repeat(500)), "1 "),
        ),
        // The one that takes most of the heap.
        ("worst-heap", worst::words(inside, "{ : ")),
        ("worst-or", worst::closed("true", "||true", WORDS)),
        ("worst-plus", worst::closed("1", "+1", WORDS)),
        ("flat", worst::flat(WORDS)),
        ("records", worst::records(WORDS)),
        ("comparisons", worst::comparisons()),
        ("sorted", when(&worst::sorted(1))),
    ] {
        add(name, 0, &text);
    }

    // Contexts.
    for (name, text) in [
        ("context-empty", "{}"),
        (
            "context-each",
            " {\"a\" : [1, -2, true, \"b\\\"\\u00e9\\\\\"], \"b\":{\"c\":{}, \"d\":[]}} ",
        ),
        (
            "context-entity",
            r#"{"a":{"__entity":{"type":"A::B","id":"c"}},"b":{"type":"A","id":"b"}}"#,
        ),
        ("context-twice", r#"{"a":1,"a":[2,3]}"#),
        ("context-null", r#"{"a":null}"#),
        ("context-float", r#"{"a":1.5e3}"#),
        ("context-list", "[1]"),
        ("context-cut", r#"{"a":"\"#),
        ("context-extra", "{}}],"),
        (
            "context-extension",
            r#"{"a":{"__extn":{"fn":"ip","arg":"::1"}}}"#,
        ),
    ] {
        add(name, 4, text);
    }
    let values = |n: usize| format!("{{\"a\":[1{}]}}", ",1".repeat(n - 3));
    let levels = |n: usize| format!("{{\"a\":{}{}}}", "[".repeat(n - 1), "]".repeat(n - 1));
    let text = |n: usize| format!("{{\"a\":\"{}\"}}", "a".repeat(n));
    let name = |n: usize| format!("{{\"{}\":1}}", "a".repeat(n));
    let long = |n: usize| format!("{{}}{}", " ".repeat(n - 2));
    for (what, at, past) in [
        ("values", values(VALUES), values(VALUES + 1)),
        ("levels", levels(LEVELS), levels(LEVELS + 1)),
        ("text", text(STRING), text(STRING + 1)),
        ("name", name(STRING), name(STRING + 1)),
        ("octets", long(REQUEST), long(REQUEST + 1)),
    ] {
        add(&format!("context-{what}-at"), 4, &at);
        add(&format!("context-{what}-past"), 4, &past);
    }
    add("context-worst", 4, &worst::filled(&worst::long_names()));
    add("context-objects", 4, &worst::filled(r#"{"a":{},"b":{}}"#));
    add("context-brackets", 4, &"[".repeat(REQUEST));
    out
}
