// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worst that the limits let through, measured (C26a): the most heap that
//! each case takes, and its time. Each has a bound, worked out from Cedar's
//! types in advance, and fails over it. **Then the limits shrink, never the
//! margin.**
//!
//! It is a program of its own, without the test harness, and starts itself
//! once for each case: with ASPIS's own heap of 24 MiB, which has one
//! thread, and with a stack of 1 MiB. `ulimit` sets that, since nothing safe
//! in `std` can, for the main thread.

use std::fmt::Write as _;
use std::hint::black_box;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

use aspis_policy_load::{
    ALL_PATTERNS, ALL_TEXT, ALL_WORDS, DEPTH, Kind, PATTERNS, POLICIES, Policies, REQUEST, Refused,
    STRING, TEXT, VALUES, WORDS, context, count, shape,
};
use aspis_rt::heap::{Arenas, Clearing, Counted, ThreadPointer};
use aspis_rt::thread::{install_main_stack, stack_left};
use cedar_policy::{Authorizer, Decision, Entities, EntityId, EntityTypeName, EntityUid, Request};

/// As the policy decision point's (`pdp/src/main.rs`).
const HEAP: usize = 24 << 20;
const STACK: usize = 1 << 20;
/// The time for one case.
const LIMIT: Duration = Duration::from_secs(120);
/// The time for one decision: with patterns, and with comparisons of large
/// values. Over ten times what the development Mac takes, for slow hosts.
const PATTERN_TIME: Duration = Duration::from_millis(300);
const LARGE_TIME: Duration = Duration::from_secs(3);

#[global_allocator]
static ALLOCATOR: Clearing<Counted<Arenas<ThreadPointer, HEAP, 0>>> =
    Clearing::new(Counted::new(Arenas::new()));

/// Octets of heap: one load, all that is kept, what the word finder keeps
/// for good, all three, and one request.
const LOAD: usize = 11_100_000;
const KEPT: usize = 10_500_000;
const FINDER: usize = 2_100_000;
const TOGETHER: usize = 23_700_000;
const REQUEST_HEAP: usize = 6_200_000;

const CASES: &[(&str, fn())] = &[
    ("first load", first),
    ("flat list, at the limit", || {
        loaded(&flat(WORDS), LOAD);
    }),
    ("flat list, in full", || too_many(&fill("[1", ",1", TEXT))),
    ("open brackets", || refused(&words("", "("))),
    ("open brackets inside", || refused(&words(INSIDE, "("))),
    ("commas inside a list", || {
        refused(&words(&format!("{INSIDE}["), ","))
    }),
    ("commas alone", || refused(&words("", ","))),
    ("signs that fit nowhere", || refused(&words(INSIDE, "; "))),
    ("brackets, then numbers", || {
        let open = words(INSIDE, "(");
        let half = &open[..INSIDE.len() + (open.len() - INSIDE.len()) / 2];
        refused(&words(half, "1 "));
    }),
    ("few brackets, then numbers", || {
        refused(&words(&format!("{INSIDE}{}", "(".repeat(500)), "1 "));
    }),
    ("a chain of or", || {
        refused(&closed("true", "||true", WORDS))
    }),
    ("a chain of or, deep enough", || {
        // Two levels are the policy's own.
        loaded(&chain(DEPTH - 2), LOAD);
    }),
    ("a chain of plus", || refused(&closed("1", "+1", WORDS))),
    ("records of one member", || {
        loaded(&records(WORDS), LOAD);
    }),
    ("each pair of words", pairs),
    ("a full set, then the worst load", || full(&records(WORDS))),
    ("a full set of lists", || full(&flat(WORDS))),
    ("a full set of comparisons", || full(&comparisons())),
    ("many policies, of all octets", many),
    ("a request of each shape", shapes),
    ("requests past the limits", over),
    ("patterns, in full", patterns),
    ("comparisons of large values", large),
];

const INSIDE: &str = "permit(principal, action, resource) when { ";

/// `start` and as many of `more` as there may be words and signs.
fn words(start: &str, more: &str) -> String {
    let n = (WORDS - count(start.as_bytes())) / count(more.as_bytes());
    let text = start.to_string() + &more.repeat(n);
    assert!(text.len() <= TEXT && count(text.as_bytes()) > WORDS - 8);
    text
}

/// `start` and `more` up to `octets`.
fn fill(start: &str, more: &str, octets: usize) -> String {
    start.to_string() + &more.repeat((octets - start.len()) / more.len())
}

/// A whole policy: `first`, and `more` as often as fits into `most` words.
fn closed(first: &str, more: &str, most: usize) -> String {
    let (start, end) = (format!("{INSIDE}{first}"), " };");
    let used = count(start.as_bytes()) + count(end.as_bytes());
    let n = (most - used) / count(more.as_bytes());
    start + &more.repeat(n) + end
}

fn chain(operands: usize) -> String {
    format!("{INSIDE}{} }};", vec!["true"; operands].join("||"))
}

/// Whether a list holds a number, with a long list. It stands for itself: a
/// condition that isn't a truth value is an error only when it is evaluated.
fn flat(most: usize) -> String {
    let text = closed("[1", ",1", most - 1);
    text.replace(" };", "] };")
}

fn records(most: usize) -> String {
    let text = closed("[{a:1}", ",{a:1}", most - 1);
    text.replace(" };", "] };")
}

/// Short clauses, each a node of its own: `!` and a comparison.
fn comparisons() -> String {
    let text = closed("[1<1", ",1<1", WORDS - 1);
    text.replace(" };", "] };")
}

fn now() -> usize {
    ALLOCATOR.inner().now()
}

/// Runs `f`, prints what heap it took on top of what was there and its time,
/// and holds that to `bound`.
fn measured<R>(what: &str, bound: usize, f: impl FnOnce() -> R) -> R {
    let before = ALLOCATOR.inner().start();
    let start = Instant::now();
    let r = f();
    let time = start.elapsed();
    let all = ALLOCATOR.inner().most();
    let most = all - before;
    say(&format!(
        "    {what}: {most} octets of heap at most, bound {bound}; {} kept, {all} in all; {} us",
        now().saturating_sub(before),
        time.as_micros()
    ));
    assert!(most <= bound, "{what}: {most} octets, more than {bound}");
    assert!(all <= TOGETHER, "{what}: {all} octets with all the rest");
    r
}

/// The word finder and Cedar's constants are made with the first load, and
/// stay. The other cases have that behind them.
fn first() {
    let mut p = Policies::new();
    let load = || p.load(Kind::Policy, "p", &chain(2)).unwrap();
    measured("the first load", FINDER, load);
}

fn warm() -> Policies {
    let mut p = Policies::new();
    // Good and bad, so that what is made only for an error is there as well.
    p.load(Kind::Policy, "p", &chain(2)).unwrap();
    assert!(p.load(Kind::Policy, "q", "permit(").is_err());
    assert!(p.remove("p"));
    p
}

fn refused(text: &str) {
    let mut p = warm();
    let answer = measured("the load", LOAD, || p.load(Kind::Policy, "p", text));
    match answer {
        Err(Refused::Unreadable(why)) => say(&format!("    refused: {why:.90}")),
        other => panic!("{other:?}"),
    }
}

/// Every pair of a word or sign of each sort, again and again, in an
/// expression: whichever takes most, in heap or in time.
fn pairs() {
    let sorts = [
        "(", "[", "{", ")", ",", ":", ".", "!", "-", "&&", "<", "?", "1", "a", "if", "\"\"", "::",
    ];
    let mut p = warm();
    let (mut heap, mut time) = ((0, String::new()), (Duration::ZERO, String::new()));
    for a in sorts {
        for b in sorts {
            let text = words(INSIDE, &format!("{a} {b} "));
            let before = ALLOCATOR.inner().start();
            let start = Instant::now();
            let _ = p.load(Kind::Policy, "p", &text);
            let took = (ALLOCATOR.inner().most() - before, start.elapsed());
            p.remove("p");
            let name = format!("{a} {b}");
            assert!(took.0 <= LOAD, "{name}: {} octets", took.0);
            if took.0 > heap.0 {
                heap = (took.0, name.clone());
            }
            if took.1 > time.0 {
                time = (took.1, name);
            }
        }
    }
    say(&format!(
        "    most heap: `{}`, {} octets, bound {LOAD}",
        heap.1, heap.0
    ));
    say(&format!(
        "    most time: `{}`, {} us",
        time.1,
        time.0.as_micros()
    ));
}

fn too_many(text: &str) {
    let mut p = warm();
    let answer = measured("the count", 0, || p.load(Kind::Policy, "p", text));
    assert!(
        matches!(answer, Err(Refused::TooManyWords(_))),
        "{answer:?}"
    );
}

fn loaded(text: &str, bound: usize) {
    let mut p = warm();
    let words = count(text.as_bytes());
    let answer = measured(&format!("{words} words"), bound, || {
        p.load(Kind::Policy, "p", text)
    });
    assert_eq!(answer, Ok(()));
}

/// As many of `text` as fit, and less than one more. Then the load that takes
/// most, and the request that does.
fn full(text: &str) {
    let mut p = warm();
    let before = now();
    let whole = ALL_WORDS / count(text.as_bytes());
    let load = |p: &mut Policies, n: usize| p.load(Kind::Policy, &n.to_string(), text);
    let all = || (0..whole).try_for_each(|n| load(&mut p, n));
    measured("the full set", TOGETHER, all).unwrap();
    let kept = now() - before;
    say(&format!("    {:?}, which keep {kept} octets", p.sizes()));
    assert!(p.sizes().words > ALL_WORDS - whole * 16, "{:?}", p.sizes());
    assert!(kept <= KEPT, "{kept} octets, more than {KEPT}");

    decide(&p, &filled(&long_names()));
    assert!(p.remove("0"));
    let commas = words(&format!("{INSIDE}["), ",");
    let answer = measured("one more load", LOAD, || p.load(Kind::Policy, "x", &commas));
    assert!(matches!(answer, Err(Refused::Unreadable(_))));
}

/// 512 policies, which have 262,144 octets together.
fn many() {
    let mut p = warm();
    let before = now();
    let start = r#"permit(principal, action == Action::"b", resource == A::""#;
    let end = r#"");"#;
    let mut text = String::new();
    let each = ALL_TEXT / POLICIES;
    let name = |n: usize| format!("{n:0>width$}", width = each - start.len() - end.len());
    let all = || {
        for n in 0..POLICIES {
            text.clear();
            write!(text, "{start}{}{end}", name(n)).unwrap();
            p.load(Kind::Policy, &n.to_string(), &text)?;
        }
        Ok::<(), Refused>(())
    };
    measured("512 policies", TOGETHER, all).unwrap();
    let kept = now() - before;
    say(&format!("    {:?}, which keep {kept} octets", p.sizes()));
    assert_eq!((p.sizes().policies, p.sizes().octets), (POLICIES, ALL_TEXT));
    assert!(kept <= KEPT, "{kept} octets, more than {KEPT}");
    decide(&p, &filled(&long_names()));
}

/// Objects inside one another, as deep as a list in a request can hold them.
/// Each is a map of its own in all of Cedar's forms, so they cost most.
const NESTED: &str = r#"{"":{"":{"":{"":{"":{"":{}}}}}}}"#;

/// The same with names too long for a `SmolStr` to hold them itself. There is
/// room for them within a request's octets.
fn long_names() -> String {
    NESTED.replace(r#""":"#, &format!("\"{}\":", "a".repeat(24)))
}

/// What a list in a request is filled with, again and again.
const SHAPES: &[&str] = &[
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
fn filled(part: &str) -> String {
    let one = shape(part);
    let n = ((VALUES - 2) / one.values).min((REQUEST - 7) / (part.len() + 1));
    format!("{{\"a\":[{}]}}", vec![part; n].join(","))
}

fn shapes() {
    for part in SHAPES.iter().map(ToString::to_string).chain([long_names()]) {
        let mut p = warm();
        p.load(Kind::Policy, "p", &chain(2)).unwrap();
        let text = filled(&part);
        say(&format!("    {part}: {:?}", shape(&text)));
        decide(&p, &text);
    }
}

/// What is refused has cost nothing yet but the reason's text.
fn over() {
    let long = format!("{{\"a\":\"{}\"}}", "a".repeat(1_000_000));
    let objects = format!("{{\"a\":[{}{{}}]}}", "{},".repeat(20_000));
    let deep = "[".repeat(REQUEST);
    for text in [&long, &objects, &deep] {
        let answer = measured("the refusal", 0, || context(text).map(|_| ()));
        say(&format!("    {answer:?}"));
        assert!(answer.is_err());
    }
}

/// All the patterns that fit, over the longest string: a few as long as they
/// can be, where each place of the text begins like the pattern and differs at
/// its end, and many short ones.
fn patterns() {
    let long = "a".repeat(STRING);
    let request = format!(r#"{{"s":"{long}"}}"#);
    let pattern = format!("*{}c", "a".repeat(PATTERNS - 2));
    let one = |text: &str| {
        let policy = format!("{INSIDE}{text} like \"{pattern}\" }};");
        vec![policy; ALL_PATTERNS / PATTERNS]
    };
    let many = |stars: usize| {
        let more = format!(",context.s like \"{}c\"", "*".repeat(stars));
        let text = closed("[1", &more, WORDS - 1).replace(" };", "] };");
        vec![text; ALL_WORDS / WORDS]
    };
    for (what, policies) in [
        ("over a string of the request", one("context.s")),
        ("over a string of the policy", one(&format!("\"{long}\""))),
        ("short ones", many(1)),
        ("stars alone, but for the end", many(6)),
    ] {
        let mut p = warm();
        for (n, text) in policies.iter().enumerate() {
            let answer = p.load(Kind::Policy, &n.to_string(), text);
            assert_eq!(answer, Ok(()), "{what}");
        }
        say(&format!("    {what}: {:?}", p.sizes()));
        in_time(PATTERN_TIME, &p, &request);
    }
}

/// Two large objects that differ at their end alone, compared as often as all
/// policies together can.
fn large() {
    for part in ["1", "{}", NESTED] {
        let n = (VALUES - 5) / 2 / shape(part).values;
        let one = |end| {
            let members: String = (0..n).map(|i| format!("\"{i:03}\":{part},")).collect();
            format!("{{{members}\"z\":{end}}}")
        };
        let request = format!(r#"{{"a":{},"b":{}}}"#, one(1), one(2));
        for each in [
            // A set sorts what it holds.
            "context.a,context.b",
            "[context.a,context.b]",
            "context.a==context.b",
            "[context.a].contains(context.b)",
            "[context.a].containsAll([context.b])",
        ] {
            let text = closed(&format!("[{each}"), &format!(",{each}"), WORDS - 1);
            let text = text.replace(" };", "] };");
            let mut p = warm();
            for n in 0..ALL_WORDS / WORDS {
                let answer = p.load(Kind::Policy, &n.to_string(), &text);
                assert_eq!(answer, Ok(()), "{each}");
            }
            say(&format!("    {part}, {each}"));
            in_time(LARGE_TIME, &p, &request);
        }
    }
}

fn request_of(text: &str) -> Request {
    #[expect(clippy::disallowed_methods, reason = "a constant")]
    let kind: EntityTypeName = "A".parse().unwrap();
    let uid = |id| EntityUid::from_type_name_and_id(kind.clone(), EntityId::new(id));
    let context = context(text).unwrap();
    Request::new(uid("a"), uid("b"), uid("c"), context, None).unwrap()
}

/// From the request's octets, as they come, to the answer.
fn decide(p: &Policies, text: &str) {
    let what = "a decision with the largest request";
    measured(what, REQUEST_HEAP, || answer(p, &request_of(text)));
}

fn answer(p: &Policies, request: &Request) {
    let answer = Authorizer::new().is_authorized(request, p.set(), &Entities::empty());
    // The policies' conditions are lists, for which Cedar has an error, or
    // patterns that differ.
    let allow = black_box(answer.decision()) == Decision::Allow;
    assert!(!allow || p.sizes().policies == 1);
}

/// Holds the decision alone to `most`.
fn in_time(most: Duration, p: &Policies, text: &str) {
    let request = request_of(text);
    let start = Instant::now();
    measured("the decision", REQUEST_HEAP, || answer(p, &request));
    let took = start.elapsed();
    assert!(
        took <= most,
        "{took:?} for one decision, more than {most:?}"
    );
}

#[expect(clippy::print_stdout, reason = "a test program, on a host")]
fn say(line: &str) {
    println!("{line}");
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some("--case") {
        #[expect(clippy::disallowed_methods, reason = "a number")]
        let n: usize = arguments.next().unwrap().parse().unwrap();
        // The stack from here on is 1 MiB. `ulimit` left more, for what is
        // above.
        let here = 0u8;
        let here = std::ptr::from_ref(&here).addr();
        install_main_stack((here - STACK) as u64, STACK as u64 + 1);
        assert!(stack_left().is_some());
        CASES[n].1();
        return ExitCode::SUCCESS;
    }
    let me = std::env::current_exe().unwrap();
    let mut failed = 0;
    for (n, (name, _)) in CASES.iter().enumerate() {
        say(name);
        let mut child = Command::new("/bin/sh")
            .args(["-c", r#"ulimit -s 1088 && exec "$0" --case "$1""#])
            .arg(&me)
            .arg(n.to_string())
            .env_clear()
            .spawn()
            .unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if start.elapsed() > LIMIT {
                child.kill().unwrap();
                child.wait().unwrap();
                break None;
            }
            thread::sleep(Duration::from_millis(5));
        };
        if !status.is_some_and(|s| s.success()) {
            say(&format!("    FAILED: {status:?}"));
            failed += 1;
        }
    }
    say(&format!("{} cases, {failed} failed", CASES.len()));
    ExitCode::from(u8::from(failed != 0))
}
