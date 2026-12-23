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
    ALL_TEXT, ALL_WORDS, DEPTH, Kind, NoContext, POLICIES, Policies, Refused, TEXT, VALUES, WORDS,
    context, count,
};
use aspis_rt::heap::{Arenas, Clearing, Counted, ThreadPointer};
use aspis_rt::thread::{install_main_stack, stack_left};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, Request,
};
use serde_json::{Value, json};

/// As the policy decision point's (`pdp/src/main.rs`).
const HEAP: usize = 24 << 20;
const STACK: usize = 1 << 20;
/// The time for one case.
const LIMIT: Duration = Duration::from_secs(120);

#[global_allocator]
static ALLOCATOR: Clearing<Counted<Arenas<ThreadPointer, HEAP, 0>>> =
    Clearing::new(Counted::new(Arenas::new()));

/// Octets of heap: one load, all that is kept, what the word finder keeps
/// for good, all three, and one request.
const LOAD: usize = 11_100_000;
const KEPT: usize = 10_500_000;
const FINDER: usize = 2_100_000;
const TOGETHER: usize = 23_700_000;
const REQUEST: usize = 6_200_000;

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
    ("a request of one list", || request(list(VALUES))),
    ("a request of small objects", || request(objects(VALUES))),
    ("a request with one value too many", || {
        let one = context(list(VALUES + 1)).map(|_| ());
        assert_eq!(one, Err(NoContext::TooManyValues(VALUES + 1)));
    }),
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
    assert!(p.sizes().1 > ALL_WORDS - whole * 16, "{:?}", p.sizes());
    assert!(kept <= KEPT, "{kept} octets, more than {KEPT}");

    decide(&p, objects(VALUES));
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
    assert_eq!((p.sizes().0, p.sizes().2), (POLICIES, ALL_TEXT));
    assert!(kept <= KEPT, "{kept} octets, more than {KEPT}");
    decide(&p, objects(VALUES));
}

/// A list of numbers in an object, `values` in all.
fn list(values: usize) -> Value {
    json!({ "a": vec![1; values - 2] })
}

/// Objects of one member in a list, in an object.
fn objects(values: usize) -> Value {
    json!({ "a": vec![json!({ "a": 1 }); (values - 2) / 2] })
}

fn request(json: Value) {
    let mut p = warm();
    p.load(Kind::Policy, "p", &chain(2)).unwrap();
    decide(&p, json);
}

/// From the request's octets, as they come, to the answer.
fn decide(p: &Policies, json: Value) {
    let octets = json.to_string();
    drop(json);
    #[expect(clippy::disallowed_methods, reason = "a constant")]
    let kind: EntityTypeName = "A".parse().unwrap();
    let what = "a decision with the largest request";
    let answer = measured(what, REQUEST, || {
        let json = serde_json::from_str(&octets).unwrap();
        let context: Context = context(json).unwrap();
        let uid = |id| EntityUid::from_type_name_and_id(kind.clone(), EntityId::new(id));
        let (who, how, what) = (uid("a"), uid("b"), uid("c"));
        let request = Request::new(who, how, what, context, None).unwrap();
        let answer = Authorizer::new().is_authorized(&request, p.set(), &Entities::empty());
        black_box(answer.decision())
    });
    black_box(answer == Decision::Allow);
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
