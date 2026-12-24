// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worst that the limits let through, measured (C26a): the most heap that
//! each case takes, and its time. Each has a bound, worked out from Cedar's
//! types in advance, and fails over it. **Then the limits shrink, never the
//! margin.**
//!
//! It is a program of its own, without the test harness, and starts itself
//! once for each case: with ASPIS's own heap, of 24 MiB, which has one
//! thread, and with a stack of 1 MiB. `ulimit` sets that, since nothing safe
//! in `std` can, for the main thread.

#[path = "worst/cases.rs"]
mod cases;
#[path = "common/mod.rs"]
mod common;

use std::fmt::Write as _;
use std::hint::black_box;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

use aspis_policy_load::worst::{self, *};
use aspis_policy_load::{
    ALL_TEXT, DEPTH, Full, Kind, POLICIES, Policies, REQUEST, Refused, TEXT, WORDS, context, count,
    shape,
};
use aspis_rt::heap::{Arenas, Clearing, Counted, ThreadPointer};
use aspis_rt::thread::{install_main_stack, stack_left};
use cases::Meter;
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, Request,
};

/// Half of the policy decision point's (`pdp/src/main.rs`), whose other half is
/// for two trees. The stack is all of its own.
const HEAP: usize = 24 << 20;
const STACK: usize = 1 << 20;
/// The time for one case.
const LIMIT: Duration = Duration::from_secs(120);
/// The time for one decision: with patterns, and with comparisons of large
/// values. Over ten times what the development Mac takes, for slow hosts.
const PATTERN_TIME: Duration = Duration::from_millis(300);
const LARGE_TIME: Duration = Duration::from_secs(1);

#[global_allocator]
static ALLOCATOR: Clearing<Counted<Arenas<ThreadPointer, HEAP, 0>>> =
    Clearing::new(Counted::new(Arenas::new()));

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
    ("deep expressions of each sort", deep),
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

/// The deepest that is accepted, with a decision, and as deep as the words let
/// it be. That the stack is enough is the result.
fn deep() {
    for &nest in NESTS {
        let mut p = warm();
        let mut load = |n| p.load(Kind::Policy, "p", &nested(nest, n)).is_ok();
        let times = (1..=DEPTH).rev().find(|&n| load(n));
        let context = context("{}").unwrap();
        measured("the decision", REQUEST_HEAP, || {
            answer(&p, &request_of(context))
        });
        p.remove("p");
        let load = || p.load(Kind::Policy, "p", &nested_most(nest));
        let answer = measured("the deepest", LOAD, load);
        say(&format!("    {nest:?}: {times:?} times, and {answer:.90?}"));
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
    let load = |p: &mut Policies, n: usize| p.load(Kind::Policy, &n.to_string(), text);
    let all = || (0..POLICIES).try_for_each(|n| load(&mut p, n));
    let last = measured("the full set", TOGETHER, all);
    let is_full = matches!(last, Err(Refused::Full(Full::Words | Full::Parts)));
    assert!(is_full, "{last:?}");
    let kept = now() - before;
    say(&format!("    {:?}, which keep {kept} octets", p.sizes()));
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

fn patterns() {
    for slow in worst::patterns() {
        in_time(PATTERN_TIME, &slow);
    }
}

fn large() {
    for slow in worst::large() {
        in_time(LARGE_TIME, &slow);
    }
}

fn request_of(context: Context) -> Request {
    #[expect(clippy::disallowed_methods, reason = "a constant")]
    let kind: EntityTypeName = "User".parse().unwrap();
    let uid = |id| EntityUid::from_type_name_and_id(kind.clone(), EntityId::new(id));
    Request::new(uid("a"), uid("b"), uid("c"), context, None).unwrap()
}

/// From the request's octets, as they come, to the answer.
fn decide(p: &Policies, text: &str) {
    let what = "a decision with the largest request";
    measured(what, REQUEST_HEAP, || {
        answer(p, &request_of(context(text).unwrap()))
    });
}

fn answer(p: &Policies, request: &Request) {
    let answer = Authorizer::new().is_authorized(request, p.set(), &Entities::empty());
    // The policies' conditions are lists, for which Cedar has an error, or
    // patterns that differ.
    let allow = black_box(answer.decision()) == Decision::Allow;
    assert!(!allow || p.sizes().policies == 1);
}

/// Holds the decision alone to `most`.
fn in_time(most: Duration, slow: &Slow) {
    let mut p = warm();
    for (n, text) in slow.policies.iter().enumerate() {
        let answer = p.load(Kind::Policy, &n.to_string(), text);
        assert_eq!(answer, Ok(()), "{}", slow.name);
    }
    let request = request_of(context(&slow.context).unwrap());
    let start = Instant::now();
    measured(&slow.name, REQUEST_HEAP, || answer(&p, &request));
    let took = start.elapsed();
    assert!(
        took <= most,
        "{took:?} for one decision, more than {most:?}"
    );
}

/// The cases of C32 (`worst/cases.rs`), which have half of the stack.
fn half() -> [(&'static str, fn(&mut Host)); cases::CASES] {
    cases::cases()
}

struct Host;

impl Meter for Host {
    fn say(&mut self, line: &str) {
        say(&format!("    {line}"));
    }

    fn now(&self) -> usize {
        now()
    }

    fn measured<R>(&mut self, what: &str, bound: usize, f: impl FnOnce() -> R) -> R {
        measured(what, bound, f)
    }

    fn committed(&self) -> Vec<String> {
        common::committed()
    }
}

#[expect(clippy::print_stdout, reason = "a test program, on a host")]
fn say(line: &str) {
    println!("{line}");
}

/// A stack in KiB and a case's number, if there are two arguments.
fn arguments_of() -> Option<(usize, usize)> {
    let numbers = std::env::args().skip(1);
    #[expect(clippy::disallowed_methods, reason = "numbers")]
    let mut numbers = numbers.filter_map(|a| a.parse().ok());
    Some((numbers.next()?, numbers.next()?))
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some("--case") {
        let mut number = || -> usize {
            #[expect(clippy::disallowed_methods, reason = "a number")]
            let number = arguments.next().unwrap().parse().unwrap();
            number
        };
        let (n, stack) = (number(), number() << 10);
        // The stack from here on. `ulimit` left more, for what is above.
        let here = 0u8;
        let here = std::ptr::from_ref(&here).addr();
        install_main_stack((here - stack) as u64, stack as u64 + 1);
        assert!(stack_left().is_some());
        match CASES.get(n) {
            Some((_, case)) => case(),
            None => half()[n - CASES.len()].1(&mut Host),
        }
        return ExitCode::SUCCESS;
    }
    let me = std::env::current_exe().unwrap();
    let mut failed = 0;
    // For measuring: `worst KIB CASE` runs one case with another stack.
    let one: Option<(usize, usize)> = arguments_of();
    let names = CASES.iter().map(|(name, _)| *name);
    for (n, name) in names.chain(half().map(|(name, _)| name)).enumerate() {
        let of = if n < CASES.len() { STACK } else { STACK / 2 } >> 10;
        let stack = match one {
            Some((_, case)) if case != n => continue,
            Some((stack, _)) => stack,
            None => of,
        };
        say(&format!("{n}: {name}, with {stack} KiB of stack"));
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                r#"ulimit -s $(($2 + 64)) && exec "$0" --case "$1" "$2""#,
            ])
            .arg(&me)
            .arg(n.to_string())
            .arg(stack.to_string())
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
    let cases = CASES.len() + cases::CASES;
    say(&format!("{cases} cases, {failed} failed"));
    ExitCode::from(u8::from(failed != 0))
}
