// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test `pdp-limits`: how much heap, stack and time the worst inputs
//! that are known take on the target, at the limits of `aspis-policy-load`
//! (ADR 0090, rule 9). It logs a line for each, for people to read, and fails
//! over a bound: half of the stack, what `aspis_policy_load::worst` says of
//! the heap, and times that are far above what was measured.
//!
//! **The times are the clock's on the wall,** on a thread that has a share of
//! a core. The boot test's entry says which. **The stack** is measured by the
//! lowest octet that something was written into, so a deep frame that stays
//! empty isn't seen (`aspis_rt::testing::stack_used`).

use aspis_policy_load::worst::{self, *};
use aspis_policy_load::{ALL_TEXT, DEPTH, Kind, POLICIES, Policies, Refused, TEXT, WORDS, context};
use aspis_rt::testing::{clear_stack, stack_used};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, Request,
};
use std::hint::black_box;
use std::mem;
use std::time::{Duration, Instant};

use crate::COUNTED;

/// The worst schemas, templates and questions (C32).
#[path = "../../policy-load/tests/worst/cases.rs"]
mod cases;

/// Half of the program's stack (`build.rs`). **If something needs more, the
/// limits shrink, never this margin.**
const STACK: u64 = (1 << 20) / 2;

/// Over ten times what this took on the development Mac, on QEMU: the most
/// that a load, a decision with a request within the limits, and a
/// decision with a few short policies may take.
const LOAD_TIME: Duration = Duration::from_secs(20);
const DECISION_TIME: Duration = Duration::from_secs(20);
const SHORT_TIME: Duration = Duration::from_secs(1);
/// The same for one of [`cases`]: the validation of a template takes longest.
const CASE_TIME: Duration = Duration::from_secs(120);

type Say<'a> = &'a dyn Fn(&str);

/// The most that was seen of each: octets of heap on top of what was there,
/// octets of heap in all, octets of stack, and time. And what was over a bound,
/// which fails the run once all is measured.
#[derive(Default)]
struct Most {
    heap: usize,
    all: usize,
    stack: u64,
    time: Duration,
    over: Vec<String>,
}

/// Runs `f` and logs what it took. Its heap, on top of what was there, is
/// held to `heap`, and its time to `time`.
fn measured<R>(
    say: Say<'_>,
    most: &mut Most,
    what: &str,
    (heap, time): (usize, Duration),
    f: impl FnOnce() -> R,
) -> R {
    clear_stack();
    let before = COUNTED.inner().start();
    let began = Instant::now();
    let r = f();
    let took = began.elapsed();
    let stack = stack_used().expect("the main thread");
    let all = COUNTED.inner().most();
    let more = all - before;
    say(&format!(
        "{what}: heap {more}, all {all}, stack {stack}, {} us",
        took.as_micros()
    ));
    if more > heap || all > TOGETHER || stack > STACK || took > time {
        most.over.push(what.to_string());
    }
    most.heap = most.heap.max(more);
    most.all = most.all.max(all);
    most.stack = most.stack.max(stack);
    most.time = most.time.max(took);
    r
}

pub fn run(say: Say<'_>) {
    known_depth(say);
    let mut over = Vec::new();
    {
        let mut most = Most::default();
        let mut p = Policies::new();
        let first = || p.load(Kind::Policy, "p", &chain(2));
        let bound = (FINDER, LOAD_TIME);
        measured(say, &mut most, "first load", bound, first).expect("a short policy");
        over.append(&mut most.over);
    }
    for (what, of) in [
        ("loads", loads as fn(Say<'_>, &mut Most)),
        ("deep expressions", deep),
        ("full sets", full_sets),
        ("requests", requests),
        ("patterns", |say, most| slow(say, most, &worst::patterns())),
        ("large values", |say, most| slow(say, most, &worst::large())),
    ] {
        let mut most = Most::default();
        of(say, &mut most);
        summed(say, what, &most);
        over.append(&mut most.over);
    }
    let mut meter = Meter {
        say,
        most: Most::default(),
    };
    for (what, case) in cases::cases() {
        case(&mut meter);
        let mut most = mem::take(&mut meter.most);
        summed(say, what, &most);
        over.append(&mut most.over);
    }
    for n in [1, 16, 128] {
        short(say, n);
    }
    for what in &over {
        say(&format!("OVER a bound: {what}"));
    }
    assert!(over.is_empty(), "over a bound: {}", over.len());
    say("within every bound");
}

fn summed(say: Say<'_>, what: &str, most: &Most) {
    say(&format!(
        "MOST of {what}: heap {}, all {}, stack {}, {} us",
        most.heap,
        most.all,
        most.stack,
        most.time.as_micros()
    ));
}

/// What measures [`cases`].
struct Meter<'a> {
    say: Say<'a>,
    most: Most,
}

impl cases::Meter for Meter<'_> {
    fn say(&mut self, line: &str) {
        (self.say)(line);
    }

    fn now(&self) -> usize {
        COUNTED.inner().now()
    }

    fn measured<R>(&mut self, what: &str, bound: usize, f: impl FnOnce() -> R) -> R {
        measured(self.say, &mut self.most, what, (bound, CASE_TIME), f)
    }

    fn committed(&self) -> Vec<String> {
        let texts: &[&str] = include!(concat!(env!("OUT_DIR"), "/fragments.rs"));
        texts.iter().map(|text| (*text).into()).collect()
    }
}

/// The measure itself: it sees a stack of a known depth, and forgets it.
fn known_depth(say: Say<'_>) {
    const DEEP: usize = 200 << 10;
    #[inline(never)]
    fn deep() -> usize {
        black_box([1u8; DEEP]).len()
    }
    clear_stack();
    let before = stack_used().expect("the main thread");
    deep();
    let after = stack_used().expect("the main thread");
    clear_stack();
    let cleared = stack_used().expect("the main thread");
    say(&format!(
        "the stack before, in and after a frame of {DEEP}: {before}, {after}, {cleared}"
    ));
    assert!(after >= before + DEEP as u64 && after < before + 3 * DEEP as u64);
    assert!(cleared < before + 4_096);
}

/// What a set has that was used before: good and bad policies, so that what is
/// made only for an error is there as well.
fn warm() -> Policies {
    let mut p = Policies::new();
    p.load(Kind::Policy, "p", &chain(2))
        .expect("a short policy");
    assert!(p.load(Kind::Policy, "q", "permit(").is_err());
    assert!(p.remove("p"));
    p
}

fn loads(say: Say<'_>, most: &mut Most) {
    let numbers = |open: &str| words(&format!("{INSIDE}{open}"), "1 ");
    let good = [
        ("a list of numbers", flat(WORDS)),
        ("a list of records", records(WORDS)),
        ("a list of comparisons", comparisons()),
        ("a chain, deep enough", chain(DEPTH - 2)),
    ];
    let bad = [
        ("open brackets", words(INSIDE, "(")),
        ("commas in a list", words(&format!("{INSIDE}["), ",")),
        ("250 brackets, then numbers", numbers(&"(".repeat(250))),
        ("500 brackets, then numbers", numbers(&"(".repeat(500))),
        ("records that aren't any", words(INSIDE, "{ : ")),
        ("a chain of or", closed("true", "||true", WORDS)),
        ("a chain of plus", closed("1", "+1", WORDS)),
        ("too many words", fill("[1", ",1", TEXT)),
    ];
    let all = good.iter().map(|g| (g, true));
    for ((what, text), good) in all.chain(bad.iter().map(|b| (b, false))) {
        let mut p = warm();
        let load = || p.load(Kind::Policy, "p", text);
        let answer = measured(say, most, what, (LOAD, LOAD_TIME), load);
        assert_eq!(answer.is_ok(), good, "{what}: {answer:?}");
    }
}

/// Expressions of each sort inside one another: the deepest that is accepted,
/// with a decision, and as deep as the words let it be, which is refused.
fn deep(say: Say<'_>, most: &mut Most) {
    for &nest in NESTS {
        let (before, _, behind) = nest;
        let mut p = warm();
        let mut load = |n| p.load(Kind::Policy, "p", &nested(nest, n)).is_ok();
        let times = (1..=DEPTH).rev().find(|&n| load(n));
        let times = times.expect("once at least");
        let what = format!("{times} times {before}..{behind}");
        let text = nested(nest, times);
        let bound = (LOAD, LOAD_TIME);
        let again = || p.replace(Kind::Policy, "p", &text);
        measured(say, most, &what, bound, again).expect("as before");
        decide(say, most, &format!("{what}, a decision"), &p, "{}");
        let text = nested_most(nest);
        let what = format!("{before}..{behind}, as often as may be");
        let answer = measured(say, most, &what, bound, || p.load(Kind::Policy, "x", &text));
        assert!(matches!(answer, Err(Refused::Unreadable(_))), "{answer:?}");
    }
}

/// As many policies as fit; the largest request with them; and, with one less,
/// the load that takes most.
fn full_sets(say: Say<'_>, most: &mut Most) {
    let largest = filled(&long_names());
    let commas = words(&format!("{INSIDE}["), ",");
    let of_words = [
        ("records", records(WORDS)),
        ("numbers", flat(WORDS)),
        ("comparisons", comparisons()),
    ];
    for (what, text) in of_words {
        let mut p = warm();
        let before = COUNTED.inner().now();
        for n in 0.. {
            let load = || p.load(Kind::Policy, &n.to_string(), &text);
            let bound = (LOAD, LOAD_TIME);
            let answer = measured(say, most, &format!("{what}, {n}"), bound, load);
            if n > 0 && matches!(answer, Err(Refused::Full(_))) {
                break;
            }
            answer.expect("within the limits");
        }
        kept(say, what, &p, before);
        decide(say, most, &format!("{what}, and a request"), &p, &largest);
        assert!(p.remove("0"));
        let what = format!("{what}, and a bad load");
        let load = || p.load(Kind::Policy, "x", &commas);
        let answer = measured(say, most, &what, (LOAD, LOAD_TIME), load);
        assert!(matches!(answer, Err(Refused::Unreadable(_))), "{answer:?}");
    }

    let mut p = warm();
    let before = COUNTED.inner().now();
    let start = r#"permit(principal, action == Action::"b", resource == A::""#;
    let end = r#"");"#;
    let width = ALL_TEXT / POLICIES - start.len() - end.len();
    let all = || {
        (0..POLICIES).try_for_each(|n| {
            let text = format!("{start}{n:0>width$}{end}");
            p.load(Kind::Policy, &n.to_string(), &text)
        })
    };
    let bound = (TOGETHER, 4 * LOAD_TIME);
    measured(say, most, "512 policies", bound, all).expect("within the limits");
    kept(say, "512 policies", &p, before);
    decide(say, most, "512 policies, and a request", &p, &largest);
}

fn kept(say: Say<'_>, what: &str, p: &Policies, before: usize) {
    let kept = COUNTED.inner().now() - before;
    say(&format!("{what}: {:?}, which keep {kept}", p.sizes()));
    assert!(kept <= KEPT, "{what}: {kept} octets kept");
}

fn requests(say: Say<'_>, most: &mut Most) {
    let mut p = warm();
    p.load(Kind::Policy, "p", &chain(2))
        .expect("a short policy");
    for part in SHAPES.iter().copied().chain([&*long_names()]) {
        let name = part.get(..40).unwrap_or(part);
        decide(
            say,
            most,
            &format!("a request of {name}"),
            &p,
            &filled(part),
        );
    }
}

fn slow(say: Say<'_>, most: &mut Most, all: &[Slow]) {
    for slow in all {
        let mut p = warm();
        for (n, text) in slow.policies.iter().enumerate() {
            let answer = p.load(Kind::Policy, &n.to_string(), text);
            answer.unwrap_or_else(|e| panic!("{}: {e}", slow.name));
        }
        let request = request(context(&slow.context).expect("within the limits"));
        let bound = (REQUEST_HEAP, DECISION_TIME);
        measured(say, most, &slow.name, bound, || answer(&p, &request));
    }
}

/// From a request's octets, as they come, to the answer.
fn decide(say: Say<'_>, most: &mut Most, what: &str, p: &Policies, text: &str) {
    measured(say, most, what, (REQUEST_HEAP, DECISION_TIME), || {
        answer(p, &request(context(text).expect("within the limits")))
    });
}

fn request(context: Context) -> Request {
    let uid = |kind, id| EntityUid::from_type_name_and_id(kind, EntityId::new(id));
    let [user, action, document] = kinds();
    let (a, b, c) = (uid(user, "u0"), uid(action, "read"), uid(document, "d0"));
    Request::new(a, b, c, context, None).expect("no schema refuses it")
}

fn kinds() -> [EntityTypeName; 3] {
    #[expect(clippy::disallowed_methods, reason = "constants of this file")]
    ["User", "Action", "Document"].map(|kind| kind.parse().expect("a type's name"))
}

fn answer(p: &Policies, request: &Request) -> bool {
    let answer = Authorizer::new().is_authorized(request, p.set(), &Entities::empty());
    black_box(answer.decision()) == Decision::Allow
}

/// One decision with `n` short policies, of which one permits: the shortest,
/// the middle and the longest of 100. The shortest has least of the other
/// threads in it.
fn short(say: Say<'_>, n: usize) {
    let mut p = Policies::new();
    for i in 0..n {
        let text = format!(
            "permit(principal == User::\"u{i}\", action == Action::\"read\", resource)
             when {{ resource == Document::\"d{i}\" && context.level < 3 }};"
        );
        p.load(Kind::Policy, &i.to_string(), &text).expect("short");
    }
    let mut times: Vec<_> = (0..100)
        .map(|_| {
            let began = Instant::now();
            let request = request(context(r#"{"level":2}"#).expect("short"));
            assert!(answer(&p, &request));
            began.elapsed()
        })
        .collect();
    times.sort_unstable();
    let [first, middle, last] = [0, 50, 99].map(|i| times[i].as_micros());
    say(&format!(
        "a decision with {n} policies: {first} us at least, {middle} in the middle, {last} at most, of 100"
    ));
    assert!(times[50] <= SHORT_TIME, "{n} policies: {:?}", times[50]);
}
