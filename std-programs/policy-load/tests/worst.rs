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

#[path = "common/mod.rs"]
mod common;

use std::fmt::Write as _;
use std::hint::black_box;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

use aspis_authzen::MAX_VALUES;
use aspis_object_id::ObjectId;
use aspis_policy::{
    No, People,
    limits::{GROUP_LEVELS, MEMBERSHIPS, PARENT_LEVELS},
    parents::{Directory, Table},
    request,
};
use aspis_policy_load::question::NoQuestion;
use aspis_policy_load::schema::{ATTRIBUTE_NAME, scan};
use aspis_policy_load::templates::LINKS;
use aspis_policy_load::worst::{self, schemas, *};
use aspis_policy_load::{
    ALL_PARTS, ALL_TEXT, ALL_WORDS, DEPTH, Kind, POLICIES, Policies, REQUEST, Refused, Schemas,
    TEXT, Templates, VALUES, WORDS, context, count, shape,
};
use aspis_rt::heap::{Arenas, Clearing, Counted, ThreadPointer};
use aspis_rt::thread::{install_main_stack, stack_left};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, Request,
};
use common::realm::{self, Flat};

/// As the policy decision point's (`pdp/src/main.rs`).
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

/// What two templates take while they are compared, which are read anew, and
/// what 128 grants keep.
const NARROWS: usize = LOAD;
const LINKED: usize = 1_000_000;

/// The cases of C32, which have half of the stack: that is the margin.
const HALF: &[(&str, fn())] = &[
    ("all committed fragments", committed),
    ("fragments at the limits", fragments),
    ("strict validation, at the limits", validation),
    ("whether one template narrows another", narrowing),
    ("templates in full, and 128 grants", grants),
    ("the largest questions", questions),
    ("numbers that become names", numbers),
];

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
    let whole = ALL_WORDS / WORDS;
    let load = |p: &mut Policies, n: usize| p.load(Kind::Policy, &n.to_string(), text);
    let all = || (0..whole).try_for_each(|n| load(&mut p, n));
    measured("the full set", TOGETHER, all).unwrap();
    let kept = now() - before;
    say(&format!("    {:?}, which keep {kept} octets", p.sizes()));
    let of = p.sizes();
    assert!(
        of.words > ALL_WORDS - whole * 16 || of.parts > ALL_PARTS - whole * 4,
        "{of:?}"
    );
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

fn committed() {
    let texts = common::committed();
    let _first = warm();
    let schemas = joined("committed", &texts);
    drop(schemas);
}

fn joined(what: &str, texts: &[String]) -> Schemas {
    let texts: Vec<_> = texts.iter().map(|t| &**t).collect();
    let words: usize = texts.iter().map(|t| scan(t).unwrap().words).sum();
    let octets: usize = texts.iter().map(|t| t.len()).sum();
    let what = format!(
        "{what}, {} fragments, {octets} octets, {words} words",
        texts.len()
    );
    let before = now();
    let schemas = measured(&what, schemas::JOIN, || Schemas::join(texts)).unwrap();
    let kept = now() - before;
    assert!(
        kept <= schemas::JOINED,
        "{kept} octets, more than {}",
        schemas::JOINED
    );
    schemas
}

fn fragments() {
    let _first = warm();
    // Cedar makes its parser for schemas with the first.
    let _ = Schemas::join([schemas::BASE]);
    for (what, texts) in schemas::sets() {
        drop(joined(what, &texts));
    }
}

fn validation() {
    let _first = warm();
    let schemas = joined("to validate with", &schemas::to_validate());
    for (what, kind, text) in schemas::valid() {
        let what = format!("{what}, {kind:?}");
        let answer = measured(&what, schemas::VALIDATION, || schemas.validate(kind, &text));
        assert_eq!(answer, Ok(()));
    }
    for (what, text) in schemas::invalid() {
        let answer = measured(what, schemas::VALIDATION, || {
            schemas.validate(Kind::Policy, &text)
        });
        assert!(answer.is_err());
    }
}

fn narrowing() {
    let _first = warm();
    let schemas = joined("to compare with", &schemas::to_validate());
    for (what, lower, upper) in schemas::compared() {
        let compare =
            |lower: &str, upper: &str| measured(what, NARROWS, || schemas.narrows(lower, upper));
        assert_eq!(compare(&lower, &upper), Ok(false));
        assert_eq!(compare(&upper, &upper), Ok(true));
    }
    // The deepest of each sort, for the stack.
    for &(before, inner, behind) in NESTS {
        let text = |n: usize| {
            let (before, behind) = (before.repeat(n), behind.repeat(n));
            schemas::template(&format!("when {{ {before}{inner}{behind} }}"))
        };
        let compare = |n: &usize| schemas.narrows(&text(*n), &text(*n)) == Ok(true);
        let times = (1..=DEPTH).rev().find(compare);
        // Not all of them are valid, and each is gone through.
        let valid = schemas.validate(Kind::Template, &text(times.unwrap()));
        say(&format!(
            "    {before}: {times:?} times, {:?}",
            valid.is_ok()
        ));
    }
}

/// Half of the limits, by the texts that take most, and then all grants.
fn grants() {
    let _first = warm();
    let schemas = joined("the schema", &schemas::to_validate());
    let context = context(&filled(&long_names())).unwrap();
    // Each grant is for whoever asks, so each condition is evaluated.
    let grantee = schemas.entity("aspis.principal", "a").unwrap();
    let object = schemas.entity("a.b0", "b").unwrap();
    #[expect(clippy::disallowed_methods, reason = "a constant")]
    let action = "Action::\"b\"".parse().unwrap();
    let request = Request::new(grantee.clone(), action, object.clone(), context, None).unwrap();
    let head =
        "permit(principal in ?principal, action in [Action::\"b\"], resource in ?resource) when { ";
    for (what, text) in [
        ("records", records(WORDS - 16)),
        ("lists", flat(WORDS - 16)),
        ("comparisons", comparisons()),
    ] {
        let text = text.replace(INSIDE, head);
        let mut templates = Templates::new();
        let mut n = 0;
        measured(what, KEPT / 2, || {
            while templates.load(&n.to_string(), &text).is_ok() {
                n += 1;
            }
        });
        let link = |i: usize, templates: &mut Templates| {
            let (grantee, object) = (grantee.clone(), object.clone());
            templates.link(&(i % n).to_string(), &format!("grant {i}"), grantee, object)
        };
        measured(&format!("{LINKS} grants for {n} templates"), LINKED, || {
            (0..LINKS).try_for_each(|i| link(i, &mut templates))
        })
        .unwrap();
        let said = measured("a decision", REQUEST_HEAP, || {
            templates.ask(&request, &Entities::empty())
        });
        // Each is a list, for which Cedar has an error.
        assert_eq!(said.errors, LINKS);
        measured("without them", 100_000, || templates.unlink_all());
    }
}

/// People in as many groups as the limits let there be, 8 levels up, an object
/// 64 levels down, and an attribute with all the values that are left. From
/// the request's text to Cedar's answer.
fn questions() {
    let p = {
        let mut p = warm();
        let all = "permit(principal, action, resource) when { principal in resource.teams };";
        p.load(Kind::Policy, "p", all).unwrap();
        p
    };
    // The longer name is one that a `SmolStr` doesn't hold itself.
    let (short, long) = ("a", "a".repeat(24));
    let nested = |name: &str| format!("{{{name}: ").repeat(7) + "Long" + &"}".repeat(7);
    let kinds = format!(
        "namespace a {{ entity dir in [a::dir]; entity thing in [a::dir] = {{
            people: Set<aspis::principal>, teams: Set<aspis::group>,
            more?: Set<{}>, long?: Set<{}>
        }}; }}",
        nested(short),
        nested(&long)
    );
    let action = "namespace aspis { action \"a.b/1/look\" appliesTo {
        principal: [aspis::principal], resource: [a::thing], context: aspis::Context
    }; }";
    let schemas = joined("the schema", &[schemas::BASE.into(), kinds, action.into()]);
    let mut table = Table::new();
    for n in 1..=PARENT_LEVELS as u64 {
        let parent = (n < PARENT_LEVELS as u64).then(|| realm::object(n + 1));
        table.put(
            realm::object(n),
            &Directory {
                kind: "a.dir",
                parent,
            },
        );
    }
    // Each group is in all of the next level.
    for (people, wide, name) in [
        (1, 1, short),
        (1, 1, &long),
        (60, 16, short),
        (60, 16, &long),
        (330, 3, short),
        (440, 1, short),
    ] {
        let group = |level: u64, n: u64| realm::group(1 + 100 * level + n);
        let mut tree = Flat::default();
        for level in 0..GROUP_LEVELS as u64 {
            let next = (0..wide).map(|n| group(level + 1, n));
            let above: Vec<_> = next.filter(|_| level + 1 < GROUP_LEVELS as u64).collect();
            for n in 0..wide {
                tree.put(realm::group_record(group(level, n), &above));
            }
        }
        let named = |kind: &str, id: ObjectId| format!("{{\"type\":\"{kind}\",\"id\":\"{id}\"}}");
        let mut list = Vec::new();
        for n in 0..people {
            let person = realm::person(n);
            tree.put(realm::active(person, &[group(0, n % wide)]));
            list.push(named("aspis.principal", person));
        }
        let text = |number: usize| {
            // Each differs, or a set would have it once.
            let open = format!("{{\"{name}\":").repeat(7);
            let nested = |n: usize| format!("{open}{n}{}", "}".repeat(7));
            let more = if name == short { "more" } else { "long" };
            let list = list.join(",");
            let all: Vec<_> = (0..number).map(nested).collect();
            format!(
                r#"{{"subject":{},"action":{{"name":"a.b/1/look"}},"resource":{{"type":"a.thing","id":"{}","properties":{{"@parents":[{}],"people":[{}],"teams":[{}],"{more}":[{}]}}}},"context":{{"aspis":{{"channel":"local"}}}}}}"#,
                named("aspis.principal", realm::person(0)),
                realm::object(0),
                named("a.dir", realm::object(1)),
                list,
                named("aspis.group", group(GROUP_LEVELS as u64 - 1, 0)),
                all.join(","),
            )
        };
        let fits = |n: &usize| request::evaluate(&text(*n)).is_ok();
        let text = text((0..VALUES / 8).rev().find(fits).unwrap());
        let what = format!(
            "{people} people, {wide} groups wide, names of {}, {} octets",
            name.len(),
            text.len()
        );
        let (memberships, decision) = measured(&what, REQUEST_HEAP, || {
            let read = request::evaluate(&text).unwrap();
            let mut people = People::new(&tree);
            let q = schemas
                .question(
                    &mut people,
                    &read.subject,
                    &read.context,
                    &read.question,
                    &table,
                )
                .unwrap();
            assert_eq!(q.above.len(), PARENT_LEVELS);
            let of = people.principals().map(|p| p.all.len()).sum::<usize>();
            let answer = Authorizer::new().is_authorized(&q.request, p.set(), &q.entities);
            assert_eq!(answer.diagnostics().errors().count(), 0);
            (of, answer.decision())
        });
        say(&format!(
            "    {memberships} memberships, {:?}",
            shape(&text)
        ));
        // The team is the group at the top.
        assert_eq!(decision, Decision::Allow);
        assert!(memberships <= MEMBERSHIPS);
    }
}

/// Numbers for which the schema has names, as many as fit: each is a few
/// octets of the request, and becomes one name or 64 that are as long as names
/// may be.
fn numbers() {
    let p = {
        let mut p = warm();
        // Goes over all of them.
        let all = "permit(principal, action, resource) when { \
            resource has flags && resource.flags.containsAll(resource.flags) || \
            resource has lists && resource.lists.containsAll(resource.lists) || \
            resource has values && resource.values.containsAll(resource.values) };";
        p.load(Kind::Policy, "p", all).unwrap();
        p
    };
    let name = |n: usize| format!("{n:x<width$}", width = ATTRIBUTE_NAME - 1);
    let pair = |number: u64, n: usize| format!("{number}=v{}", name(n));
    let bits: Vec<_> = (0..64).map(|n| pair(1 << n, n)).collect();
    let bits = bits.join(",");
    // As many as one text has room for.
    let several = 550;
    let several_named: Vec<_> = (0..several).map(|n| pair(n as u64, n)).collect();
    let kinds = format!(
        "namespace a {{ entity thing = {{
            @flags(\"{bits}\") flags?: Set<String>,
            @flags(\"{bits}\") lists?: Set<Set<String>>,
            @values(\"{}\") values?: Set<Set<String>>
        }}; }}",
        several_named.join(",")
    );
    let action = "namespace aspis { action \"a.b/1/look\" appliesTo {
        principal: [aspis::principal], resource: [a::thing], context: aspis::Context
    }; }";
    let schemas = joined("the schema", &[schemas::BASE.into(), kinds, action.into()]);
    let mut tree = Flat::default();
    tree.put(realm::active(realm::person(0), &[]));

    let every = |n: usize| vec![format!("\"@{}\"", u64::MAX); n].join(",");
    // Each without another flag or two, so that no two are the same.
    let without = |n: usize| {
        let bits = (n % 64, (n / 64 + n) % 64);
        format!("[\"@{}\"]", !((1u64 << bits.0) | (1 << bits.1)))
    };
    let lists = |n: usize| (0..n).map(without).collect::<Vec<_>>().join(",");
    // Lists of all values but one, and the rest.
    let values = |n: usize| {
        let all: Vec<_> = (0..n).collect();
        let list = |(k, of): (usize, &[usize])| {
            let of = of.iter().filter(|i| *i % several != k);
            let of: Vec<_> = of.map(|i| format!("\"@{}\"", i % several)).collect();
            format!("[{}]", of.join(","))
        };
        let all: Vec<_> = all.chunks(several).enumerate().map(list).collect();
        all.join(",")
    };
    // What the limit for names lets through, and what it refuses.
    let few = MAX_VALUES / 64 - 1;
    let all = VALUES;
    for (what, attribute, list, most, taken) in [
        (
            "flags",
            "flags",
            &every as &dyn Fn(usize) -> String,
            all,
            true,
        ),
        ("lists of flags", "lists", &lists, few, true),
        ("lists of flags, in full", "lists", &lists, all, false),
        ("lists of values", "values", &values, all, true),
    ] {
        let text = |n: usize| {
            format!(
                r#"{{"subject":{{"type":"aspis.principal","id":"{}"}},"action":{{"name":"a.b/1/look"}},"resource":{{"type":"a.thing","id":"{}","properties":{{"{attribute}":[{}]}}}},"context":{{"aspis":{{"channel":"local"}}}}}}"#,
                realm::person(0),
                realm::object(0),
                list(n)
            )
        };
        let fits = |n: &usize| request::evaluate(&text(*n)).is_ok();
        let n = (0..=most).rev().find(fits).unwrap();
        let text = text(n);
        let what = format!("{n} {what}, {} octets", text.len());
        let table = Table::new();
        let decision = measured(&what, REQUEST_HEAP, || {
            let read = request::evaluate(&text).unwrap();
            let mut people = People::new(&tree);
            let q = schemas.question(
                &mut people,
                &read.subject,
                &read.context,
                &read.question,
                &table,
            );
            q.map(|q| {
                let answer = Authorizer::new().is_authorized(&q.request, p.set(), &q.entities);
                assert_eq!(answer.diagnostics().errors().count(), 0);
                answer.decision()
            })
        });
        let want = match taken {
            true => Ok(Decision::Allow),
            false => Err(NoQuestion::No(No::Limit)),
        };
        assert_eq!(decision, want);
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
        CASES.iter().chain(HALF).nth(n).unwrap().1();
        return ExitCode::SUCCESS;
    }
    let me = std::env::current_exe().unwrap();
    let mut failed = 0;
    // For measuring: `worst KIB CASE` runs one case with another stack.
    let one: Option<(usize, usize)> = arguments_of();
    for (n, (name, _)) in CASES.iter().chain(HALF).enumerate() {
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
    let cases = CASES.len() + HALF.len();
    say(&format!("{cases} cases, {failed} failed"));
    ExitCode::from(u8::from(failed != 0))
}
