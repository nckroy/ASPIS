// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long the pieces of a call take at their limits (ADR 0092, proposed,
//! rule 12). Cedar can't be stopped inside one, so the longest is how late a
//! caller may hear that its time is up.
//!
//! **The slowest static policy that strict validation accepts** is searched for
//! here, with the committed fragments and with fragments at their limits, each
//! with the largest request that they let through. Nothing proves that there
//! is no slower one.
//!
//! The last cases have the realms of the boot tests `pdp-sizes` and
//! `pdp-times`: their texts are those that the searches here find, and their
//! questions take what is asked for here.
//!
//! As `worst` of `aspis-policy-load`, it is a program of its own that starts
//! itself for each case, with ASPIS's own heap and half of a program's stack.
//! `slow CASE` runs one.

mod common;
mod heap;
#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "another workspace's helpers: they parse numbers, and print seeds"
)]
#[path = "../../../crates/tree-replica/tests/common/mod.rs"]
mod replica;
/// What the boot test `pdp-times` runs.
#[path = "../../pdp/src/times.rs"]
mod times;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    num::NonZeroU64,
    process::{Command, ExitCode},
    time::{Duration, Instant},
};

use aspis_pdp::{At, End, Look, Piece, Rules};
use aspis_policy::{
    limits::{OBJECT_GRANTS, PASSED_ON},
    parents::{Directory, Table},
    request,
    roles::{Managed, Role},
    shipped::SHIPPED,
};
use aspis_policy_load::{
    Kind, Policies, Refused, Schemas, TEXT, Templates, WORDS,
    ask::{Asking, Verdict, verdict},
    tree::{Building, STATICS, Statics, Step},
    worst::{self, schemas},
};
use aspis_rt::{
    heap::{Arenas, Clearing, Counted, ThreadPointer},
    thread::install_main_stack,
};
use aspis_test_tree::{
    largest::LARGEST,
    texts::{self as recipes, Fill},
    worlds::{self, World as Boots},
};
use aspis_tree::Hash;
use common::{shared::realm::Flat, *};

/// The policy programs' heap, less what has to stay free of it ([`heap`]).
const HEAP: usize = heap::WHOLE - heap::FREE;
const STACK: usize = 512 << 10;
/// For one case. They take seconds here.
const LIMIT_OF_A_CASE: Duration = Duration::from_secs(300);
/// **What one piece may take on the development Mac.** A millisecond there is up
/// to 38 on QEMU at a small share, and four times that on a slow host.
const PIECE: Duration = Duration::from_millis(60);
/// What this test holds a piece to, since a host may be four times as slow.
const BOUND: Duration = Duration::from_millis(4 * 60);

/// What one call may take of the heap, with everything at its limits and an
/// empty cache of templates, which it fills. A walk through the trees of these
/// cases copies a list of all records, up to 3.5 MB, and a replica's doesn't.
/// So [`heap`] says what the program's heap has to have, and running out of it
/// ends the process.
const HEAP_OF_A_CALL: usize = 9_000_000;

#[global_allocator]
static ALLOCATOR: Clearing<Counted<Arenas<ThreadPointer, HEAP, 0>>> =
    Clearing::new(Counted::new(Arenas::new()));

/// The octets of stack behind [`STACK`]: for what isn't measured. The boots'
/// cases make signatures, which take most of 1 MiB in a build like this.
const BEHIND: usize = 4 << 20;

const CASES: &[(&str, fn())] = &[
    ("policies, with the committed fragments", committed),
    ("policies, with fragments at their limits: strings", strings),
    ("the same: lists of objects", objects),
    ("the same: lists and strings", both),
    ("the same: large objects", large),
    ("the same: principals and groups", people),
    ("the static set, one text at a time", building),
    ("the schemas, joined", joined),
    ("a question at its limits", || question(Grants::None)),
    ("the same, with the most grants, by one template", || {
        question(Grants::Alike)
    }),
    ("the same, each by a template of its own", || {
        question(Grants::Different)
    }),
    ("an object with 1,024 grants", || grants(1, 64)),
    ("the same, with large templates", || grants(1, 7_600)),
    ("16 such objects above one another", || grants(16, 64)),
    (
        "templates at their limits: loads and comparisons",
        templates,
    ),
    ("an administrator beside slow policies", administrator),
    ("a page of 64 principals", page),
    ("64 ordinary questions", ordinary),
    ("a whole program, with many templates", || {
        heap::at_its_limits(heap::Fill::Many)
    }),
    ("the same, with large templates", || {
        heap::at_its_limits(heap::Fill::Large)
    }),
    ("the boots' texts", texts),
    ("the boots' questions", || times::run(&METER)),
    ("the boots' full trees", || {
        times::ask(&METER, Boots::Full(Fill::Large));
    }),
    ("the same, with many templates", || {
        times::ask(&METER, Boots::Full(Fill::Many));
    }),
];

const METER: times::Meter<'static> = times::Meter {
    say: &|line| say(&format!("    {line}")),
    start: || ALLOCATOR.inner().start(),
    most: || ALLOCATOR.inner().most(),
    piece: BOUND,
    // The slowest template takes 0.3 s on the development Mac.
    text: Duration::from_secs(2),
};

#[expect(clippy::print_stdout, reason = "a test program, on a host")]
fn say(line: &str) {
    println!("{line}");
}

fn ms(time: Duration) -> f64 {
    time.as_micros() as f64 / 1_000.0
}

/// The clock itself. It keeps the longest time between two looks, for each
/// piece that the first of them began.
struct Real {
    start: Instant,
    last: Cell<(Piece, Instant)>,
    longest: RefCell<BTreeMap<Piece, (Duration, usize)>>,
}

impl Real {
    fn new() -> Self {
        let start = Instant::now();
        Self {
            start,
            last: Cell::new((Piece::Read, start)),
            longest: RefCell::default(),
        }
    }

    fn show(&self, what: &str) -> Duration {
        let took = self.start.elapsed();
        self.next(Piece::Read);
        say(&format!("    {what}: {:.2} ms in all", ms(took)));
        let mut most = Duration::ZERO;
        for (piece, (time, n)) in self.longest.borrow().iter() {
            say(&format!(
                "        {piece:?}: {n} times, {:.2} ms at most",
                ms(*time)
            ));
            most = most.max(*time);
        }
        held(what, most);
        most
    }

    fn next(&self, piece: Piece) {
        let now = Instant::now();
        let (of, since) = self.last.replace((piece, now));
        let mut all = self.longest.borrow_mut();
        let one = all.entry(of).or_default();
        one.0 = one.0.max(now - since);
        one.1 += 1;
    }
}

impl Look for Real {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn deadline(&self) -> Option<Duration> {
        None
    }

    fn begins(&self, piece: Piece) {
        self.next(piece);
    }
}

fn held(what: &str, piece: Duration) {
    if piece > PIECE {
        say(&format!("        OVER {PIECE:?}: {what}"));
    }
    assert!(piece <= BOUND, "{what}: {piece:?} in one piece");
}

/// A realm that asks with the real clock.
struct Timed {
    tree: Flat,
    parents: Table,
    role: Role<'static>,
    rules: Rules,
}

impl Timed {
    fn ask(&mut self, what: &str, method: Method, request: &str) -> Result<String, End> {
        self.tell(what, method, request).0
    }

    fn tell(&mut self, what: &str, method: Method, text: &str) -> (Result<String, End>, Duration) {
        let clock = Real::new();
        let at = At {
            records: &self.tree,
            epoch: NonZeroU64::new(EPOCH).unwrap(),
            parents: &self.parents,
            date: Some(NOW),
            role: &self.role,
            look: &clock,
        };
        let before = ALLOCATOR.inner().start();
        let answer = method(&mut self.rules, &at, text);
        let took = clock.start.elapsed();
        let heap = ALLOCATOR.inner().most() - before;
        clock.show(what);
        say(&format!("        {heap} octets of heap at most"));
        assert!(heap <= HEAP_OF_A_CALL, "{what}: {heap} octets");
        (answer, took)
    }
}

/// What a slow policy needs: fragments, the attributes that a request can give
/// an object of them, and conditions over these.
struct World {
    schemas: Schemas,
    tree: Flat,
    kind: &'static str,
    action: &'static str,
}

impl World {
    fn new(texts: &[String], kind: &'static str, action: &'static str) -> Self {
        let schemas = Schemas::join(texts.iter().map(|t| &**t)).unwrap();
        let mut tree = Flat::default();
        tree.put(active(person(1), &[group(1)]))
            .put(group_record(group(1), &[]));
        for n in 2..=2_000 {
            tree.put(active(person(n), &[]));
        }
        Self {
            schemas,
            tree,
            kind,
            action,
        }
    }

    fn request(&self, properties: &str, claims: &str) -> String {
        format!(
            r#"{{"subject":{},"action":{{"name":"{}"}},"resource":{{"type":"{}","id":"{}","properties":{{{properties}}}}},"context":{{"aspis":{{"channel":"local"{claims}}}}}}}"#,
            entity("aspis.principal", person(1)),
            self.action,
            self.kind,
            object(1),
        )
    }

    /// The slowest of these conditions, each as often in one text as fits, and a
    /// set of the slowest texts.
    fn slowest(&self, name: &str, guard: &str, request: &str, conditions: &[String]) -> Duration {
        let read = request::evaluate(request).unwrap();
        let mut people = aspis_policy::People::new(&self.tree);
        let table = Table::new();
        let question = self
            .schemas
            .question(
                &mut people,
                &read.subject,
                &read.context,
                &read.question,
                &table,
            )
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let asking = Asking::new(&question.request, &question.entities);
        let time = |set: &Policies| {
            // The least of three: other programs run beside this one.
            let once = |_| {
                let mut asked = 0;
                let start = Instant::now();
                let said = verdict(set.set(), &asking, &mut || {
                    asked += 1;
                    Ok::<(), ()>(())
                });
                let took = start.elapsed();
                assert!(!matches!(said, Ok(Verdict::Denied(_))), "{name}: {said:?}");
                assert_eq!(asked, set.sizes().policies);
                took
            };
            (0..3).map(once).min().unwrap()
        };
        let mut slowest = (Duration::ZERO, String::new(), String::new());
        let none = "1 == 2".to_string();
        // With what a text may have but once as well.
        let firsts = conditions.iter().filter(|c| has_once(c)).chain([&none]);
        for first in firsts {
            for more in conditions {
                for doubled in [false, true] {
                    let Some(text) = in_full(guard, first, more, doubled) else {
                        continue;
                    };
                    let valid = self.schemas.validate(Kind::Policy, &text);
                    assert_eq!(valid, Ok(()), "{name}: {more}");
                    let mut one = Policies::new();
                    one.load(Kind::Policy, "p", &text).unwrap();
                    let took = time(&one);
                    if took > slowest.0 {
                        slowest = (took, text, format!("{first:.60} | {more:.60} | {doubled}"));
                    }
                }
            }
        }
        let (one, text, condition) = slowest;
        let mut set = Policies::new();
        while set.sizes().policies < STATICS
            && set
                .load(Kind::Policy, &set.sizes().policies.to_string(), &text)
                .is_ok()
        {}
        let size = set.sizes();
        say(&format!(
            "    {name}, {} octets: {:.2} ms for one text, {:.2} ms for {} of them; `{condition}`",
            request.len(),
            ms(one),
            ms(time(&set)),
            size.policies
        ));
        held(name, one);
        one
    }
}

/// Whether a text may have this once, or little more, by the limits for lists
/// and patterns.
fn has_once(condition: &str) -> bool {
    condition.contains("z:") && condition.matches("z:").count() > 8 || condition.len() > 400
}

/// A policy with `first`, and with `more` as often as the limits let it, as the
/// fields of an object, which Cedar evaluates to its end. A list would do, but
/// for the limit of what may stand in one. If it is `doubled`, that is in what
/// Cedar evaluates twice, which takes fewer words.
fn in_full(guard: &str, first: &str, more: &str, doubled: bool) -> Option<String> {
    let text = |n: usize| {
        let fields: Vec<_> = (0..n).map(|i| format!("a{i}:{more}")).collect();
        let all = format!("{{b:{first},{}}}.b", fields.join(","));
        let inside = if doubled {
            format!(
                "(if {all} then principal else principal) is aspis::principal in aspis::group::\"a\""
            )
        } else {
            all
        };
        format!("permit (principal, action, resource) when {{ {guard} && ({inside}) }};")
    };
    let fits = |n: usize| Policies::new().load(Kind::Policy, "p", &text(n)).is_ok();
    let (mut low, mut high) = (0, 1_000);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if fits(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    (low > 0).then(|| text(low))
}

/// The conditions that go over all of a list, or of two.
fn over(a: &str, b: &str) -> Vec<String> {
    let mut all: Vec<_> = [
        format!("{a}.containsAll({a})"),
        format!("{a}.containsAll({b})"),
        format!("{a}.containsAny({b})"),
        format!("{a}=={a}"),
        format!("{a}=={b}"),
        format!("{a}!={b}"),
        format!("[{a},{b}].contains({b})"),
        format!("{a}.isEmpty()"),
    ]
    .into();
    all.extend(sorted(a));
    all
}

/// Objects that differ only behind all of the value, which Cedar sorts.
fn sorted(value: &str) -> Vec<String> {
    let list = |n: usize| {
        let one = |i: usize| format!("{{a:{value},z:{}}}", (i * 7_919 + 13) % 10_007);
        format!(
            "[{}].isEmpty()",
            (0..n).map(one).collect::<Vec<_>>().join(",")
        )
    };
    vec![list(2), list(8), list(32)]
}

fn patterns(string: &str) -> Vec<String> {
    let long = |n: usize| format!("{string} like \"*{}c\"", "a".repeat(n));
    vec![
        long(aspis_policy_load::PATTERNS - 2),
        long(aspis_policy_load::PATTERNS / 2 - 2),
        long(30),
        format!("{string} like \"*c\""),
        format!("{string} like \"******c\""),
        format!("{string} like \"*a*a*a*a*a*a*c\""),
    ]
}

/// As many as fit into a request, of what `member` makes from a number.
fn filled(fits: impl Fn(&str) -> bool, member: impl Fn(usize) -> String) -> String {
    let text = |n: usize| (0..n).map(&member).collect::<Vec<_>>().join(",");
    let (mut low, mut high) = (0, 4_000);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if fits(&text(middle)) {
            low = middle
        } else {
            high = middle
        }
    }
    assert!(low > 0);
    text(low)
}

/// What a request can hold with the fragments that are committed: a token is
/// the largest thing.
fn committed() {
    let world = World::new(
        &shared::committed(),
        "aspis.directory",
        "aspis.catalog/1/discover",
    );
    let guard = "context has token";
    let claims = |iss: &str, scopes: &str| {
        format!(r#","token":{{"iss":"{iss}","scopes":[{scopes}],"exp":"2000"}}"#)
    };
    let request = |iss: &str, scopes: &str| world.request("", &claims(iss, scopes));
    let takes = |scopes: &str| request::evaluate(&request("a", scopes)).is_ok();
    let scopes = "context.token.scopes";
    let mut all = over(scopes, "context.action_scopes");
    all.extend(
        over("context.token", "context.token")
            .into_iter()
            .filter(|c| c.contains("==") || c.contains('{')),
    );
    all.push(format!("{scopes}.contains(\"a\")"));
    for width in [4, 23, 200] {
        let text = filled(takes, |n| format!("\"{n:a>width$}\""));
        world.slowest(
            &format!("scopes of {width}"),
            guard,
            &request("a", &text),
            &all,
        );
    }
    let long = (0..)
        .map(|n| 4_096 - n)
        .find(|n| request::evaluate(&request(&"a".repeat(*n), "")).is_ok());
    let issuer = "a".repeat(long.unwrap());
    world.slowest(
        "an issuer",
        guard,
        &request(&issuer, ""),
        &patterns("context.token.iss"),
    );
}

/// The levels that one attribute may nest, less the list and the attribute.
const NESTED: usize = 6;

/// A value's text, from its number.
type Make<'f> = &'f dyn Fn(usize) -> String;

/// A type of an object, `times` of `inner` with 64 fields each.
fn fields(times: usize, inner: &str) -> String {
    let all = |n: usize, of: &str| {
        let one = |n: usize| format!("f{n}: {of}");
        format!("{{{}}}", (0..n).map(one).collect::<Vec<_>>().join(", "))
    };
    all(times, &all(64, inner))
}

/// The value that [`fields`] is the type of, with `value` for `inner`.
fn values(times: usize, value: Make<'_>) -> String {
    let all = |n: usize, of: Make<'_>| {
        let one = |n: usize| format!("\"f{n}\":{}", of(n));
        format!("{{{}}}", (0..n).map(one).collect::<Vec<_>>().join(","))
    };
    all(times, &|n| all(64, &|i| value(64 * n + i)))
}

fn nested(name: &str, inner: &str) -> String {
    format!("{{\"{name}\": ").repeat(NESTED) + inner + &"}".repeat(NESTED)
}

/// Fragments that have a thing with these attributes, and the others at their
/// limits.
fn world_with(attributes: &str) -> World {
    let kinds = format!(
        "namespace a {{ entity thing in [a::dir] = {{ {attributes} }}; entity dir in [a::dir]; }}"
    );
    let action = "namespace aspis { action \"a.b/1/look\" appliesTo {
        principal: [aspis::principal], resource: [a::thing], context: aspis::Context
    }; }";
    let mut texts: Vec<String> = vec![schemas::BASE.into(), kinds, action.into()];
    for n in 0.. {
        let more: String = (0..100).map(|i| format!("entity e{i};")).collect();
        texts.push(format!("namespace z{n} {{ {more} }}"));
        if Schemas::join(texts.iter().map(|t| &**t)).is_err() {
            texts.pop();
            break;
        }
    }
    World::new(&texts, "a.thing", "a.b/1/look")
}

fn has(names: &[&str]) -> String {
    let all = names.iter().map(|n| format!("resource has {n}"));
    all.collect::<Vec<_>>().join(" && ")
}

fn takes(world: &World, properties: &str) -> bool {
    request::evaluate(&world.request(properties, "")).is_ok()
}

/// One list that has everything, and two that are the same or differ at the
/// end.
fn lists(of: &str, member: Make<'_>) {
    let world = world_with(&format!("a?: Set<{of}>, b?: Set<{of}>"));
    let (a, b) = ("resource.a", "resource.b");
    let of = format!("lists of {of:.40}");
    let one = |t: &str| format!("\"a\":[{t}]");
    let all = filled(|t| takes(&world, &one(t)), member);
    let request = world.request(&one(&all), "");
    world.slowest(&format!("{of}, one"), &has(&["a"]), &request, &over(a, a));
    for (what, last) in [("the same", None), ("another end", Some(5_000))] {
        let two = |t: &str| {
            let end = last.map(|n| format!(",{}", member(n))).unwrap_or_default();
            format!("\"a\":[{t}],\"b\":[{t}{end}]")
        };
        let half = filled(|t| takes(&world, &two(t)), member);
        let request = world.request(&two(&half), "");
        world.slowest(
            &format!("{of}, two, {what}"),
            &has(&["a", "b"]),
            &request,
            &over(a, b),
        );
    }
}

fn strings() {
    let world = world_with("s?: String");
    let property = |n: usize| format!("\"s\":\"{}\"", "a".repeat(n));
    let most = (0..4_096).rev().find(|n| takes(&world, &property(*n)));
    let request = world.request(&property(most.unwrap()), "");
    world.slowest("a string", &has(&["s"]), &request, &patterns("resource.s"));
    lists("Long", &|n| n.to_string());
    lists("String", &|n| format!("\"{n:a>4}\""));
    lists("String", &|n| format!("\"{n:a>23}\""));
    lists("Set<Long>", &|n| format!("[{n}]"));
}

/// The slowest of all: a list, sorted once and gone over again and again, and
/// the longest pattern over the longest string.
fn both() {
    let string = "a".repeat(4_000);
    for levels in [0, 1, 2, 4, NESTED] {
        let nest = |inner: &str| "{\"b\":".repeat(levels) + inner + &"}".repeat(levels);
        let world = world_with(&format!("s?: String, a?: Set<{}>", nest("Long")));
        let whole = |t: &str| format!("\"s\":\"{string}\",\"a\":[{t}]");
        let all = filled(|t| takes(&world, &whole(t)), |n| nest(&n.to_string()));
        let request = world.request(&whole(&all), "");
        let mut conditions = over("resource.a", "resource.a");
        conditions.push(patterns("resource.s").swap_remove(0));
        // Both of what a text may have once.
        let sorts = sorted("resource.a").swap_remove(2);
        conditions.push(format!("({} || {sorts})", conditions[conditions.len() - 1]));
        let what = format!("a string, and a list of objects {levels} deep");
        world.slowest(&what, &has(&["s", "a"]), &request, &conditions);
    }
}

fn objects() {
    for name in ["b".into(), "a".repeat(23)] {
        lists(&nested(&name, "Long"), &|n| nested(&name, &n.to_string()));
    }
}

/// Few objects, each as large as a fragment can declare it.
fn large() {
    let deep = nested("b", "Long");
    let deeper = |n: usize| nested("b", &n.to_string());
    let plain = |n: usize| n.to_string();
    let a = "resource.a";
    let sorts: [(&str, &str, usize, Make<'_>); 2] =
        [("wide", "Long", 12, &plain), ("deep", &deep, 2, &deeper)];
    for (what, inner, times, value) in sorts {
        // One takes all of a fragment's words, and two half each.
        let world = world_with(&format!("a?: {}", fields(times, inner)));
        let request = world.request(&format!("\"a\":{}", values(times, value)), "");
        let mut all = vec![
            format!("{a}=={a}"),
            format!("[{a}].contains({a})"),
            format!("[{a}].containsAll([{a}])"),
        ];
        all.extend(sorted(a));
        world.slowest(&format!("one {what} object"), &has(&["a"]), &request, &all);

        let world = world_with(&format!("a?: Set<{}>", fields(times, inner)));
        let request = world.request(&format!("\"a\":[{}]", values(times, value)), "");
        world.slowest(
            &format!("a list of one {what} object"),
            &has(&["a"]),
            &request,
            &over(a, a),
        );

        let of = fields(times / 2, inner);
        let one = values(times / 2, value);
        let other = values(times / 2, &|n| {
            value(if n == times * 32 - 1 { 9_999 } else { n })
        });
        for (same, other) in [("the same", &one), ("another end", &other)] {
            let world = world_with(&format!("a?: {of}, b?: {of}"));
            let request = world.request(&format!("\"a\":{one},\"b\":{other}"), "");
            let b = "resource.b";
            let all = [
                format!("{a}=={b}"),
                format!("[{a}].containsAll([{b}])"),
                format!("[{a},{b}].isEmpty()"),
                format!("[{a},{b},{a},{b}].isEmpty()"),
            ];
            let what = format!("two {what} objects, {same}");
            world.slowest(&what, &has(&["a", "b"]), &request, &all);
        }
        let world = world_with(&format!("a?: Set<{of}>, b?: Set<{of}>"));
        let request = world.request(&format!("\"a\":[{one}],\"b\":[{one}]"), "");
        let what = format!("two lists of one {what} object");
        world.slowest(&what, &has(&["a", "b"]), &request, &over(a, "resource.b"));
    }
}

fn people() {
    let world = world_with("a?: Set<aspis::principal>, b?: Set<aspis::group>");
    // Each has a record that an answer rests on, so there are fewer.
    let resolves = |properties: &str| {
        let text = world.request(properties, "");
        let Ok(read) = request::evaluate(&text) else {
            return false;
        };
        let mut people = aspis_policy::People::new(&world.tree);
        let (context, question) = (&read.context, &read.question);
        let table = Table::new();
        let made = world
            .schemas
            .question(&mut people, &read.subject, context, question, &table);
        made.is_ok()
    };
    let member = |n: usize| entity("aspis.principal", person(1 + n as u64)).to_string();
    let team = entity("aspis.group", group(1)).to_string();
    let whole = |t: &str| format!("\"a\":[{t}],\"b\":[{team}]");
    let one = filled(|t| resolves(&whole(t)), member);
    say(&format!("    {} people", one.matches("type").count()));
    let mut all = over("resource.a", "resource.a");
    all.push("principal in resource.a".into());
    all.push("principal in resource.b".into());
    all.push("resource.a.contains(principal)".into());
    let request = world.request(&whole(&one), "");
    world.slowest("people", &has(&["a", "b"]), &request, &all);
}

/// The set that takes longest to read: each step is a piece of its own, while
/// the server goes on to answer nobody. **A text that Cedar refuses takes
/// longest.** The policy service writes none, and the set ends with it.
fn building() {
    let junk = |open: &str, times: usize, more: &str| {
        worst::words(&format!("{}{}", worst::INSIDE, open.repeat(times)), more)
    };
    for (what, text) in [
        ("open brackets, then numbers", junk("(", 480, "1 ")),
        ("fewer of them", junk("(", 250, "1 ")),
        ("open lists", junk("[1,", 120, ") ")),
        ("open objects", junk("{a:", 120, ") ")),
        ("open conditions", junk("(if a then b else ", 60, ", ")),
        ("the same, more", junk("(if a then b else ", 90, ", ")),
        ("without brackets", junk("if ", 480, "1 ")),
    ] {
        let start = Instant::now();
        let answer = Policies::new().load(Kind::Policy, "p", &text);
        let took = start.elapsed();
        assert!(matches!(answer, Err(Refused::Unreadable(_))), "{answer:?}");
        say(&format!("    refused, {what}: {:.2} ms", ms(took)));
        held(what, took);
    }
    let texts = [
        ("numbers", worst::flat(WORDS)),
        ("records", worst::records(WORDS)),
        ("comparisons", worst::comparisons()),
        ("short ones", worst::chain(2)),
        (
            "a long string",
            format!(
                "permit (principal, action, resource) when {{ \"{}\" == \"b\" }};",
                "a".repeat(4_000)
            ),
        ),
        (
            "long comments",
            format!(
                "//{}\npermit (principal, action, resource);",
                "a".repeat(TEXT - 100)
            ),
        ),
    ];
    for (what, text) in texts {
        let mut tree = Flat::default();
        let n = worst::a_set(&text).len().min(STATICS);
        for i in 0..n {
            tree.put(policy(&format!("p{i}"), &text));
        }
        let start = Instant::now();
        let mut building = Building::begin(&tree).unwrap();
        let mut most = start.elapsed();
        let mut steps = 0;
        let set = loop {
            let start = Instant::now();
            let step = building.step(&tree).unwrap();
            most = most.max(start.elapsed());
            steps += 1;
            match step {
                Step::More(more) => building = more,
                Step::Whole(set) => break set,
            }
        };
        assert_eq!(set.sizes().policies, n);
        say(&format!(
            "    {what}: {n} texts, {steps} steps, {:.2} ms at most, {:.2} ms in all",
            ms(most),
            ms(start.elapsed())
        ));
        held(what, most);
    }
}

fn joined() {
    let committed = shared::committed();
    let _ = Schemas::join([schemas::BASE]);
    for (what, texts) in [("committed", committed)]
        .into_iter()
        .chain(schemas::sets())
    {
        let start = Instant::now();
        let all = Schemas::join(texts.iter().map(|t| &**t)).unwrap();
        let took = start.elapsed();
        drop(all);
        say(&format!("    {what}: {:.2} ms", ms(took)));
        held(what, took);
    }
}

fn no_statics() -> Statics {
    Statics::whole(&Flat::default()).unwrap()
}

/// What the asker of the largest question has on the 15 objects just above the
/// one that is asked about, 1,024 grants on each.
#[derive(PartialEq)]
enum Grants {
    None,
    /// All by one template.
    Alike,
    Different,
}

/// The types of the largest question, whose thing has many of `more`.
fn kinds(more: &str) -> String {
    format!(
        "namespace a {{ entity dir in [a::dir]; entity thing in [a::dir] = {{
            people: Set<aspis::principal>, more?: Set<{more}>
        }}; }}"
    )
}

const ACTION: &str = "namespace aspis { action \"a.b/1/look\" appliesTo {
    principal: [aspis::principal], resource: [a::thing], context: aspis::Context
}; }";

/// 60 people in 128 groups, an object 64 levels down, and a request that is
/// full of what `more` makes.
struct Largest {
    parents: Table,
    role: Role<'static>,
    request: String,
}

impl Largest {
    fn new(more: Make<'_>) -> Self {
        let mut parents = Table::new();
        for n in 1..=64 {
            let parent = (n < 64).then(|| object(n + 1));
            parents.put(
                object(n),
                &Directory {
                    kind: "a.dir",
                    parent,
                },
            );
        }
        let list: Vec<_> = (1..=60)
            .map(|n| entity("aspis.principal", person(n)).to_string())
            .collect();
        let text = |more: &str| {
            format!(
                r#"{{"subject":{},"action":{{"name":"a.b/1/look"}},"resource":{{"type":"a.thing","id":"{}","properties":{{"@parents":[{}],"people":[{}],"more":[{more}]}}}},"context":{{"aspis":{{"channel":"local"}}}}}}"#,
                entity("aspis.principal", person(1)),
                object(0),
                entity("a.dir", object(1)),
                list.join(","),
            )
        };
        let more = filled(|t| request::evaluate(&text(t)).is_ok(), more);
        Self {
            parents,
            role: Role {
                number: 9,
                types: &[Managed {
                    name: "a.thing",
                    id: None,
                }],
                may_search: true,
                may_place: false,
            },
            request: text(&more),
        }
    }

    /// The people and the groups, in the tree.
    fn people(tree: &mut Flat) {
        let of = |level: u64, n: u64| group(1 + 100 * level + n);
        for level in 0..8 {
            let above: Vec<_> = (0..16)
                .map(|n| of(level + 1, n))
                .filter(|_| level < 7)
                .collect();
            for n in 0..16 {
                tree.put(group_record(of(level, n), &above));
            }
        }
        for n in 1..=60 {
            tree.put(active(person(n), &[of(0, n % 16)]));
        }
    }
}

fn question(grants: Grants) {
    let schemas = Schemas::join([schemas::BASE, &kinds("Long"), ACTION]).unwrap();
    let mut realm = Realm::new(&[]);
    let levels = if grants == Grants::None { 0 } else { 15 };
    let mut template = Hash::from_octets([0; 32]);
    for n in 0..levels * OBJECT_GRANTS as u64 {
        if n == 0 || grants == Grants::Different {
            let text = format!(
                "permit (principal in ?principal, action in [aspis::Action::\"a.b/1/look\"], resource in ?resource) when {{ 0 == {} }};",
                n + 1
            );
            template = realm.raw_template(&["a.b/1/look"], &text, None);
        }
        let (on, one) = (n / OBJECT_GRANTS as u64, n % OBJECT_GRANTS as u64);
        let at = Place(1, 1 + one as u32, 0, 0);
        realm.grant_on(object(1 + on), at, person(1), template, 0, None);
    }
    let mut tree = realm.tree;
    Largest::people(&mut tree);
    let Largest {
        parents,
        role,
        request,
    } = Largest::new(&|n| n.to_string());
    let mut timed = Timed {
        tree,
        parents,
        role,
        rules: Rules::new(schemas, no_statics()),
    };
    for what in ["the largest question", "again"] {
        // It may end at its limit, on a slow host.
        match timed.ask(what, Rules::evaluate, &request) {
            Ok(answer) => assert!(answer.contains("\"decision\":false")),
            Err(end) => assert!(end == LIMIT && grants == Grants::Different),
        }
    }
}

/// `objects` objects above one another, each with as many grants as one may
/// have, passed on where they can be, each with a template of its own of some
/// `octets`. None of them permits.
fn grants(objects: u64, octets: usize) {
    let mut realm = Realm::new(&[]);
    let filler = "a".repeat(octets);
    // The templates of a chain: each narrows the one before. The tree holds 8
    // MiB, so large ones are shared by the objects.
    let few = if octets > 1_000 {
        1_024
    } else {
        1_024 * objects as usize
    };
    let mut made: Vec<Hash> = Vec::new();
    let mut octets_made = 0;
    let mut next = |realm: &mut Realm, n: usize, above: Option<Hash>| {
        if octets_made > 8_000_000 || made.len() >= few {
            // As the ones there: an upper one narrows nothing.
            return above.unwrap_or(made[n % made.len()]);
        }
        let conditions = format!("\"{filler}{n}\" == \"b\" && 1 == 1");
        let hash = realm.template(&[READ], "resource in ?resource", &conditions, above);
        octets_made += octets;
        made.push(hash);
        hash
    };
    let mut n = 0;
    for id in 1..=objects {
        // The first grants, and beneath each three that were passed on.
        let first = OBJECT_GRANTS - PASSED_ON;
        for one in 1..=first as u32 {
            let top = next(&mut realm, n, None);
            n += 1;
            realm.grant_on(object(id), Place(1, one, 0, 0), person(1), top, 2, None);
            for two in 1..=(PASSED_ON / first) as u16 {
                let lower = next(&mut realm, n, Some(top));
                n += 1;
                realm.grant_on(object(id), Place(1, one, two, 0), person(1), lower, 0, None);
            }
        }
        if id > 1 {
            let parent = (id < objects).then(|| object(id + 1));
            realm.put_directory(object(id), BOX, parent);
        }
    }
    let mut request = asked(LOOK);
    if objects > 1 {
        request["resource"]["properties"] =
            serde_json::json!({ "@parents": [entity(BOX, object(2))] });
    }
    let mut timed = Timed {
        tree: realm.tree,
        parents: realm.parents,
        role: ROLE,
        rules: realm.rules,
    };
    let request = request.to_string();
    for what in ["the first time", "again"] {
        let what = format!(
            "{n} grants, {} templates of {octets} octets, {what}",
            made.len()
        );
        // It may end at its limit, on a slow host.
        match timed.ask(&what, Rules::evaluate, &request) {
            Ok(answer) => assert!(answer.contains("\"decision\":false")),
            Err(end) => {
                assert_eq!(end, LIMIT);
                say("        the time was up");
            }
        }
    }
}

const HEAD: &str = "permit(principal in ?principal, action in [aspis::Action::\"@g\"], resource in ?resource) when { ";

/// Loads, comparisons and Cedar's answers for single templates at their limits.
fn templates() {
    let schemas = Schemas::join(schemas::to_validate().iter().map(|t| &**t)).unwrap();
    for (what, lower, upper) in schemas::compared() {
        let start = Instant::now();
        let narrows = schemas.narrows(&lower, &upper);
        let took = start.elapsed();
        assert_eq!(narrows, Ok(false));
        say(&format!("    comparison, {what}: {:.2} ms", ms(took)));
        held(what, took);
        let mut all = Templates::new();
        let start = Instant::now();
        all.load("a", &lower).unwrap();
        let took = start.elapsed();
        say(&format!("    load, {what}: {:.2} ms", ms(took)));
        held(what, took);
    }
    for (what, text) in [
        ("numbers", worst::flat(WORDS - 20)),
        ("records", worst::records(WORDS - 20)),
        ("comparisons", worst::comparisons_of(Kind::Template, HEAD)),
    ] {
        let text = text.replace(worst::INSIDE, HEAD);
        let mut all = Templates::new();
        let start = Instant::now();
        let loaded = all.load("a", &text);
        let took = start.elapsed();
        say(&format!(
            "    load, {what}: {:.2} ms, {:?}",
            ms(took),
            loaded.is_ok()
        ));
        held(what, took);
        let start = Instant::now();
        let _ = schemas.narrows(&text, &text);
        let took = start.elapsed();
        say(&format!(
            "    comparison with itself, {what}: {:.2} ms",
            ms(took)
        ));
        held(what, took);
    }
}

/// As many policies as there may be beside those that ship. They take the
/// whole limits together, over the largest token, each with the first
/// condition that the policy service asks of it. **An administrator's question
/// stops there,** and anybody else's goes on.
fn administrator() {
    let administrators = group(1);
    let mut tree = Flat::default();
    tree.put(active(person(1), &[administrators]))
        .put(active(person(2), &[]))
        .put(group_record(administrators, &[]));
    for one in &SHIPPED {
        tree.put(shared::realm::shipped(one, administrators));
    }
    let request = |who: u64| {
        let scopes = (0..63)
            .map(|n| format!("\"{n:a>23}\","))
            .collect::<String>();
        let token = format!(
            r#"{{"iss":"{}","scopes":[{scopes}"aspis.policy/1/@administer"],"exp":"2000"}}"#,
            "a".repeat(4_000)
        );
        format!(
            r#"{{"subject":{},"action":{{"name":"aspis.policy/1/put_policy"}},"resource":{},"context":{{"aspis":{{"channel":"local","token":{token}}}}}}}"#,
            entity("aspis.principal", person(who)),
            entity(POLICY, object(1)),
        )
    };
    let mut timed = Timed {
        rules: Rules::new(schemas(), Statics::whole(&tree).unwrap()),
        tree,
        parents: Table::new(),
        role: ROLE,
    };
    let says = |answer: Result<String, End>| answer.unwrap().contains("\"decision\":true");
    let what = "an administrator, and the shipped policies";
    assert!(says(timed.ask(what, Rules::evaluate, &request(1))));

    let more = STATICS - SHIPPED.len();
    let pattern = "a".repeat(aspis_policy_load::ALL_PATTERNS / STATICS - 4);
    let like = format!("context.token.iss like \"*{pattern}c\"");
    let scopes = "context.token.scopes.containsAll(context.token.scopes)";
    for n in SHIPPED.len()..STATICS {
        let all = [scopes; 12].join(" && ");
        let text = format!(
            "forbid (principal, action, resource) \
             unless {{ principal in aspis::group::\"{administrators}\" && resource is aspis::policy }} \
             when {{ context has token && {all} && {like} }};"
        );
        timed.tree.put(policy(&format!("slow-{n}"), &text));
    }
    timed.rules = Rules::new(schemas(), Statics::whole(&timed.tree).unwrap());
    let size = timed.rules.statics().sizes();
    assert_eq!(size.policies, STATICS);
    say(&format!("    {size:?}"));
    let what = format!("the same beside {more} slow ones");
    assert!(says(timed.ask(&what, Rules::evaluate, &request(1))));
    assert!(!says(timed.ask(
        "somebody else",
        Rules::evaluate,
        &request(2)
    )));
}

/// Who may look at something? Of 64 people, and of 8,000 records.
fn page() {
    let mut realm = Realm::new(&[("p", &text("permit", "true"))]);
    for n in 3..=8_000 {
        realm.tree.put(active(person(n), &[group(1)]));
    }
    let mut timed = Timed {
        tree: realm.tree,
        parents: realm.parents,
        role: ROLE,
        rules: realm.rules,
    };
    let answer = timed
        .ask("a page", Rules::search_subject, &who().to_string())
        .unwrap();
    let page = aspis_authzen::subjects(&answer).unwrap();
    assert!(page.next.is_some());
    assert_eq!(page.results.count(), 64);
    say(&format!("    the answer has {} octets", answer.len()));
}

/// Of 64 questions of somebody in 16 groups, each about an item in 4 boxes, by
/// 128 grants on each: do the answers fit?
fn ordinary() {
    for groups in [2, 8, 16, 32] {
        let mut realm = Realm::new(&[("a", &text("forbid", "principal.kind == \"external\""))]);
        let above: Vec<_> = (10..10 + groups).map(group).collect();
        for id in &above {
            realm.tree.put(group_record(*id, &[]));
        }
        realm.tree.put(active(person(1), &above));
        let reader = realm.reader();
        let about: Vec<_> = (1..=64).map(object).collect();
        for id in &about {
            for n in 1..=16 {
                let who = if n == 16 { person(1) } else { person(2) };
                realm.grant_on(*id, Place(1, n, 0, 0), who, reader, 0, None);
            }
        }
        let mut timed = Timed {
            tree: realm.tree,
            parents: realm.parents,
            role: ROLE,
            rules: realm.rules,
        };
        let request = batch(&about, "execute_all").to_string();
        let answer = timed.ask(
            &format!("64 questions, {groups} groups"),
            Rules::evaluations,
            &request,
        );
        match answer {
            Ok(text) => {
                let permits = text.matches("\"decision\":true").count();
                say(&format!("    {permits} permits, {} octets", text.len()));
                assert_eq!(permits, 64);
            }
            Err(end) => {
                assert_eq!(end, LIMIT);
                let fits = (1..64).rev().find(|n| {
                    let request = batch(&about[..*n], "execute_all").to_string();
                    let at = |look| At {
                        records: &timed.tree,
                        epoch: NonZeroU64::new(EPOCH).unwrap(),
                        parents: &timed.parents,
                        date: Some(NOW),
                        role: &timed.role,
                        look,
                    };
                    let clock = Real::new();
                    timed.rules.evaluations(&at(&clock), &request).is_ok()
                });
                say(&format!("    not all of them fit, but {fits:?}"));
            }
        }
    }
}

/// **The recipes of `programs/test-tree`,** which can't ask Cedar, make what the
/// searches here find.
fn texts() {
    heap::recipes();
    // The largest question: one value more, and it isn't taken.
    let request = |more| {
        let mut text = String::new();
        let question = aspis_test_tree::largest::Question { more, ..LARGEST };
        question.write(&mut text).unwrap();
        text
    };
    assert!(request::evaluate(&request(LARGEST.more)).is_ok());
    assert!(request::evaluate(&request(LARGEST.more + 1)).is_err());
    assert_eq!(LARGEST.people, 60);
    assert_eq!(aspis_test_tree::largest::FOLDERS, 64);

    // As many of the slowest policy as a set has room for, and as many of those
    // beside an administrator.
    let slowest = recipes::slowest_policy();
    assert_eq!(worst::a_set(&slowest).len(), recipes::SLOWEST);
    let guard = has(&["s", "a"]);
    let list = "resource.a.containsAll(resource.a)";
    let first = format!(
        "({} || {})",
        patterns("resource.s").swap_remove(0),
        sorted("resource.a").swap_remove(2)
    );
    let found = in_full(&guard, &first, list, false).unwrap();
    assert_eq!(slowest, found);
    assert_eq!(recipes::BESIDE + SHIPPED.len(), STATICS);
    for world in Boots::SLOW {
        let tree = world.records().unwrap();
        let has = tree.values().map(Vec::len).sum::<usize>();
        say(&format!(
            "    {world:?}: {} records, {has} octets",
            tree.len()
        ));
    }
    for fill in [Fill::Many, Fill::Large] {
        let tree = Boots::Full(fill).records().unwrap();
        let has = tree.values().map(Vec::len).sum::<usize>();
        assert_eq!(tree.len(), worlds::RECORDS);
        assert!((worlds::OCTETS - (32 << 10)..=worlds::OCTETS).contains(&has));
        say(&format!("    {fill:?}: {has} octets"));
    }
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let number = |text: String| -> usize {
        #[expect(clippy::disallowed_methods, reason = "a number")]
        text.parse().unwrap()
    };
    let first = arguments.next();
    if first.as_deref() == Some("--case") {
        // `ulimit` left more, for what is above.
        let here = 0u8;
        let here = std::ptr::from_ref(&here).addr();
        install_main_stack((here - STACK) as u64, STACK as u64 + 1);
        CASES[number(arguments.next().unwrap())].1();
        return ExitCode::SUCCESS;
    }
    // Other arguments are a test harness's.
    let only = first
        .filter(|a| a.bytes().all(|b| b.is_ascii_digit()))
        .map(number);
    let me = std::env::current_exe().unwrap();
    let mut failed = 0;
    for (n, (name, _)) in CASES.iter().enumerate() {
        if only.is_some_and(|only| only != n) {
            continue;
        }
        say(&format!("{n}: {name}"));
        let mut child = Command::new("/bin/sh")
            .args(["-c", r#"ulimit -s "$2" && exec "$0" --case "$1""#])
            .arg(&me)
            .arg(n.to_string())
            .arg(((STACK + BEHIND) >> 10).to_string())
            .env_clear()
            .spawn()
            .unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if start.elapsed() > LIMIT_OF_A_CASE {
                child.kill().unwrap();
                child.wait().unwrap();
                break None;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        if !status.is_some_and(|s| s.success()) {
            say(&format!("    FAILED: {status:?}"));
            failed += 1;
        }
    }
    say(&format!("{} cases, {failed} failed", CASES.len()));
    ExitCode::from(u8::from(failed != 0))
}
