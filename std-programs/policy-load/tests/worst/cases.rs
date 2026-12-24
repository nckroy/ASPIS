// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worst schemas, templates and questions that are known, at their limits
//! (C32), each measured and held to its bound of heap. **Half of a program's
//! stack has to be enough for all of them:** that is the margin.
//!
//! Two programs include this file: `tests/worst.rs` beside it, on a host, and
//! the policy decision point's test build, whose boot test `pdp-limits` runs
//! them on ASPIS (`std-programs/pdp/src/limits.rs`). Each brings a [`Meter`].

use aspis_authzen::MAX_VALUES;
use aspis_object_id::ObjectId;
use aspis_policy::{
    No, People,
    limits::{GROUP_LEVELS, MEMBERSHIPS, PARENT_LEVELS},
    parents::{Directory, Table},
    request,
};
use aspis_policy_load::{
    DEPTH, Kind, Policies, Schemas, Templates, VALUES, WORDS, context,
    question::NoQuestion,
    schema::{ATTRIBUTE_NAME, scan},
    shape,
    templates::LINKS,
    worst::{schemas, *},
};
use cedar_policy::{Authorizer, Decision, Entities, Request};

/// The tree in memory, IDs and records of `crates/policy`'s own tests. A program
/// that includes this file may have them for itself too.
#[allow(clippy::duplicate_mod)]
#[path = "../../../product/crates/policy/tests/common/mod.rs"]
mod realm;

use realm::Flat;

/// Who measures.
pub trait Meter {
    fn say(&mut self, line: &str);

    /// The octets of heap that are in use.
    fn now(&self) -> usize;

    /// Runs `f`, says what it took, and holds the heap that it took on top of
    /// what was there to `bound`.
    fn measured<R>(&mut self, what: &str, bound: usize, f: impl FnOnce() -> R) -> R;

    /// Every fragment that is committed below `interfaces/`.
    fn committed(&self) -> Vec<String>;
}

/// What two templates take while they are compared, which are read anew, and
/// what 128 grants keep.
const NARROWS: usize = LOAD;
const LINKED: usize = 1_000_000;

/// How many cases there are.
pub const CASES: usize = 7;

/// A case, and its name.
pub type Case<M> = (&'static str, fn(&mut M));

/// All of them.
pub fn cases<M: Meter>() -> [Case<M>; CASES] {
    [
        ("all committed fragments", committed),
        ("fragments at the limits", fragments),
        ("strict validation, at the limits", validation),
        ("whether one template narrows another", narrowing),
        ("templates in full, and 128 grants", grants),
        ("the largest questions", questions),
        ("numbers that become names", numbers),
    ]
}

/// What was used before has a set of its own: good and bad policies, so that
/// what is made only for an error is there as well.
fn warm() -> Policies {
    let mut p = Policies::new();
    p.load(Kind::Policy, "p", &chain(2)).unwrap();
    assert!(p.load(Kind::Policy, "q", "permit(").is_err());
    assert!(p.remove("p"));
    p
}

/// The largest number up to `most` that fits. All below one that fits do too.
fn largest(most: usize, fits: impl Fn(usize) -> bool) -> usize {
    let (mut low, mut high) = (0, most + 1);
    assert!(fits(low));
    while high - low > 1 {
        let middle = usize::midpoint(low, high);
        if fits(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    low
}

fn committed<M: Meter>(m: &mut M) {
    let texts = m.committed();
    let _first = warm();
    let schemas = joined(m, "committed", &texts);
    drop(schemas);
}

fn joined<M: Meter>(m: &mut M, what: &str, texts: &[String]) -> Schemas {
    let texts: Vec<_> = texts.iter().map(|t| &**t).collect();
    let words: usize = texts.iter().map(|t| scan(t).unwrap().words).sum();
    let octets: usize = texts.iter().map(|t| t.len()).sum();
    let what = format!(
        "{what}, {} fragments, {octets} octets, {words} words",
        texts.len()
    );
    let before = m.now();
    let schemas = m
        .measured(&what, schemas::JOIN, || Schemas::join(texts))
        .unwrap();
    let kept = m.now() - before;
    assert!(
        kept <= schemas::JOINED,
        "{kept} octets, more than {}",
        schemas::JOINED
    );
    schemas
}

fn fragments<M: Meter>(m: &mut M) {
    let _first = warm();
    // Cedar makes its parser for schemas with the first.
    let _ = Schemas::join([schemas::BASE]);
    for (what, texts) in schemas::sets() {
        drop(joined(m, what, &texts));
    }
}

fn validation<M: Meter>(m: &mut M) {
    let _first = warm();
    let schemas = joined(m, "to validate with", &schemas::to_validate());
    for (what, kind, text) in schemas::valid() {
        let what = format!("{what}, {kind:?}");
        let answer = m.measured(&what, schemas::VALIDATION, || schemas.validate(kind, &text));
        assert_eq!(answer, Ok(()));
    }
    for (what, text) in schemas::invalid() {
        let answer = m.measured(what, schemas::VALIDATION, || {
            schemas.validate(Kind::Policy, &text)
        });
        assert!(answer.is_err());
    }
}

fn narrowing<M: Meter>(m: &mut M) {
    let _first = warm();
    let schemas = joined(m, "to compare with", &schemas::to_validate());
    for (what, lower, upper) in schemas::compared() {
        let mut compare =
            |lower: &str, upper: &str| m.measured(what, NARROWS, || schemas.narrows(lower, upper));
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
        m.say(&format!("{before}: {times:?} times, {:?}", valid.is_ok()));
    }
}

/// Half of the limits, by the texts that take most, and then all grants.
fn grants<M: Meter>(m: &mut M) {
    let _first = warm();
    let schemas = joined(m, "the schema", &schemas::to_validate());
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
        ("comparisons", comparisons_of(Kind::Template, head)),
    ] {
        let text = text.replace(INSIDE, head);
        let mut templates = Templates::new();
        let mut n = 0;
        m.measured(what, KEPT / 2, || {
            while templates.load(&n.to_string(), &text).is_ok() {
                n += 1;
            }
        });
        let link = |i: usize, templates: &mut Templates| {
            let (grantee, object) = (grantee.clone(), object.clone());
            templates.link(&(i % n).to_string(), &format!("grant {i}"), grantee, object)
        };
        m.measured(&format!("{LINKS} grants for {n} templates"), LINKED, || {
            (0..LINKS).try_for_each(|i| link(i, &mut templates))
        })
        .unwrap();
        let said = m.measured("a decision", REQUEST_HEAP, || {
            templates.ask(&request, &Entities::empty())
        });
        // Each is a list, for which Cedar has an error.
        assert_eq!(said.errors, LINKS);
        m.measured("without them", 100_000, || templates.unlink_all());
    }
}

/// People in as many groups as the limits let there be, 8 levels up, an object
/// 64 levels down, and an attribute with all the values that are left. From
/// the request's text to Cedar's answer.
fn questions<M: Meter>(m: &mut M) {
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
    let schemas = joined(
        m,
        "the schema",
        &[schemas::BASE.into(), kinds, action.into()],
    );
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
        let fits = |n: usize| request::evaluate(&text(n)).is_ok();
        let text = text(largest(VALUES / 8 - 1, fits));
        let what = format!(
            "{people} people, {wide} groups wide, names of {}, {} octets",
            name.len(),
            text.len()
        );
        let (memberships, decision) = m.measured(&what, REQUEST_HEAP, || {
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
        m.say(&format!("{memberships} memberships, {:?}", shape(&text)));
        // The team is the group at the top.
        assert_eq!(decision, Decision::Allow);
        assert!(memberships <= MEMBERSHIPS);
    }
}

/// Numbers for which the schema has names, as many as fit: each is a few
/// octets of the request, and becomes one name or 64 that are as long as names
/// may be.
fn numbers<M: Meter>(m: &mut M) {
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
    let schemas = joined(
        m,
        "the schema",
        &[schemas::BASE.into(), kinds, action.into()],
    );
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
        let n = largest(most, |n| request::evaluate(&text(n)).is_ok());
        let text = text(n);
        let what = format!("{n} {what}, {} octets", text.len());
        let table = Table::new();
        let decision = m.measured(&what, REQUEST_HEAP, || {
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
