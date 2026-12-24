// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Policies over the generated schemas, in Cedar's strict validation, and
//! what they decide (ADR 0085, rules 5, 9 and 12): the token ceiling, a
//! grant's template that names groups of two majors, and the refusal of
//! every name that no interface declares.

mod common;

use std::sync::LazyLock;

use cedar_policy::{Decision, Entities, PolicyId, PolicySet, Schema, SlotId, Template};
use common::{action, decide, join, policies, request, uid, valid, validate};
use fuzz_cedar::{Set, texts};
use fuzz_gate::idl_repo;
use idl::{Checked, Limits};
use serde_json::{Value, json};

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| join(&Set::Both.texts()).unwrap());

/// ADR 0085, rule 9: a token's scopes bound every decision.
const CEILING: &str = "forbid (principal, action, resource)
unless { context has token && context.token.scopes.containsAny(context.action_scopes) };";

/// The same without the test for a token.
const NO_TEST: &str = "forbid (principal, action, resource)
unless { context.token.scopes.containsAny(context.action_scopes) };";

const LOOK: &str = "org.example.shelf/1/look";
const SHAKE: &str = "org.example.shelf/1/shake";

/// What a PDP builds for a request: the names that cover the action, and
/// the token's scopes, if there is a token.
fn context(name: &str, scopes: Option<&[&str]>) -> Value {
    let (major, _) = name.rsplit_once('/').unwrap();
    let mut covers = vec![name.to_string()];
    if name == LOOK {
        covers.push(format!("{major}/@read"));
    }
    let mut c = json!({ "channel": "local", "action_scopes": covers });
    if let Some(s) = scopes {
        c["token"] = json!({ "iss": "https://idp.example", "scopes": s, "exp": 1_800_000_000 });
    }
    c
}

/// An item that `ann` owns.
fn entities() -> Entities {
    let ann = json!({ "type": "aspis::principal", "id": "ann" });
    Entities::from_json_value(
        json!([
            { "uid": ann, "attrs": { "kind": "person" }, "parents": [] },
            { "uid": { "type": "org::example::box::item", "id": "i" },
              "attrs": { "owner": ann }, "parents": [] },
        ]),
        Some(&SCHEMA),
    )
    .unwrap()
}

fn ask(p: &PolicySet, name: &str, context: Value) -> (Decision, usize) {
    let q = request(
        &SCHEMA,
        uid("aspis.principal", "ann"),
        name,
        uid("org.example.box.item", "i"),
        context,
    )
    .unwrap();
    let (d, errors) = decide(&q, p, &entities());
    (d, errors.len())
}

#[test]
fn the_token_ceiling_bounds_every_decision() {
    let p = valid(
        &SCHEMA,
        &format!("{CEILING}\npermit (principal, action, resource);"),
    );
    let allow = (Decision::Allow, 0);
    let deny = (Decision::Deny, 0);
    // A scope that names the method, or a group it is in.
    assert_eq!(ask(&p, LOOK, context(LOOK, Some(&[LOOK]))), allow);
    let read = "org.example.shelf/1/@read";
    assert_eq!(
        ask(&p, LOOK, context(LOOK, Some(&["x.y/1/z", read]))),
        allow
    );
    // Another method's, another interface's, another major's, and none.
    assert_eq!(ask(&p, LOOK, context(LOOK, Some(&[SHAKE]))), deny);
    assert_eq!(ask(&p, SHAKE, context(SHAKE, Some(&[read]))), deny);
    let others = ["org.example.kinds/1/@read", "org.example.shelf/2/@read"];
    assert_eq!(ask(&p, LOOK, context(LOOK, Some(&others))), deny);
    assert_eq!(ask(&p, LOOK, context(LOOK, Some(&[]))), deny);
    // No token at all.
    assert_eq!(ask(&p, LOOK, context(LOOK, None)), deny);
    // It only takes away: alone, it permits nothing.
    let alone = valid(&SCHEMA, CEILING);
    assert_eq!(ask(&alone, LOOK, context(LOOK, Some(&[LOOK]))), deny);
}

/// Why the ceiling tests for a token: without the test, a request with no
/// token raises an error, and Cedar skips a `forbid` that does. Strict
/// validation refuses that policy, so no realm can hold it.
#[test]
fn a_ceiling_that_doesnt_test_for_a_token_is_refused() {
    let (errors, _) = validate(&SCHEMA, &policies(NO_TEST));
    assert!(!errors.is_empty());
    assert!(errors.iter().all(|e| e.contains("token")), "{errors:?}");
    let p = policies(&format!("{NO_TEST}\npermit (principal, action, resource);"));
    assert_eq!(ask(&p, LOOK, context(LOOK, None)), (Decision::Allow, 1));
}

/// What the PDP makes of Cedar's answer (ADR 0085, rule 13): when a policy
/// couldn't be evaluated, no.
fn pdp((d, errors): (Decision, usize)) -> Decision {
    if errors > 0 { Decision::Deny } else { d }
}

/// Boxes that differ in what a policy reads. `known` says whether the PDP
/// loaded the principals that the attributes and the context name.
fn decide_box(p: &PolicySet, size: i64, owner: &str, known: bool) -> (Decision, usize) {
    let (person, group) = ("aspis::principal", "aspis::group");
    let of = |t: &str, id: &str| json!({ "type": t, "id": id });
    let mut all = vec![json!({
        "uid": of("org::example::box", "b"),
        "attrs": {
            "open": true, "tier": 1, "weight": 4_294_967_295_u32, "balance": 0, "size": size,
            "title": "t", "serial": "s", "maker": "m", "owner": of(person, owner),
            "color": "red", "marks": [], "labels": [], "place": { "row": 1 }, "stamps": [],
        },
        "parents": [],
    })];
    if known {
        all.push(json!({ "uid": of(group, "banned"), "attrs": {}, "parents": [] }));
        for (id, kind) in [("eve", "external"), ("n", "external")] {
            let parents = [of(group, "banned")];
            all.push(
                json!({ "uid": of(person, id), "attrs": { "kind": kind }, "parents": parents }),
            );
        }
    }
    let e = Entities::from_json_value(json!(all), Some(&SCHEMA)).unwrap();
    let mut c = context(LOOK, None);
    c["node"] = of(person, "n");
    let (ann, b) = (uid("aspis.principal", "ann"), uid("org.example.box", "b"));
    let q = request(&SCHEMA, ann, LOOK, b, c).unwrap();
    let (d, errors) = decide(&q, p, &e);
    (d, errors.len())
}

/// A `forbid` beside a permit of everything. Strict validation takes it.
fn forbidding(when: &str) -> PolicySet {
    let kind = "resource is org::example::box";
    valid(
        &SCHEMA,
        &format!(
            "permit (principal, action, resource);
             forbid (principal, action, {kind}) when {{ {when} }};"
        ),
    )
}

/// Why the PDP answers no when a policy errors (ADR 0085, rule 13). Cedar's
/// numbers have 64 bits and its sums are checked, so whoever sets an
/// object's size can make a `forbid` error, and Cedar alone then skips it
/// and allows. Strict validation says nothing.
#[test]
fn an_overflow_switches_a_forbid_off_in_cedar_alone() {
    let p = forbidding("resource.size + resource.weight > 100");
    assert_eq!(decide_box(&p, 200, "eve", true), (Decision::Deny, 0));
    let over = decide_box(&p, i64::MAX, "eve", true);
    assert_eq!(over, (Decision::Allow, 1), "Cedar alone allows");
    assert_eq!(pdp(over), Decision::Deny);
}

/// Why the PDP loads every principal and group that an attribute or the
/// context names, and answers no when it has no record of one (ADR 0085,
/// rule 13). An attribute of one that isn't loaded is an error. A test for
/// a group is worse: it is false, with no error, so the errors alone don't
/// show it.
#[test]
fn a_principal_that_isnt_loaded_switches_a_forbid_off() {
    for (when, errors) in [
        ("resource.owner.kind == \"external\"", 1),
        ("context has node && context.node.kind == \"external\"", 1),
        ("resource.owner in aspis::group::\"banned\"", 0),
        (
            "context has node && context.node in aspis::group::\"banned\"",
            0,
        ),
    ] {
        let p = forbidding(when);
        assert_eq!(
            decide_box(&p, 1, "eve", true),
            (Decision::Deny, 0),
            "{when}"
        );
        let without = decide_box(&p, 1, "eve", false);
        assert_eq!(without, (Decision::Allow, errors), "{when}");
    }
}

/// An enum's values are plain strings to Cedar, so nothing checks a value's
/// name in a policy, and a manager a minor behind sends `"@<n>"` for one
/// that a later minor named (ADR 0085, rule 3). A `forbid` that lists what
/// it lets through holds in both cases, and one that lists what it stops
/// doesn't.
#[test]
fn a_misspelled_value_is_not_noticed() {
    let decide_for = |when: &str| decide_box(&forbidding(when), 1, "eve", true);
    assert_eq!(decide_for("resource.color == \"red\""), (Decision::Deny, 0));
    assert_eq!(
        decide_for("resource.color == \"rde\""),
        (Decision::Allow, 0)
    );
    assert_eq!(
        decide_for("!([\"gren\", \"blue\"].contains(resource.color))"),
        (Decision::Deny, 0)
    );
}

/// Two majors of one interface, and a type that serves both.
fn two_majors() -> [Checked; 2] {
    [1, 2].map(|major| {
        let object = if major == 2 {
            "[type(org.example.tray), implements(org.example.twice/1, org.example.twice/2)]
             object tray {}"
        } else {
            ""
        };
        let src = format!(
            "edition 2026;
             [id(org.example.twice), object_id(reserved(1)), version({major}.0), groups(read)]
             interface twice {{
                 {object}
                 [group(read)] @1 get();
                 @2 put();
             }}"
        );
        idl::check(src.as_bytes(), &mut idl_repo::resolve, &Limits::default())
            .unwrap_or_else(|d| panic!("{d:#?}"))
    })
}

/// A grant is a template with a slot for the principal and one for the
/// resource. Two majors are two groups, and one grant can name both (the
/// call-language note's L12).
#[test]
fn a_template_names_the_groups_of_two_majors() {
    let [one, two] = two_majors();
    let schema = join(&texts(&[&one, &two])).unwrap();
    let get = |major: u16| format!("org.example.twice/{major}/get");
    let text = format!(
        "permit (principal == ?principal, action in [{}, {}], resource == ?resource);",
        action("org.example.twice/1/@read"),
        action("org.example.twice/2/@read"),
    );
    let mut p = PolicySet::new();
    let id = PolicyId::new("grant");
    p.add_template(Template::parse(Some(id.clone()), &text).unwrap())
        .unwrap();
    assert_eq!(validate(&schema, &p), (vec![], vec![]));

    let (ann, tray) = (uid("aspis.principal", "ann"), uid("org.example.tray", "t"));
    let slots = [
        (SlotId::principal(), ann.clone()),
        (SlotId::resource(), tray.clone()),
    ];
    p.link(id, PolicyId::new("anns"), slots.into()).unwrap();
    assert_eq!(validate(&schema, &p), (vec![], vec![]));
    let decide_for = |who: &str, name: &str, on: &str| {
        let c = json!({ "channel": "local", "action_scopes": [] });
        let on = uid("org.example.tray", on);
        let q = request(&schema, uid("aspis.principal", who), name, on, c).unwrap();
        // Which group an action is in comes from the schema's own entities.
        let e = schema.action_entities().unwrap();
        let (d, errors) = decide(&q, &p, &e);
        assert_eq!(errors, Vec::<String>::new());
        d == Decision::Allow
    };
    assert!(decide_for("ann", &get(1), "t"));
    assert!(decide_for("ann", &get(2), "t"));
    assert!(
        !decide_for("ann", "org.example.twice/2/put", "t"),
        "in no group"
    );
    assert!(!decide_for("bob", &get(1), "t"));
    assert!(!decide_for("ann", &get(1), "u"));

    // A template may name one major that isn't there, and is refused.
    let mut p = PolicySet::new();
    let missing = text.replace("twice/2", "twice/3");
    p.add_template(Template::parse(None, missing).unwrap())
        .unwrap();
    assert!(!validate(&schema, &p).0.is_empty());
}

/// A name that nothing declares is refused, wherever it stands. Each case
/// is a valid policy with one name changed.
#[test]
fn an_unknown_name_is_refused() {
    let whole = format!(
        "permit (
           principal in aspis::group::\"g\",
           action in [{}, {}],
           resource is org::example::box in org::example::shelf::\"s\"
         ) when {{
           resource.owner == principal && resource.place.row == 1 &&
           principal.kind == \"person\" && context.channel == \"local\" &&
           context has token && context.token.iss == \"i\"
         }};",
        action("org.example.shelf/1/@read"),
        action(SHAKE),
    );
    valid(&SCHEMA, &whole);
    for (known, unknown) in [
        // Actions: a method, a group, a major, an interface, the form that
        // is never an action, and one of a `[kernel]` interface.
        (SHAKE, "org.example.shelf/1/shook"),
        (SHAKE, "org.example.shelf/1/@shake"),
        ("shelf/1/@read", "shelf/1/@write"),
        (SHAKE, "org.example.shelf/2/shake"),
        (SHAKE, "org.example.shelve/1/shake"),
        (SHAKE, "org.example.shelf/1/*"),
        (SHAKE, "aspis.kernel.cnode/1/copy"),
        // Attributes: the object's, a struct's, the principal's, the
        // context's and the token's.
        ("resource.owner", "resource.holder"),
        ("place.row", "place.column"),
        ("principal.kind", "principal.sort"),
        ("context.channel", "context.epoch"),
        ("token.iss", "token.sub"),
        // Types.
        ("is org::example::box", "is org::example::boxes"),
        ("org::example::shelf::", "org::example::shelves::"),
        ("aspis::group", "aspis::team"),
    ] {
        assert!(whole.contains(known), "{known}");
        let text = whole.replacen(known, unknown, 1);
        let (errors, _) = validate(&SCHEMA, &policies(&text));
        assert!(!errors.is_empty(), "{unknown} is taken:\n{text}");
    }
    // A known name of the wrong type: an ID without `[entity(...)]` is a
    // string, which is never the principal, and digits are not a number.
    for (known, wrong) in [
        ("resource.owner", "resource.maker"),
        ("place.row == 1", "place.row == \"1\""),
        // An optional attribute that the policy doesn't test for.
        ("resource.place.row == 1", "resource.place.note == \"1\""),
        ("context has token &&", ""),
    ] {
        assert!(whole.contains(known), "{known}");
        let text = whole.replacen(known, wrong, 1);
        let (errors, _) = validate(&SCHEMA, &policies(&text));
        assert!(!errors.is_empty(), "{wrong} is taken:\n{text}");
    }
}

/// An action that no type implements can't be asked for, and one can't be
/// asked for on a type that doesn't implement its interface: a request is
/// checked against the schema too, so a type that forgot `implements(...)`
/// fails closed.
#[test]
fn an_action_applies_only_to_what_implements_it() {
    let try_it = |name: &str, kind: &str| {
        let c = json!({ "channel": "local", "action_scopes": [] });
        request(
            &SCHEMA,
            uid("aspis.principal", "ann"),
            name,
            uid(kind, "x"),
            c,
        )
    };
    for (name, kind) in [
        (LOOK, "org.example.box"),
        (LOOK, "org.example.box.item"),
        ("org.example.kinds/1/get", "org.example.box"),
        ("aspis.pdp/1/evaluate", "aspis.pdp"),
        ("aspis.policy/1/pass_on", "aspis.policy"),
        // Discovery applies to every type.
        ("aspis.catalog/1/discover", "aspis.pdp"),
        ("aspis.catalog/1/discover", "aspis.policy"),
        ("aspis.catalog/1/discover", "org.example.widget"),
        ("aspis.catalog/1/discover", "org.example.shelf"),
    ] {
        try_it(name, kind).unwrap_or_else(|e| panic!("{name} on {kind}: {e}"));
    }
    for (name, kind) in [
        // The type declared in the interface's own file, which doesn't say
        // that it implements it.
        (LOOK, "org.example.shelf"),
        ("org.example.kinds/1/get", "org.example.widget"),
        ("org.example.kinds/1/get", "org.example.box.item"),
        ("aspis.pdp/1/evaluate", "org.example.box"),
        ("aspis.pdp/1/evaluate", "aspis.policy"),
        ("aspis.policy/1/put_policy", "aspis.pdp"),
        ("aspis.bind/1/bind", "org.example.box"),
        // A group is not asked for.
        ("org.example.shelf/1/@read", "org.example.box"),
        ("aspis.catalog/1/discover", "aspis.group"),
        ("org.example.shelf/1/nope", "org.example.box"),
    ] {
        assert!(try_it(name, kind).is_err(), "{name} on {kind}");
    }
}

/// The context that a PDP builds, and nothing else (ADR 0085, rule 7).
#[test]
fn the_context_is_closed() {
    let ok = |c: Value| {
        let (p, r) = (uid("aspis.principal", "ann"), uid("org.example.box", "b"));
        request(&SCHEMA, p, LOOK, r, c).is_ok()
    };
    let mut full = context(LOOK, Some(&[LOOK]));
    full["node"] = json!({ "type": "aspis::principal", "id": "n" });
    full["token"]["acr"] = json!("phr");
    full["token"]["auth_time"] = json!(1_800_000_000);
    assert!(ok(full.clone()));
    assert!(ok(context(LOOK, None)));
    for member in ["channel", "action_scopes"] {
        let mut c = full.clone();
        c.as_object_mut().unwrap().remove(member);
        assert!(!ok(c), "without {member}");
    }
    for member in ["iss", "scopes", "exp"] {
        let mut c = full.clone();
        c["token"].as_object_mut().unwrap().remove(member);
        assert!(!ok(c), "without token.{member}");
    }
    for (member, value) in [
        ("epoch", json!(1)),
        ("node", json!("n")),
        ("node", json!({ "type": "aspis::group", "id": "n" })),
        ("action_scopes", json!(LOOK)),
        ("token", json!("jwt")),
    ] {
        let mut c = full.clone();
        c[member] = value.clone();
        assert!(!ok(c), "{member}: {value}");
    }
    let mut c = full;
    c["token"]["sub"] = json!("ann");
    assert!(!ok(c));
}
