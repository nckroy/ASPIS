// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The type table of ADR 0085, rule 3, value by value, with the fixture's
//! box, which has an attribute of every mapped type: Cedar takes a value of
//! the attribute's own type and no other, and policies read each as the
//! table says.

mod common;

use std::sync::LazyLock;

use cedar_policy::{Decision, Entities, Schema};
use common::{action, decide, join, request, uid, valid};
use fuzz_cedar::Set;
use serde_json::{Value, json};

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| join(&Set::Fixtures.texts()).unwrap());

const BOX: &str = "org::example::box";
const SERIAL: &str = "6f1c2a1e-7d7e-4c65-9d2f-0c9d3f0a1b2c";
const MAKER: &str = "ffffffff-ffff-ffff-ffff-ffffffffffff-0000000000008000-01-0002-0000000000";

fn entity(kind: &str, id: &str) -> Value {
    json!({ "type": kind, "id": id })
}

/// A box with every attribute, in Cedar's own JSON.
fn attributes() -> Value {
    json!({
        "open": true,
        "tier": 255,
        "weight": 4_294_967_295_u32,
        "balance": i64::MIN,
        "size": i64::MAX,
        "title": "Tea \"and\" biscuits",
        "serial": SERIAL,
        "maker": MAKER,
        "owner": entity("aspis::principal", "ann"),
        "color": "red",
        "marks": ["fragile", "@24"],
        "labels": ["b", "a", "a"],
        "place": { "row": 3, "note": "left" },
        "stamps": [{ "by": MAKER, "at": 5 }, { "by": MAKER, "at": i64::MAX }],
        "teams": [entity("aspis::group", "movers")],
    })
}

/// One sample of each Cedar type that the table maps to, and of the types
/// nearest to it. Each attribute takes the sample named beside it in
/// [`TYPES`] and refuses every other.
fn samples() -> Vec<(&'static str, Value)> {
    vec![
        ("Bool", json!(false)),
        ("Long", json!(1)),
        ("String", json!("1")),
        ("principal", entity("aspis::principal", "bob")),
        ("group", entity("aspis::group", "g")),
        ("box", entity(BOX, "b")),
        ("Set<String>", json!(["x"])),
        ("Set<Long>", json!([1])),
        ("Set<Bool>", json!([true])),
        ("Set<principal>", json!([entity("aspis::principal", "bob")])),
        ("Set<group>", json!([entity("aspis::group", "g")])),
        ("place", json!({ "row": 1 })),
        ("Set<place>", json!([{ "row": 1 }])),
        ("stamp", json!({ "by": "x", "at": 1 })),
        ("Set<stamp>", json!([{ "by": "x", "at": 1 }])),
        ("{}", json!({})),
        ("Set<{}>", json!([{}])),
        ("null", Value::Null),
    ]
}

/// Each attribute of the box, and the Cedar type that the table gives it.
const TYPES: [(&str, &str); 15] = [
    ("open", "Bool"),
    ("tier", "Long"),
    ("weight", "Long"),
    ("balance", "Long"),
    ("size", "Long"),
    ("title", "String"),
    ("serial", "String"),
    ("maker", "String"),
    ("owner", "principal"),
    ("color", "String"),
    ("marks", "Set<String>"),
    ("labels", "Set<String>"),
    ("place", "place"),
    ("stamps", "Set<stamp>"),
    ("teams", "Set<group>"),
];

/// Loads a box with these attributes and parents, checked by the schema.
fn load(attrs: &Value, parents: &[Value]) -> Result<Entities, String> {
    let one = json!([{ "uid": entity(BOX, "b"), "attrs": attrs, "parents": parents }]);
    Entities::from_json_value(one, Some(&SCHEMA)).map_err(|e| format!("{e}: {e:?}"))
}

fn with(name: &str, value: Value) -> Value {
    let mut a = attributes();
    a[name] = value;
    a
}

#[test]
fn each_attribute_takes_its_own_type_and_no_other() {
    load(&attributes(), &[]).unwrap();
    let attrs = attributes();
    let names: Vec<&String> = attrs.as_object().unwrap().keys().collect();
    let mut listed: Vec<&str> = TYPES.iter().map(|(n, _)| *n).collect();
    listed.sort_unstable();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, listed);
    for (name, ty) in TYPES {
        let mut taken = 0;
        for (sample, value) in samples() {
            match load(&with(name, value), &[]) {
                Ok(_) => {
                    assert_eq!(sample, ty, "'{name}' takes a {sample}");
                    taken += 1;
                }
                // The refusal is of the attribute, not of something else.
                Err(e) => {
                    assert_ne!(sample, ty, "'{name}' refuses a {sample}: {e}");
                    assert!(e.contains(name), "'{name}', a {sample}: {e}");
                }
            }
        }
        assert_eq!(taken, 1, "{name}");
    }
}

/// An enum's and a flags type's attributes bring the names of their values,
/// as Cedar gives them back, and no other attribute does.
#[test]
fn the_names_of_values_are_beside_their_attributes() {
    let texts = Set::Fixtures.texts();
    let shelf = texts.iter().find(|t| t.of == "org.example.shelf/1");
    let json = common::load(shelf.unwrap()).0.to_json_value().unwrap();
    let attributes = &json["org::example"]["entityTypes"]["box"]["shape"]["attributes"];
    let attributes = attributes.as_object().unwrap();
    assert_eq!(attributes.len(), TYPES.len());
    for (name, value) in attributes {
        let want = match name.as_str() {
            "color" => json!({ "values": "1=red,2=green" }),
            "marks" => json!({ "flags": "1=fragile,2=heavy" }),
            _ => Value::Null,
        };
        assert_eq!(value["annotations"], want, "{name}");
    }
}

/// `u64` and `i64` are `Long`: every value of an `i64` fits, and a `u64`
/// only up to 2^63 - 1. AuthZEN's JSON writes both as digits in a string,
/// which Cedar doesn't take for a number: the PDP converts them.
#[test]
fn a_long_ends_at_two_to_the_63() {
    for (name, ty) in TYPES {
        if ty != "Long" {
            continue;
        }
        for good in [i64::MIN, -1, 0, i64::MAX] {
            load(&with(name, json!(good)), &[]).unwrap_or_else(|e| panic!("{name}: {good}: {e}"));
        }
        for bad in [
            json!(9_223_372_036_854_775_808_u64),
            json!(u64::MAX),
            json!("9223372036854775807"),
            json!(1.0),
            json!(1.5),
        ] {
            assert!(
                load(&with(name, bad.clone()), &[]).is_err(),
                "{name}: {bad}"
            );
        }
    }
    // The same number inside a record, in a set.
    let stamp = |at: u64| with("stamps", json!([{ "by": "x", "at": at }]));
    load(&stamp(i64::MAX as u64), &[]).unwrap();
    assert!(load(&stamp(1 << 63), &[]).is_err());
}

/// Only an optional attribute may be left out, on the object and inside a
/// struct, and nothing may be added.
#[test]
fn only_an_optional_attribute_may_be_absent() {
    for (name, _) in TYPES {
        let mut a = attributes();
        a.as_object_mut().unwrap().remove(name);
        assert_eq!(load(&a, &[]).is_ok(), name == "teams", "without {name}");
    }
    load(&with("place", json!({ "row": 1 })), &[]).unwrap();
    for bad in [
        json!({ "note": "x" }),
        json!({ "row": 1, "note": 2 }),
        json!({ "row": 1, "nope": 2 }),
        json!({ "row": "1" }),
    ] {
        assert!(load(&with("place", bad.clone()), &[]).is_err(), "{bad}");
    }
    assert!(load(&with("stamps", json!([{ "by": "x" }])), &[]).is_err());
    assert!(load(&with("nope", json!(1)), &[]).is_err());
    // An empty sequence is a set of any type.
    for name in ["marks", "labels", "stamps", "teams"] {
        load(&with(name, json!([])), &[]).unwrap();
    }
}

/// A parent is of a type that `parents(...)` lists.
#[test]
fn a_parent_is_of_a_listed_type() {
    for (parent, taken) in [
        ("org::example::shelf", true),
        (BOX, true),
        ("org::example::box::item", false),
        ("aspis::group", false),
        ("aspis::principal", false),
    ] {
        assert_eq!(
            load(&attributes(), &[entity(parent, "p")]).is_ok(),
            taken,
            "{parent}"
        );
    }
}

/// Asks whether `ann`, a mover, may look at the box, under one policy that
/// permits `when` the condition holds. Strict validation takes the policy,
/// and no policy raises an error.
fn holds(attrs: &Value, who: &str, condition: &str) -> bool {
    let policy = valid(
        &SCHEMA,
        &format!(
            "permit(principal, action == {}, resource is {BOX}) when {{ {condition} }};",
            action("org.example.shelf/1/look")
        ),
    );
    let entities = Entities::from_json_value(
        json!([
            { "uid": entity("aspis::group", "movers"), "attrs": {}, "parents": [] },
            { "uid": entity("aspis::principal", "ann"), "attrs": { "kind": "person" },
              "parents": [entity("aspis::group", "movers")] },
            { "uid": entity("aspis::principal", "bob"), "attrs": { "kind": "service" }, "parents": [] },
            // The box is in another, which stands on a shelf.
            { "uid": entity(BOX, "b"), "attrs": attrs, "parents": [entity(BOX, "outer")] },
            { "uid": entity(BOX, "outer"), "attrs": attributes(),
              "parents": [entity("org::example::shelf", "s")] },
            { "uid": entity("org::example::shelf", "s"), "attrs": { "length": 9 }, "parents": [] },
        ]),
        Some(&SCHEMA),
    )
    .unwrap();
    let q = request(
        &SCHEMA,
        uid("aspis.principal", who),
        "org.example.shelf/1/look",
        uid("org.example.box", "b"),
        json!({ "channel": "local", "action_scopes": [] }),
    )
    .unwrap();
    let (decision, errors) = decide(&q, &policy, &entities);
    assert_eq!(errors, Vec::<String>::new(), "{condition}");
    decision == Decision::Allow
}

/// What `[entity(...)]` is for: an ID that is an entity compares with the
/// principal, and one in a group of the resource's is found.
#[test]
fn an_entity_attribute_compares_with_the_principal() {
    let a = attributes();
    assert!(holds(&a, "ann", "resource.owner == principal"));
    assert!(!holds(&a, "bob", "resource.owner == principal"));
    let bobs = with("owner", entity("aspis::principal", "bob"));
    assert!(!holds(&bobs, "ann", "resource.owner == principal"));
    assert!(holds(&bobs, "bob", "resource.owner == principal"));
    assert!(holds(&a, "bob", "resource.owner.kind == \"person\""));
    let teams = "resource has teams && principal in resource.teams";
    assert!(holds(&a, "ann", teams));
    assert!(!holds(&a, "bob", teams));
    let mut none = attributes();
    none.as_object_mut().unwrap().remove("teams");
    assert!(!holds(&none, "ann", teams));
}

/// `resource in ...` follows the parents, as far up as they go.
#[test]
fn a_resource_is_in_its_parents() {
    let a = attributes();
    for (inside, yes) in [
        ("org::example::box::\"b\"", true),
        ("org::example::box::\"outer\"", true),
        ("org::example::shelf::\"s\"", true),
        ("org::example::shelf::\"t\"", false),
        ("org::example::box::\"s\"", false),
    ] {
        assert_eq!(
            holds(&a, "ann", &format!("resource in {inside}")),
            yes,
            "{inside}"
        );
    }
}

/// Every other row, as a policy reads it.
#[test]
fn a_policy_reads_each_type_as_the_table_says() {
    let a = attributes();
    for (condition, yes) in [
        ("resource.open", true),
        ("resource.tier == 255", true),
        ("resource.weight > 4294967294", true),
        ("resource.balance < -9223372036854775807", true),
        ("resource.size == 9223372036854775807", true),
        ("resource.title == \"Tea \\\"and\\\" biscuits\"", true),
        ("resource.title like \"Tea*\"", true),
        (&format!("resource.serial == \"{SERIAL}\""), true),
        (&format!("resource.maker == \"{MAKER}\""), true),
        ("resource.color == \"red\"", true),
        ("resource.color == \"green\"", false),
        ("resource.marks.contains(\"fragile\")", true),
        ("resource.marks.contains(\"heavy\")", false),
        // Unknown bits are one name, so a policy sees that some are set.
        ("resource.marks.contains(\"@24\")", true),
        // A sequence's order and repeats are lost.
        ("resource.labels == [\"a\", \"b\"]", true),
        ("resource.labels == [\"a\"]", false),
        ("resource.place.row == 3", true),
        (
            "resource.place has note && resource.place.note == \"left\"",
            true,
        ),
        (
            &format!("resource.stamps.contains({{ by: \"{MAKER}\", at: 5 }})"),
            true,
        ),
        (
            &format!("resource.stamps.contains({{ by: \"{MAKER}\", at: 6 }})"),
            false,
        ),
    ] {
        assert_eq!(holds(&a, "ann", condition), yes, "{condition}");
    }
    // An unknown value of an open enum is a name of its own.
    let seventh = with("color", json!("@7"));
    assert!(holds(&seventh, "ann", "resource.color == \"@7\""));
    assert!(!holds(
        &seventh,
        "ann",
        "[\"red\", \"green\"].contains(resource.color)"
    ));
    // An absent field of a struct.
    let bare = with("place", json!({ "row": 3 }));
    assert!(!holds(&bare, "ann", "resource.place has note"));
}
