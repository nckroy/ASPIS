// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A question from a manager's text to Cedar's answer: every type of an
//! attribute, what is wrong with one, who asks, grants to groups, and the
//! objects above an object.

mod common;

use std::num::NonZeroU64;

use aspis_authzen::{
    Attributes, Channel, Context, Entity, EnumValue, MAX_STRING, MAX_TEXT, MAX_VALUES, Principal,
    Resource, Token, evaluate,
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_policy::{
    Denial, No, People, limits,
    parents::{Directory, Table},
    request,
    shipped::{EXTERNAL_PRINCIPALS, TOKEN_CEILING},
};
use aspis_policy_load::{
    Kind, Schemas, Templates,
    question::{NoQuestion, Question},
};
use aspis_tree::{
    Key, Prefix,
    record::{PrincipalKind, PrincipalState},
};
use cedar_policy::{Decision, Entities, EntityUid, EvalResult};
use common::{
    LOOK, READ, SCHEMAS, SHAKE, committed, decide, fixtures, joined_by_cedar, one,
    realm::{Flat, active, group, group_record, node, object, person, principal},
};
use serde_json::{Value, json};

const BOX: &str = "org.example.box";
const TITLE: &str = "\"},\"decision\":true,\"x\":{\"é\n";

/// The people of these tests, and the groups that the box's teams are.
const ANN: u64 = 1;
const BOB: u64 = 2;
const MOVERS: u64 = 1;
const CREW: u64 = 2;
const EVERYBODY: u64 = 3;

/// Ann is in the movers, who are in the crew, who are in everybody. Bob is in
/// nothing.
fn tree() -> Flat {
    let mut tree = Flat::default();
    tree.put(active(person(ANN), &[group(MOVERS)]))
        .put(active(person(BOB), &[]))
        .put(group_record(group(MOVERS), &[group(CREW)]))
        .put(group_record(group(CREW), &[group(EVERYBODY)]))
        .put(group_record(group(EVERYBODY), &[]))
        .put(principal(
            node(7),
            PrincipalKind::NODE,
            PrincipalState::ACTIVE,
            &[],
        ));
    tree
}

fn named(kind: &str, id: ObjectId) -> Entity<'_> {
    Entity { kind, id }
}

/// A box as its manager writes it, with an attribute of every type.
struct TheBox(Vec<Entity<'static>>);

impl Resource for TheBox {
    fn kind(&self) -> &str {
        BOX
    }

    fn id(&self) -> ObjectId {
        object(1)
    }

    fn parents(&self) -> &[Entity<'_>] {
        &self.0
    }

    fn attributes(&self, w: &mut Attributes<'_, '_>) {
        w.bool("open", true);
        w.uint("tier", 255);
        w.uint("weight", u32::MAX);
        w.i64("balance", i64::MIN);
        w.u64("size", i64::MAX as u64);
        w.string("title", TITLE);
        w.uuid("serial", Uuid::MAX);
        w.id("maker", object(9));
        w.entity("owner", named("aspis.principal", person(BOB)));
        w.enumeration("color", EnumValue::Unknown(2));
        w.flags("marks", &["fragile"], 26);
        w.seq("labels", |s| {
            ["b", "a", "a"].iter().for_each(|l| s.string(l))
        });
        w.record("place", |r| {
            r.uint("row", 3);
            r.string("note", "left");
        });
        w.seq("stamps", |s| {
            for at in [5, i64::MAX as u64] {
                s.record(|r| {
                    r.id("by", object(9));
                    r.u64("at", at);
                });
            }
        });
        w.seq("teams", |s| s.entity(named("aspis.group", group(CREW))));
    }
}

const LOCAL: Context<'static> = Context {
    token: None,
    channel: Channel::Local,
    min_epoch: None,
};

/// Ann's request about a box, in its text's own form.
fn asked(context: &Context<'_>, parents: Vec<Entity<'static>>) -> Value {
    let mut buf = vec![0; MAX_TEXT];
    let ann = Principal(person(ANN));
    let text = evaluate(&mut buf, ann, context, LOOK, &TheBox(parents)).unwrap();
    serde_json::from_str(text).unwrap()
}

/// What the policy decision point does with a request's text.
fn put<R>(
    schemas: &Schemas,
    tree: &Flat,
    parents: &Table,
    request: &Value,
    then: impl FnOnce(&Question<'_>, &People<'_>) -> R,
) -> Result<R, NoQuestion> {
    let text = request.to_string();
    let read = request::evaluate(&text).unwrap();
    let mut people = People::new(tree);
    let question = schemas.question(
        &mut people,
        &read.subject,
        &read.context,
        &read.question,
        parents,
    )?;
    Ok(then(&question, &people))
}

fn entities(tree: &Flat, request: &Value) -> Result<Entities, NoQuestion> {
    put(&SCHEMAS, tree, &Table::new(), request, |q, _| {
        q.entities.clone()
    })
}

/// Whether a condition holds for a request.
fn holds(tree: &Flat, parents: &Table, request: &Value, condition: &str) -> bool {
    let text = format!("permit (principal, action, resource) when {{ {condition} }};");
    let answer = put(&SCHEMAS, tree, parents, request, |q, _| {
        decide(&q.request, one(&text).set(), &q.entities)
    });
    let (decision, errors) = answer.unwrap();
    assert_eq!(errors, 0, "{condition}");
    decision == Decision::Allow
}

fn cedar(kind: &str, id: ObjectId) -> Value {
    json!({ "type": kind.replace('.', "::"), "id": id.to_string() })
}

fn denied(why: Denial) -> NoQuestion {
    NoQuestion::No(No::Denied(why))
}

/// The same entities, built by hand in Cedar's own JSON.
#[test]
fn every_type_of_an_attribute() {
    let got = entities(&tree(), &asked(&LOCAL, vec![])).unwrap();
    let person_of = |n: u64, parents: Vec<Value>| json!({ "uid": cedar("aspis.principal", person(n)), "attrs": { "kind": "person" }, "parents": parents });
    let groups = |of: &[u64]| -> Vec<Value> {
        let groups = of.iter().map(|n| cedar("aspis.group", group(*n)));
        groups.collect()
    };
    let by_hand = json!([
        {
            "uid": cedar(BOX, object(1)),
            "attrs": {
                "open": true,
                "tier": 255,
                "weight": 4_294_967_295_u32,
                "balance": i64::MIN,
                "size": i64::MAX,
                "title": TITLE,
                "serial": "ffffffff-ffff-ffff-ffff-ffffffffffff",
                "maker": object(9).to_string(),
                "owner": cedar("aspis.principal", person(BOB)),
                // The second value, by its name. The second bit too, and the
                // two that have none stay together.
                "color": "green",
                "marks": ["fragile", "heavy", "@24"],
                "labels": ["a", "b"],
                "place": { "row": 3, "note": "left" },
                "stamps": [
                    { "by": object(9).to_string(), "at": 5 },
                    { "by": object(9).to_string(), "at": i64::MAX },
                ],
                "teams": groups(&[CREW]),
            },
            "parents": [],
        },
        person_of(ANN, groups(&[MOVERS, CREW, EVERYBODY])),
        person_of(BOB, vec![]),
        { "uid": cedar("aspis.group", group(CREW)), "attrs": {}, "parents": groups(&[EVERYBODY]) },
    ]);
    #[expect(clippy::disallowed_methods, reason = "to compare with, by hand")]
    let by_hand = Entities::from_json_value(by_hand, Some(&joined_by_cedar())).unwrap();
    assert!(got.deep_eq(&by_hand), "{got:?}\n{by_hand:?}");
}

/// Each value as a manager may send it, and what a policy sees.
#[test]
fn a_value_becomes_one_of_its_type() {
    let (tree, table) = (tree(), Table::new());
    let request = |attribute: &str, value: Value| {
        let mut request = asked(&LOCAL, vec![]);
        request["resource"]["properties"][attribute] = value;
        request
    };
    for (attribute, value, condition) in [
        // A number is one in a string, too.
        ("tier", json!(0), "resource.tier == 0"),
        ("tier", json!("7"), "resource.tier == 7"),
        ("balance", json!(-7), "resource.balance == -7"),
        ("size", json!("0"), "resource.size == 0"),
        (
            "size",
            json!("9223372036854775807"),
            "resource.size == 9223372036854775807",
        ),
        (
            "size",
            json!(i64::MIN),
            "resource.size == -9223372036854775808",
        ),
        ("open", json!(false), "!resource.open"),
        // A name that this schema has, one that it hasn't, and a number each.
        ("color", json!("red"), "resource.color == \"red\""),
        ("color", json!("blue"), "resource.color == \"blue\""),
        ("color", json!("@1"), "resource.color == \"red\""),
        ("color", json!("@7"), "resource.color == \"@7\""),
        (
            "color",
            json!("@18446744073709551615"),
            "resource.color == \"@18446744073709551615\"",
        ),
        ("marks", json!([]), "resource.marks.isEmpty()"),
        ("marks", json!(["@1"]), "resource.marks == [\"fragile\"]"),
        (
            "marks",
            json!(["@3"]),
            "resource.marks == [\"fragile\", \"heavy\"]",
        ),
        ("marks", json!(["@4"]), "resource.marks == [\"@4\"]"),
        (
            "marks",
            json!(["fragile", "@1"]),
            "resource.marks == [\"fragile\"]",
        ),
        (
            "marks",
            json!(["@5", "@9"]),
            "resource.marks == [\"fragile\", \"@12\"]",
        ),
        // A plain string that looks like a number stays what it is.
        ("title", json!("@1"), "resource.title == \"@1\""),
        ("title", json!(""), "resource.title == \"\""),
        ("labels", json!(["@1"]), "resource.labels == [\"@1\"]"),
        ("place", json!({ "row": "4" }), "resource.place == {row: 4}"),
        (
            "teams",
            json!([]),
            "resource has teams && resource.teams.isEmpty()",
        ),
    ] {
        let request = request(attribute, value);
        assert!(holds(&tree, &table, &request, condition), "{condition}");
        assert!(!holds(&tree, &table, &request, &format!("!({condition})")));
    }
    let longest = "x".repeat(MAX_STRING);
    let request = request("title", json!(longest));
    let condition = format!("resource.title == \"{longest}\"");
    assert!(holds(&tree, &table, &request, &condition));
}

/// None of these ends the call. Each is a no.
#[test]
fn an_attribute_that_is_wrong_denies() {
    let mut tree = tree();
    let admitted = person(3);
    let (kind, state) = (PrincipalKind::PERSON, PrincipalState::ADMITTED);
    tree.put(principal(admitted, kind, state, &[]));
    let entity = |kind: &str, id: ObjectId| json!({ "type": kind, "id": id.to_string() });
    let wrong = |attribute: &str, value: Option<Value>, why: Denial| {
        let mut request = asked(&LOCAL, vec![]);
        let all = &mut request["resource"]["properties"];
        match &value {
            Some(value) => all[attribute] = value.clone(),
            None => drop(all.as_object_mut().unwrap().remove(attribute).unwrap()),
        }
        let got = entities(&tree, &request).err();
        assert_eq!(got, Some(denied(why)), "{attribute}: {value:?}");
    };
    // Each type, given each value of another.
    let values = [
        json!(null),
        json!(true),
        json!(7),
        json!("x y"),
        json!([[]]),
        json!({ "a": 1 }),
    ];
    for (attribute, of_its_own) in [
        ("open", &[1][..]),
        ("tier", &[2]),
        ("size", &[2]),
        ("title", &[3]),
        ("maker", &[3]),
        ("color", &[]),
        ("marks", &[]),
        ("labels", &[]),
        ("owner", &[]),
        ("place", &[]),
        ("stamps", &[]),
        ("teams", &[]),
    ] {
        for (n, value) in values.iter().enumerate() {
            if !of_its_own.contains(&n) {
                wrong(attribute, Some(value.clone()), Denial::Object);
            }
        }
    }
    // Every one but `teams` has to be there, and nothing else may be.
    for attribute in [
        "open", "tier", "weight", "balance", "size", "title", "serial", "maker", "owner", "color",
        "marks", "labels", "place", "stamps",
    ] {
        wrong(attribute, None, Denial::Object);
    }
    wrong("note", Some(json!("x")), Denial::Object);
    // Numbers past the last, and in no one form.
    for number in [
        json!(1.5),
        json!(9_223_372_036_854_775_808_u64),
        json!("9223372036854775808"),
        json!("-9223372036854775809"),
        json!("18446744073709551615"),
        json!("99999999999999999999999999999999"),
        json!("00"),
        json!("01"),
        json!("-0"),
        json!("+1"),
        json!("1 "),
        json!("1e3"),
        json!(""),
        json!("-"),
    ] {
        wrong("size", Some(number), Denial::Object);
    }
    // Names of values.
    for name in [
        "",
        "@",
        "@01",
        "@-1",
        "@x",
        "@18446744073709551616",
        "Red",
        "a b",
    ] {
        wrong("color", Some(json!(name)), Denial::Object);
        wrong("marks", Some(json!([name])), Denial::Object);
    }
    wrong("marks", Some(json!(["@0"])), Denial::Object);
    // Structs.
    for place in [
        json!({}),
        json!({ "note": "x" }),
        json!({ "row": true }),
        json!({ "row": 1, "column": 1 }),
    ] {
        wrong("place", Some(place), Denial::Object);
    }
    wrong("stamps", Some(json!([{ "by": "x" }])), Denial::Object);
    // Principals and groups, by their type, and by what the tree says.
    for (owner, why) in [
        (entity("aspis.group", group(CREW)), Denial::Object),
        (entity("aspis.principal", person(99)), Denial::Missing),
        (entity("aspis.principal", group(CREW)), Denial::NotThat),
        (entity("aspis.principal", admitted), Denial::NotActive),
    ] {
        wrong("owner", Some(owner), why);
    }
    for (team, why) in [
        (entity("aspis.principal", person(BOB)), Denial::Object),
        (entity("aspis.group", group(99)), Denial::Missing),
        (entity("aspis.group", person(BOB)), Denial::NotThat),
    ] {
        wrong("teams", Some(json!([team])), why);
    }
    // A revoked group can't own anything, any more than one that is there.
    tree.revoke_id(&group(EVERYBODY));
    let mut request = asked(&LOCAL, vec![]);
    let revoked_group = entity("aspis.principal", group(EVERYBODY));
    request["resource"]["properties"]["owner"] = revoked_group;
    request["resource"]["properties"]["teams"] = json!([]);
    request["subject"]["id"] = json!(person(BOB).to_string());
    assert_eq!(
        entities(&tree, &request).err(),
        Some(denied(Denial::NotThat))
    );
}

/// What becomes of a box when its owner is revoked: it stays what it was to
/// the others, and a policy sees a principal of the kind `revoked` that is in
/// no group.
#[test]
fn an_owner_that_was_revoked() {
    let table = Table::new();
    let mut tree = tree();
    tree.put(active(person(BOB), &[group(CREW)]));
    let request = asked(&LOCAL, vec![]);
    let crew = format!("aspis::group::\"{}\"", group(CREW));
    let everybody = format!("aspis::group::\"{}\"", group(EVERYBODY));
    let bob = format!("aspis::principal::\"{}\"", person(BOB));
    // Whether each condition holds while Bob is there, and once he isn't.
    // None of them ends in an error, which `holds` looks at.
    let conditions = [
        ("true".to_string(), true, true),
        // Who it is stays, also for a policy that names them.
        (format!("resource.owner == {bob}"), true, true),
        ("resource.owner == principal".into(), false, false),
        ("resource.owner.kind == \"revoked\"".into(), false, true),
        ("resource.owner.kind == \"person\"".into(), true, false),
        // **The cost that was taken:** a rule about the owner's group stops
        // holding, at every level of it.
        (format!("resource.owner in {crew}"), true, false),
        (format!("resource.owner in {everybody}"), true, false),
        // One with "or revoked" goes on, and one with `unless` turns around.
        (
            format!("resource.owner in {crew} || resource.owner.kind == \"revoked\""),
            true,
            true,
        ),
        (format!("!(resource.owner in {crew})"), false, true),
        // The others keep their groups, and the box its own.
        (format!("principal in {crew}"), true, true),
        (format!("resource.teams.contains({crew})"), true, true),
        ("principal in resource.teams".into(), true, true),
        ("principal.kind == \"person\"".into(), true, true),
    ];
    for (condition, want, _) in &conditions {
        assert_eq!(
            holds(&tree, &table, &request, condition),
            *want,
            "{condition}"
        );
    }
    tree.revoke_id(&person(BOB));
    for (condition, _, want) in &conditions {
        assert_eq!(
            holds(&tree, &table, &request, condition),
            *want,
            "{condition}"
        );
    }

    // The entities, by hand: only Bob's differs from somebody's who is there.
    let got = entities(&tree, &request).unwrap();
    let uid = EntityUid::from_json(cedar("aspis.principal", person(BOB))).unwrap();
    assert_eq!(got.ancestors(&uid).unwrap().count(), 0);
    let attributes: Vec<_> = got.get(&uid).unwrap().attrs().collect();
    match &attributes[..] {
        [("kind", Ok(EvalResult::String(kind)))] => assert_eq!(kind, "revoked"),
        other => panic!("{other:?}"),
    }

    // As who asks, he is denied for what he owns.
    let mut his = request.clone();
    his["subject"]["id"] = json!(person(BOB).to_string());
    assert_eq!(entities(&tree, &his).err(), Some(denied(Denial::Revoked)));
    // An owner that isn't in use yet, or that never was, closes the box.
    let (kind, state) = (PrincipalKind::PERSON, PrincipalState::ADMITTED);
    let mut other = tree.clone();
    other.markers.clear();
    assert_eq!(
        entities(&other, &request).err(),
        Some(denied(Denial::Missing))
    );
    other.put(principal(person(BOB), kind, state, &[]));
    assert_eq!(
        entities(&other, &request).err(),
        Some(denied(Denial::NotActive))
    );
}

/// **Nothing about a box changes when its owner is suspended,** and nothing
/// when the owner is active again. Whatever a policy asks of the owner, it gets
/// the same, and nothing tells it that the owner is suspended.
#[test]
fn an_owner_that_is_suspended() {
    let table = Table::new();
    let request = asked(&LOCAL, vec![]);
    let with = |state| {
        let mut tree = tree();
        let kind = PrincipalKind::PERSON;
        tree.put(principal(person(BOB), kind, state, &[group(CREW)]));
        tree
    };
    let there = with(PrincipalState::ACTIVE);
    let suspended = with(PrincipalState::SUSPENDED);
    let crew = format!("aspis::group::\"{}\"", group(CREW));
    let everybody = format!("aspis::group::\"{}\"", group(EVERYBODY));
    let movers = format!("aspis::group::\"{}\"", group(MOVERS));
    let bob = format!("aspis::principal::\"{}\"", person(BOB));
    for (condition, want) in [
        ("true".to_string(), true),
        (format!("resource.owner == {bob}"), true),
        ("resource.owner == principal".into(), false),
        (format!("resource.owner in {crew}"), true),
        (format!("resource.owner in {everybody}"), true),
        (format!("resource.owner in {movers}"), false),
        ("resource.owner.kind == \"person\"".into(), true),
        ("resource.owner.kind == \"revoked\"".into(), false),
        ("resource.owner.kind == \"suspended\"".into(), false),
        (format!("principal in {everybody}"), true),
    ] {
        // `when`, and then `unless`, which is the other way round.
        for (word, want) in [("when", want), ("unless", !want)] {
            let text = format!("permit (principal, action, resource) {word} {{ {condition} }};");
            let want = if want {
                Decision::Allow
            } else {
                Decision::Deny
            };
            for tree in [&there, &suspended, &there] {
                let got = put(&SCHEMAS, tree, &table, &request, |q, _| {
                    decide(&q.request, one(&text).set(), &q.entities)
                });
                assert_eq!(got, Ok((want, 0)), "{text}");
            }
        }
    }
    // All that Cedar gets is the same, and so is all that the answer rests on.
    let rests_on = |tree: &Flat| {
        put(&SCHEMAS, tree, &table, &request, |_, people| {
            people.depends.clone()
        })
    };
    assert!(entities(&there, &request).unwrap() == entities(&suspended, &request).unwrap());
    assert_eq!(rests_on(&there), rests_on(&suspended));

    // As who asks, Bob is denied, also for what he owns.
    let mut his = request.clone();
    his["subject"]["id"] = json!(person(BOB).to_string());
    assert!(entities(&there, &his).is_ok());
    assert_eq!(
        entities(&suspended, &his).err(),
        Some(denied(Denial::NotActive))
    );

    // Suspended, and more than that: each closes the box.
    let whole = Prefix::new(&Key::Principal(person(BOB)).path(), 17 * 8).unwrap();
    let person_of = |kind, groups: &[ObjectId]| {
        let mut tree = tree();
        tree.put(principal(
            person(BOB),
            kind,
            PrincipalState::SUSPENDED,
            groups,
        ));
        tree
    };
    let mut in_a_revoked_group = person_of(PrincipalKind::PERSON, &[group(9)]);
    in_a_revoked_group.revoke_id(&group(9));
    for (tree, why) in [
        (person_of(PrincipalKind(9), &[]), Denial::NotActive),
        (
            person_of(PrincipalKind::PERSON, &[group(9)]),
            Denial::Missing,
        ),
        (in_a_revoked_group, Denial::Revoked),
    ] {
        assert_eq!(entities(&tree, &request).err(), Some(denied(why)));
    }
    // A whole authority that was revoked, asked about by a node of another.
    // The box has no teams here: theirs is the same authority, and would close
    // the box by itself.
    let mut by_a_node = request.clone();
    by_a_node["subject"]["id"] = json!(node(7).to_string());
    by_a_node["resource"]["properties"]["teams"] = json!([]);
    let mut of_the_node = by_a_node.clone();
    of_the_node["resource"]["properties"]["owner"]["id"] = json!(node(7).to_string());
    let mut tree = suspended.clone();
    assert!(entities(&tree, &by_a_node).is_ok());
    tree.revoke(whole);
    // The node's own box stays open, so it is the owner alone that closes.
    assert!(entities(&tree, &of_the_node).is_ok());
    assert_eq!(
        entities(&tree, &by_a_node).err(),
        Some(denied(Denial::Revoked))
    );
}

/// **It holds for every attribute that names a principal,** not for owners
/// alone, and in a struct too. So somebody who was denied because of who
/// approved a thing is permitted once that one is removed. ADR 0085, rule 13
/// says so. While the approver is only suspended, nothing changes.
#[test]
fn an_approver_that_was_suspended_and_then_revoked() {
    let owner = "\"owner\": aspis::principal";
    let texts = [committed(), fixtures()].concat();
    let texts = texts.iter().map(|text| {
        let more = "\"approver\": aspis::principal, \"by\": { \"clerk\": aspis::principal }";
        text.replace(owner, &format!("{owner}, {more}"))
    });
    let texts: Vec<String> = texts.collect();
    let schemas = Schemas::join(texts.iter().map(|text| &**text)).unwrap();
    let mut tree = tree();
    tree.put(active(person(BOB), &[group(CREW)]));
    let entity = |n: u64| json!({ "type": "aspis.principal", "id": person(n).to_string() });
    for place in ["approver", "by.clerk"] {
        let mut request = asked(&LOCAL, vec![]);
        let all = &mut request["resource"]["properties"];
        // Ann owns it herself, and is active.
        all["owner"] = entity(ANN);
        all["approver"] = entity(ANN);
        all["by"] = json!({ "clerk": entity(ANN) });
        match place {
            "approver" => all["approver"] = entity(BOB),
            _ => all["by"]["clerk"] = entity(BOB),
        }
        let text = |word: &str| {
            format!(
                "permit (principal, action, resource) {word} {{ \
                 resource.{place} in aspis::group::\"{}\" }};",
                group(CREW)
            )
        };
        let asks = |tree: &Flat, word: &str| {
            put(&schemas, tree, &Table::new(), &request, |q, _| {
                decide(&q.request, one(&text(word)).set(), &q.entities)
            })
        };
        let permits = |tree: &Flat| asks(tree, "unless");
        let mut later = tree.clone();
        for state in [
            PrincipalState::ACTIVE,
            PrincipalState::SUSPENDED,
            PrincipalState::ACTIVE,
        ] {
            let kind = PrincipalKind::PERSON;
            later.put(principal(person(BOB), kind, state, &[group(CREW)]));
            assert_eq!(permits(&later).unwrap(), (Decision::Deny, 0), "{place}");
            let when = asks(&later, "when");
            assert_eq!(when.unwrap(), (Decision::Allow, 0), "{place}");
        }
        later.revoke_id(&person(BOB));
        assert_eq!(permits(&later).unwrap(), (Decision::Allow, 0), "{place}");
        // One who never was there still closes it.
        later.markers.clear();
        assert_eq!(permits(&later), Err(denied(Denial::Missing)), "{place}");
    }
}

#[test]
fn an_action_or_a_type_that_nobody_declares_is_a_mistake() {
    let tree = tree();
    let with = |action: &str, kind: &str| {
        let mut request = asked(&LOCAL, vec![]);
        request["action"]["name"] = json!(action);
        request["resource"]["type"] = json!(kind);
        entities(&tree, &request).err()
    };
    assert_eq!(with(LOOK, BOX), None);
    assert_eq!(with(SHAKE, BOX), None);
    assert_eq!(
        with("org.example.shelf/1/peek", BOX),
        Some(NoQuestion::Shape)
    );
    assert_eq!(with(LOOK, "org.example.barrel"), Some(NoQuestion::Shape));
    // Both are there, and the type doesn't have the action.
    let action = Some(denied(Denial::Action));
    assert_eq!(with(LOOK, "org.example.shelf"), action);
    assert_eq!(with("aspis.pdp/1/evaluate", BOX), action);
    assert_eq!(with("org.example.base/1/ping", BOX), action);
}

#[test]
fn the_session_is_in_the_context() {
    let (tree, table) = (tree(), Table::new());
    let token = |scopes| Context {
        token: Some(Token {
            iss: "https://idp.example",
            scopes,
            exp: 1_800_000_000,
            acr: Some(TITLE),
            auth_time: None,
        }),
        channel: Channel::Remote(node(7)),
        min_epoch: NonZeroU64::new(12),
    };
    let mut request = asked(&token(&[SHAKE]), vec![]);
    // The caller's own word for the scopes doesn't count.
    request["context"]["aspis"]["action_scopes"] = json!([SHAKE]);
    for condition in [
        "context.channel == \"remote\"",
        "context has node && context.node.kind == \"node\"",
        "context.token.iss == \"https://idp.example\"",
        "context.token.exp == 1800000000",
        "context.token has acr && !(context.token has auth_time)",
        &format!("context.token.scopes == [\"{SHAKE}\"]"),
        &format!("context.action_scopes == [\"{LOOK}\", \"{READ}\"]"),
    ] {
        assert!(holds(&tree, &table, &request, condition), "{condition}");
    }
    let local = asked(&LOCAL, vec![]);
    for condition in [
        "context.channel == \"local\"",
        "!(context has node)",
        "!(context has token)",
    ] {
        assert!(holds(&tree, &table, &local, condition), "{condition}");
    }

    // The shipped ceiling, by the method, by its group, and by neither.
    let permit = "permit (principal, action, resource);";
    let mut set = one(permit);
    let ceiling = TOKEN_CEILING.text(&group(1));
    set.load(Kind::Policy, "ceiling", &ceiling).unwrap();
    let decides = |context: &Context<'_>| {
        let request = asked(context, vec![]);
        let answer = put(&SCHEMAS, &tree, &table, &request, |q, _| {
            decide(&q.request, set.set(), &q.entities)
        });
        answer.unwrap()
    };
    assert_eq!(decides(&token(&[LOOK])), (Decision::Allow, 0));
    assert_eq!(decides(&token(&[READ])), (Decision::Allow, 0));
    assert_eq!(decides(&token(&[SHAKE])), (Decision::Deny, 0));
    assert_eq!(decides(&token(&[])), (Decision::Deny, 0));
    assert_eq!(decides(&LOCAL), (Decision::Deny, 0));

    // A node that is no node, or that isn't there.
    for (n, why) in [(person(BOB), Denial::NotThat), (node(8), Denial::Missing)] {
        let mut remote = token(&[LOOK]);
        remote.channel = Channel::Remote(n);
        let got = entities(&tree, &asked(&remote, vec![])).err();
        assert_eq!(got, Some(denied(why)));
    }
}

/// A grant to a group is one for its members, at every level, for as long as
/// they are in it.
#[test]
fn a_grant_to_a_group_is_one_for_its_members() {
    let mut templates = Templates::new();
    let text = format!(
        "permit (principal in ?principal, action in [aspis::Action::\"{READ}\"], resource == ?resource);"
    );
    templates.load("read", &text).unwrap();
    let the_box = SCHEMAS.object(BOX, &object(1)).unwrap();
    let mut permits = |tree: &Flat, grantee: ObjectId, who: ObjectId, action: &str| {
        templates.unlink_all();
        let grantee = SCHEMAS.grantee(&grantee).unwrap();
        templates
            .link("read", "grant", grantee, the_box.clone())
            .unwrap();
        let mut request = asked(&LOCAL, vec![]);
        request["subject"]["id"] = json!(who.to_string());
        request["action"]["name"] = json!(action);
        let answer = put(&SCHEMAS, tree, &Table::new(), &request, |q, _| {
            templates.ask(&q.request, &q.entities)
        });
        let said = answer.unwrap();
        assert_eq!(said.errors, 0);
        assert!(said.permit.is_empty() || said.permit == ["grant"]);
        !said.permit.is_empty()
    };
    let mut tree = tree();
    let (ann, bob) = (person(ANN), person(BOB));
    for (grantee, who, want) in [
        (ann, ann, true),
        (ann, bob, false),
        // A member, a member of a group in it, and one further down.
        (group(MOVERS), ann, true),
        (group(CREW), ann, true),
        (group(EVERYBODY), ann, true),
        // Somebody outside.
        (group(MOVERS), bob, false),
        (group(EVERYBODY), bob, false),
        // A group that nobody is in.
        (group(9), ann, false),
    ] {
        assert_eq!(permits(&tree, grantee, who, LOOK), want, "{grantee} {who}");
        // The template's group doesn't have this one.
        assert!(!permits(&tree, grantee, who, SHAKE));
    }
    // Taken out, once as a member, and once with the whole group.
    tree.put(active(ann, &[]));
    assert!(!permits(&tree, group(MOVERS), ann, LOOK));
    assert!(!permits(&tree, group(EVERYBODY), ann, LOOK));
    tree.put(active(ann, &[group(MOVERS)]));
    assert!(permits(&tree, group(CREW), ann, LOOK));
    tree.put(group_record(group(MOVERS), &[]));
    assert!(permits(&tree, group(MOVERS), ann, LOOK));
    assert!(!permits(&tree, group(CREW), ann, LOOK));
    // Put in.
    tree.put(active(bob, &[group(CREW)]));
    assert!(permits(&tree, group(EVERYBODY), bob, LOOK));
    assert!(!permits(&tree, group(MOVERS), bob, LOOK));
}

/// Several grants at once: each that permits is named, and one that ends in an
/// error takes nothing from the others.
#[test]
fn each_grant_speaks_for_itself() {
    let tree = tree();
    let mut templates = Templates::new();
    let head = format!(
        "permit (principal in ?principal, action in [aspis::Action::\"{READ}\"], resource == ?resource)"
    );
    for (name, condition) in [
        ("all", "true"),
        ("none", "resource.title == \"\""),
        ("overflows", "resource.balance - 1 < 0"),
    ] {
        let text = format!("{head} when {{ {condition} }};");
        templates.load(name, &text).unwrap();
        // One that isn't Ann's as well.
        for who in [ANN, BOB] {
            let who = person(who);
            let grantee = SCHEMAS.grantee(&who).unwrap();
            let the_box = SCHEMAS.object(BOX, &object(1)).unwrap();
            let link = format!("{name} {who}");
            templates.link(name, &link, grantee, the_box).unwrap();
        }
    }
    let ask = |templates: &Templates| {
        let request = asked(&LOCAL, vec![]);
        let answer = put(&SCHEMAS, &tree, &Table::new(), &request, |q, _| {
            templates.ask(&q.request, &q.entities)
        });
        answer.unwrap()
    };
    let said = ask(&templates);
    assert_eq!(said.permit, [format!("all {}", person(ANN))]);
    assert_eq!(said.errors, 1);
    // Templates alone say nothing.
    templates.unlink_all();
    assert_eq!(
        ask(&templates),
        aspis_policy_load::templates::Said::default()
    );
}

/// The subject, the box's owner and its teams each have their groups.
#[test]
fn groups_of_everybody_that_a_question_names() {
    let mut tree = tree();
    let table = Table::new();
    tree.put(active(person(BOB), &[group(MOVERS)]));
    let request = asked(&LOCAL, vec![]);
    let of = |n: u64| format!("aspis::group::\"{}\"", group(n));
    for condition in [
        format!("principal in {}", of(EVERYBODY)),
        format!("resource.owner in {}", of(EVERYBODY)),
        "resource has teams && principal in resource.teams".into(),
        format!(
            "resource has teams && resource.teams.contains({})",
            of(CREW)
        ),
    ] {
        assert!(holds(&tree, &table, &request, &condition), "{condition}");
    }
    // Everything that the answer rests on is known.
    let paths = put(&SCHEMAS, &tree, &table, &request, |_, people| {
        people.depends.len()
    });
    assert_eq!(paths, Ok(5));

    // A circle of groups ends, and each is in the others.
    tree.put(group_record(group(EVERYBODY), &[group(MOVERS)]));
    let of = |n: u64| format!("principal in {}", of(n));
    for n in [MOVERS, CREW, EVERYBODY] {
        assert!(holds(&tree, &table, &request, &of(n)));
    }

    // An external principal is one to the shipped policy.
    let (kind, state) = (PrincipalKind::EXTERNAL, PrincipalState::ACTIVE);
    tree.put(principal(person(ANN), kind, state, &[group(MOVERS)]));
    let mut set = one("permit (principal, action, resource);");
    let external = EXTERNAL_PRINCIPALS.text(&group(1));
    set.load(Kind::Policy, "external", &external).unwrap();
    let answer = put(&SCHEMAS, &tree, &table, &request, |q, _| {
        decide(&q.request, set.set(), &q.entities)
    });
    assert_eq!(answer, Ok((Decision::Deny, 0)));
}

#[test]
fn a_grant_on_what_is_above() {
    let tree = tree();
    let shelf = "org.example.shelf";
    let mut table = Table::new();
    let directory = |kind, parent| Directory { kind, parent };
    // The box is in a shelf, in a box, in a shelf.
    table.put(object(2), &directory(shelf, Some(object(3))));
    table.put(object(3), &directory(BOX, Some(object(4))));
    table.put(object(4), &directory(shelf, None));
    let request = asked(&LOCAL, vec![named(shelf, object(2))]);
    let text = |resource: &str| {
        format!(
            "permit (principal in ?principal, action in [aspis::Action::\"{READ}\"], resource {resource} ?resource);"
        )
    };
    let mut templates = Templates::new();
    templates.load("==", &text("==")).unwrap();
    templates.load("in", &text("in")).unwrap();
    let mut permits = |template: &str, object: EntityUid| {
        templates.unlink_all();
        let ann = SCHEMAS.grantee(&person(ANN)).unwrap();
        templates.link(template, "grant", ann, object).unwrap();
        let answer = put(&SCHEMAS, &tree, &table, &request, |q, _| {
            assert_eq!(q.above.len(), 3);
            templates.ask(&q.request, &q.entities)
        });
        let said = answer.unwrap();
        assert_eq!(said.errors, 0);
        said.permit == ["grant"]
    };
    let uid = |kind: &str, n: u64| SCHEMAS.object(kind, &object(n)).unwrap();
    for (n, kind) in [(1, BOX), (2, shelf), (3, BOX), (4, shelf)] {
        assert!(permits("in", uid(kind, n)), "{n}");
        assert_eq!(permits("==", uid(kind, n)), n == 1, "{n}");
        // Another type isn't the same object.
        let other = if kind == BOX { shelf } else { BOX };
        assert!(!permits("in", uid(other, n)));
    }
    assert!(!permits("in", uid(shelf, 5)));

    // One above that isn't in the table, and one of a type that nobody
    // declares, or that a box can't be in.
    let with = |table: &Table, kind: &'static str| {
        let request = asked(&LOCAL, vec![named(kind, object(2))]);
        put(&SCHEMAS, &tree, table, &request, |_, _| ()).err()
    };
    assert_eq!(with(&Table::new(), shelf), Some(denied(Denial::Parent)));
    for (kind, why) in [
        ("org.example.barrel", Denial::Parent),
        ("org.example.widget", Denial::Object),
    ] {
        let mut table = Table::new();
        table.put(object(2), &directory(kind, None));
        assert_eq!(with(&table, kind), Some(denied(why)));
    }
}

/// The committed fragments with one more.
fn with_fragment(text: &str) -> Schemas {
    let mut texts = common::committed();
    texts.push(text.into());
    Schemas::join(texts.iter().map(|t| &**t)).unwrap()
}

/// `aspis.principal` is an object type like any other, and a principal may
/// ask about itself.
#[test]
fn a_question_about_a_principal_or_a_group() {
    let schemas = with_fragment(
        r#"namespace aspis {
            action "aspis.registry/1/look" appliesTo {
                principal: [aspis::principal],
                resource: [aspis::principal, aspis::group],
                context: aspis::Context
            };
        }"#,
    );
    let mut tree = tree();
    let suspended = person(3);
    let state = PrincipalState::SUSPENDED;
    tree.put(principal(
        suspended,
        PrincipalKind::PERSON,
        state,
        &[group(CREW)],
    ));
    let ask = |tree: &Flat, who: u64, kind: &str, id: ObjectId, attributes: &Value, text: &str| {
        let mut request = asked(&LOCAL, vec![]);
        request["subject"]["id"] = json!(person(who).to_string());
        request["action"]["name"] = json!("aspis.registry/1/look");
        request["resource"] =
            json!({ "type": kind, "id": id.to_string(), "properties": attributes });
        let mut set = one(text);
        if text.starts_with("forbid") {
            set.load(Kind::Policy, "all", "permit (principal, action, resource);")
                .unwrap();
        }
        put(&schemas, tree, &Table::new(), &request, |q, people| {
            (
                decide(&q.request, set.set(), &q.entities),
                people.depends.len(),
            )
        })
    };
    let about = |kind: &str, id: ObjectId, attributes: &Value, condition: &str| {
        let text = format!("permit (principal, action, resource) when {{ {condition} }};");
        ask(&tree, ANN, kind, id, attributes, &text).map(|(decision, _)| decision)
    };
    let yes = Ok((Decision::Allow, 0));
    let a_person = json!({ "kind": "person" });
    let nothing = json!({});
    let of = "aspis.principal";
    let same = "principal == resource && resource.kind == \"person\"";
    assert_eq!(about(of, person(ANN), &a_person, same), yes);
    let other = "principal != resource";
    assert_eq!(about(of, person(BOB), &a_person, other), yes);
    assert_eq!(about("aspis.group", group(CREW), &nothing, "true"), yes);

    // The tree's groups are there, whoever asks: a rule that protects the
    // members of a group protects them from everybody. Ann is in the movers,
    // who are in the crew. That one is in everybody.
    let forbid = |n: u64| {
        let group = group(n);
        format!("forbid (principal, action, resource in aspis::group::\"{group}\");")
    };
    for text in [forbid(MOVERS), forbid(CREW), forbid(EVERYBODY)] {
        assert_eq!(schemas.validate(Kind::Policy, &text), Ok(()));
    }
    for (who, kind, id, attributes, in_these) in [
        (
            ANN,
            of,
            person(ANN),
            &a_person,
            &[MOVERS, CREW, EVERYBODY][..],
        ),
        (BOB, of, person(ANN), &a_person, &[MOVERS, CREW, EVERYBODY]),
        (ANN, of, person(BOB), &a_person, &[]),
        // In any state: else nobody could make somebody active again.
        (BOB, of, suspended, &a_person, &[CREW, EVERYBODY]),
        (
            ANN,
            "aspis.group",
            group(MOVERS),
            &nothing,
            &[MOVERS, CREW, EVERYBODY],
        ),
        (
            BOB,
            "aspis.group",
            group(CREW),
            &nothing,
            &[CREW, EVERYBODY],
        ),
        (BOB, "aspis.group", group(EVERYBODY), &nothing, &[EVERYBODY]),
    ] {
        for n in [MOVERS, CREW, EVERYBODY] {
            let want = match in_these.contains(&n) {
                true => Decision::Deny,
                false => Decision::Allow,
            };
            let got = ask(&tree, who, kind, id, attributes, &forbid(n));
            let got = got.map(|(decision, _)| decision);
            assert_eq!(got, Ok((want, 0)), "{who} about {id} in {n}");
        }
    }
    // Two groups in each other: each is in the other, whoever asks.
    let mut circle = tree.clone();
    circle.put(group_record(group(CREW), &[group(MOVERS)]));
    for (id, n) in [(MOVERS, CREW), (CREW, MOVERS), (CREW, CREW)] {
        let got = ask(&circle, BOB, "aspis.group", group(id), &nothing, &forbid(n));
        let got = got.map(|(decision, _)| decision);
        assert_eq!(got, Ok((Decision::Deny, 0)), "{id} in {n}");
    }

    // What the answer rests on: Bob, Ann and her three groups, and Bob, a
    // group and the one above it.
    let depends = |kind: &str, id: ObjectId, attributes: &Value| {
        ask(&tree, BOB, kind, id, attributes, &forbid(CREW)).map(|(_, depends)| depends)
    };
    assert_eq!(depends(of, person(ANN), &a_person), Ok(5));
    assert_eq!(depends("aspis.group", group(CREW), &nothing), Ok(3));

    // A manager that says something else than the tree, about anybody.
    let service = json!({ "kind": "service" });
    for n in [ANN, BOB] {
        let got = about(of, person(n), &service, "true");
        assert_eq!(got, Err(denied(Denial::Object)));
    }
    // Of these nobody knows the groups, so no such rule could hold.
    let mut without = tree.clone();
    without.revoke_id(&person(5));
    without.put((Key::Principal(person(6)).path(), vec![1; 40]));
    without.put(active(person(7), &[group(99)]));
    for (kind, id, attributes, why) in [
        (of, person(4), &a_person, Denial::Missing),
        (of, person(5), &a_person, Denial::Revoked),
        (of, person(6), &a_person, Denial::Unreadable),
        (of, person(7), &a_person, Denial::Missing),
        (of, group(CREW), &a_person, Denial::NotThat),
        ("aspis.group", group(99), &nothing, Denial::Missing),
        ("aspis.group", person(BOB), &nothing, Denial::NotThat),
    ] {
        let got = ask(&without, BOB, kind, id, attributes, &forbid(CREW));
        assert_eq!(got.err(), Some(denied(why)), "{id}");
    }
}

/// A node that was admitted and isn't active yet may ask to be enrolled, and
/// for nothing else: the rule gets the action that was asked for (C36).
#[test]
fn an_admitted_node_may_ask_for_its_enrollment_alone() {
    let mut tree = tree();
    let state = PrincipalState::ADMITTED;
    tree.put(principal(node(8), PrincipalKind::NODE, state, &[]))
        .put(principal(person(3), PrincipalKind::PERSON, state, &[]));
    let set = one("permit (principal, action, resource);");
    let ask = |who: ObjectId, action: &str| {
        let mut request = asked(&LOCAL, vec![]);
        request["subject"]["id"] = json!(who.to_string());
        request["action"]["name"] = json!(action);
        request["resource"] = json!({ "type": "aspis.ca", "id": object(1).to_string() });
        put(&SCHEMAS, &tree, &Table::new(), &request, |q, _| {
            decide(&q.request, set.set(), &q.entities)
        })
    };
    let (yes, no) = (Ok((Decision::Allow, 0)), Err(denied(Denial::NotActive)));
    let discover = "aspis.catalog/1/discover";
    let (enroll, renew) = ("aspis.ca/1/enroll", "aspis.ca/1/renew");
    for action in [enroll, renew] {
        assert_eq!(ask(node(7), action), yes, "{action}");
        assert_eq!(ask(person(3), action), no, "{action}");
    }
    assert_eq!(ask(node(8), enroll), yes);
    assert_eq!(ask(node(8), renew), no);
    // `discover` is for the type `aspis.ca` too, so it is the node's state that
    // denies here.
    assert_eq!(ask(node(7), discover), yes);
    assert_eq!(ask(node(8), discover), no);
}

/// A number of a few octets may stand for many names. All that an object's
/// attributes hold is counted as if a manager had sent the names.
#[test]
fn numbers_that_become_names_have_a_bound() {
    let pairs = |of: &mut dyn Iterator<Item = u32>| {
        let all: Vec<_> = of.map(|n| format!("{}=f{n}", 1u64 << n)).collect();
        all.join(",")
    };
    let all = pairs(&mut (0..64));
    let schemas = with_fragment(&format!(
        "namespace a {{ entity b = {{
            @flags(\"{all}\") one?: Set<String>,
            @flags(\"{all}\") many?: Set<Set<String>>,
            @values(\"1=red\") colors?: Set<String>,
        }}; }}
        namespace aspis {{ action \"a.b/1/look\" appliesTo {{
            principal: [aspis::principal], resource: [a::b], context: aspis::Context
        }}; }}"
    ));
    let tree = tree();
    let ask = |attribute: &str, value: Value, condition: &str| {
        let mut request = asked(&LOCAL, vec![]);
        request["action"]["name"] = json!("a.b/1/look");
        request["resource"] = json!({
            "type": "a.b", "id": object(1).to_string(), "properties": { attribute: value }
        });
        let set = one(&format!(
            "permit (principal, action, resource) when {{ {condition} }};"
        ));
        put(&schemas, &tree, &Table::new(), &request, |q, _| {
            decide(&q.request, set.set(), &q.entities)
        })
    };
    let yes = Ok((Decision::Allow, 0));
    // Again and again the same costs its names once.
    let every = format!("@{}", u64::MAX);
    let again = vec![every.clone(); 2_000];
    let has = "resource has one && resource.one.containsAll([\"f0\", \"f63\"])";
    assert_eq!(ask("one", json!(again), has), yes);
    let red = "resource has colors && resource.colors == [\"red\"]";
    assert_eq!(ask("colors", json!(vec!["@1"; 2_000]), red), yes);

    // Each differs, by one flag that isn't there: 63 names, the list of them,
    // and one list around all.
    let lists = |n: u32| -> Value {
        let each = (0..n).map(|n| json!([format!("@{}", u64::MAX ^ (1 << n))]));
        each.collect()
    };
    let most = (MAX_VALUES as u32 - 1) / 64;
    assert_eq!(most, 39);
    let has = "resource has many";
    assert_eq!(ask("many", lists(most), has), yes);
    let limit = Err(NoQuestion::No(No::Limit));
    assert_eq!(ask("many", lists(most + 1), has), limit);
}

/// One group above many others is a membership of each of them.
#[test]
fn memberships_have_a_bound() {
    // Every principal is in a group of its own that is in all of 128 others.
    // The question names as many as its paths have room for.
    let shared: Vec<ObjectId> = (1_000..1_127).map(group).collect();
    let with = |people: u64| {
        let mut tree = tree();
        for g in &shared {
            tree.put(group_record(*g, &[]));
        }
        tree.put(group_record(group(500), &shared));
        tree.put(active(person(ANN), &[]));
        tree.put(active(person(BOB), &[]));
        let mut teams = Vec::new();
        for n in 0..people {
            tree.put(group_record(group(2_000 + n), &[group(500)]));
            teams.push(json!({ "type": "aspis.group", "id": group(2_000 + n).to_string() }));
        }
        let mut request = asked(&LOCAL, vec![]);
        request["resource"]["properties"]["teams"] = json!(teams);
        entities(&tree, &request).map(|_| ())
    };
    // 128 groups above each.
    let most = limits::MEMBERSHIPS / 128;
    assert_eq!(with(most as u64), Ok(()));
    assert_eq!(with(most as u64 + 1), Err(NoQuestion::No(No::Limit)));
}

/// Whoever asks and is named as well is one entity.
#[test]
fn the_owner_may_ask() {
    let tree = tree();
    let mut request = asked(&LOCAL, vec![]);
    let ann = json!({ "type": "aspis.principal", "id": person(ANN).to_string() });
    request["resource"]["properties"]["owner"] = ann;
    let owner = "resource.owner == principal && resource.owner.kind == \"person\"";
    assert!(holds(&tree, &Table::new(), &request, owner));
    let known = put(&SCHEMAS, &tree, &Table::new(), &request, |_, people| {
        people.principals().len()
    });
    assert_eq!(known, Ok(1));
}
