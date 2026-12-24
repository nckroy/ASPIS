// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A question from a manager's text to Cedar's answer: every type of an
//! attribute, what is wrong with one, who asks, grants to groups, and the
//! objects above an object.

mod common;

use std::num::NonZeroU64;

use aspis_authzen::{
    Attributes, Channel, Context, Entity, EnumValue, MAX_STRING, MAX_TEXT, Principal, Resource,
    Token, evaluate,
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_policy::{
    Denial, No, People, limits,
    parents::{Directory, Table},
    request,
    shipped::{EXTERNAL_PRINCIPALS, TOKEN_CEILING},
};
use aspis_policy_load::{
    Schemas, Templates,
    question::{NoQuestion, Question},
};
use aspis_tree::record::{PrincipalKind, PrincipalState};
use cedar_policy::{Decision, Entities, EntityUid};
use common::{
    LOOK, READ, SCHEMAS, SHAKE, decide, joined_by_cedar, one,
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
    let suspended = person(3);
    let (kind, state) = (PrincipalKind::PERSON, PrincipalState::SUSPENDED);
    tree.put(principal(suspended, kind, state, &[]));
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
        (entity("aspis.principal", suspended), Denial::NotActive),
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
    tree.revoke_id(&person(BOB));
    let got = entities(&tree, &asked(&LOCAL, vec![])).err();
    assert_eq!(got, Some(denied(Denial::Revoked)));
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
    set.load(aspis_policy_load::Kind::Policy, "ceiling", &ceiling)
        .unwrap();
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
    set.load(aspis_policy_load::Kind::Policy, "external", &external)
        .unwrap();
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

/// `aspis.principal` is an object type like any other, and a principal may
/// ask about itself.
#[test]
fn a_question_about_a_principal_or_a_group() {
    let schemas = {
        let registry = r#"namespace aspis {
            action "aspis.registry/1/look" appliesTo {
                principal: [aspis::principal],
                resource: [aspis::principal, aspis::group],
                context: aspis::Context
            };
        }"#;
        let mut texts = common::committed();
        texts.push(registry.into());
        Schemas::join(texts.iter().map(|t| &**t)).unwrap()
    };
    let tree = tree();
    let about = |kind: &str, id: ObjectId, attributes: Value, condition: &str| {
        let mut request = asked(&LOCAL, vec![]);
        request["action"]["name"] = json!("aspis.registry/1/look");
        request["resource"] =
            json!({ "type": kind, "id": id.to_string(), "properties": attributes });
        let set = one(&format!(
            "permit (principal, action, resource) when {{ {condition} }};"
        ));
        put(&schemas, &tree, &Table::new(), &request, |q, _| {
            decide(&q.request, set.set(), &q.entities)
        })
    };
    let yes = Ok((Decision::Allow, 0));
    let a_person = json!({ "kind": "person" });
    let of = "aspis.principal";
    let same = "principal == resource && resource.kind == \"person\"";
    assert_eq!(about(of, person(ANN), a_person.clone(), same), yes);
    // The tree's groups are there, not only the manager's.
    let member = format!("resource in aspis::group::\"{}\"", group(CREW));
    assert_eq!(about(of, person(ANN), a_person.clone(), &member), yes);
    assert_eq!(
        about(of, person(BOB), a_person, "principal != resource"),
        yes
    );
    assert_eq!(about("aspis.group", group(CREW), json!({}), "true"), yes);
    // A manager that says something else of whoever asks.
    let service = json!({ "kind": "service" });
    let object = Err(denied(Denial::Object));
    assert_eq!(about(of, person(ANN), service, "true"), object);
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
