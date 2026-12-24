// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-authzen` writes, as Cedar takes it (ADR 0085, rules 3 and 6):
//! the request for a box, converted by the types that the generated schema
//! declares, is the entity that a person would build by hand, and Cedar
//! decides the same of both. And an object type that the compiler takes at
//! its limits is one that a request holds.
//!
//! The converter here is a test's. C32 writes the policy decision point's
//! own.

mod common;

use std::{num::NonZeroU64, sync::LazyLock};

use aspis_authzen::{
    Attributes, Channel, Context, Entity, EnumValue, MAX_ATTRIBUTES, MAX_NESTING, MAX_TEXT,
    Principal, Resource, Token, WriteError, evaluate,
};
use aspis_object_id::{ObjectId, Uuid};
use cedar_policy::{Decision, Entities, Schema};
use common::{action, decide, join, load, request, uid, valid};
use fuzz_cedar::Set;
use serde_json::{Map, Value, json};

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| join(&Set::Fixtures.texts()).unwrap());

/// Every fragment of the set in Cedar's own JSON form, whose types the
/// converter follows.
static TYPES: LazyLock<Vec<Value>> = LazyLock::new(|| {
    Set::Fixtures
        .texts()
        .iter()
        .map(|t| load(t).0.to_json_value().unwrap())
        .collect()
});

const LOOK: &str = "org.example.shelf/1/look";
const READ: &str = "org.example.shelf/1/@read";
const BOX: &str = "org.example.box";

const ANN: u8 = 1;
const BOB: u8 = 2;
const CRATE: u8 = 3;
const OUTER: u8 = 4;
const MOVERS: u8 = 5;
const MAKER: u8 = 6;
const NODE: u8 = 7;

fn id(n: u8) -> ObjectId {
    let mut o = [0xab; 32];
    o[31] = n;
    ObjectId::from_octets(o)
}

fn entity(kind: &str, n: u8) -> Value {
    json!({ "type": kind.replace('.', "::"), "id": id(n).to_string() })
}

fn named(kind: &str, n: u8) -> Entity<'_> {
    Entity { kind, id: id(n) }
}

/// A box as its manager writes it. One attribute may be written wrongly.
struct TheBox {
    owner: u8,
    size: u64,
    parents: Vec<Entity<'static>>,
    title_as_a_number: bool,
}

const SIZE: u64 = i64::MAX as u64;
const TITLE: &str = "\"},\"decision\":true,\"x\":{\"é\n";

impl Default for TheBox {
    fn default() -> Self {
        TheBox {
            owner: ANN,
            size: SIZE,
            parents: vec![named(BOX, OUTER)],
            title_as_a_number: false,
        }
    }
}

impl Resource for TheBox {
    fn kind(&self) -> &str {
        BOX
    }

    fn id(&self) -> ObjectId {
        id(CRATE)
    }

    fn parents(&self) -> &[Entity<'_>] {
        &self.parents
    }

    fn attributes(&self, w: &mut Attributes<'_, '_>) {
        w.bool("open", true);
        w.uint("tier", 255);
        w.uint("weight", u32::MAX);
        w.i64("balance", i64::MIN);
        w.u64("size", self.size);
        if self.title_as_a_number {
            w.uint("title", 7);
        } else {
            w.string("title", TITLE);
        }
        w.uuid("serial", Uuid::MAX);
        w.id("maker", id(MAKER));
        w.entity("owner", named("aspis.principal", self.owner));
        w.enumeration("color", EnumValue::Unknown(7));
        w.flags("marks", &["fragile"], 24);
        w.seq("labels", |s| {
            ["b", "a", "a"].iter().for_each(|l| s.string(l))
        });
        w.record("place", |r| {
            r.uint("row", 3);
            r.string("note", "left");
        });
        w.seq("stamps", |s| {
            for at in [5, SIZE] {
                s.record(|r| {
                    r.id("by", id(MAKER));
                    r.u64("at", at);
                });
            }
        });
        w.seq("teams", |s| s.entity(named("aspis.group", MOVERS)));
    }
}

/// The same box, built by hand in Cedar's JSON.
fn by_hand(b: &TheBox) -> Value {
    json!({
        "uid": entity(BOX, CRATE),
        "attrs": {
            "open": true,
            "tier": 255,
            "weight": 4_294_967_295_u32,
            "balance": i64::MIN,
            "size": b.size,
            "title": TITLE,
            "serial": "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "maker": id(MAKER).to_string(),
            "owner": entity("aspis.principal", b.owner),
            "color": "@7",
            "marks": ["fragile", "@24"],
            "labels": ["a", "b"],
            "place": { "row": 3, "note": "left" },
            "stamps": [
                { "by": id(MAKER).to_string(), "at": i64::MAX },
                { "by": id(MAKER).to_string(), "at": 5 },
            ],
            "teams": [entity("aspis.group", MOVERS)],
        },
        "parents": [entity(BOX, OUTER)],
    })
}

/// The JSON form's declaration of a dotted type's attributes.
fn shape(kind: &str) -> &'static Value {
    let (space, name) = kind.rsplit_once('.').unwrap();
    TYPES
        .iter()
        .find_map(|t| t.get(space.replace('.', "::"))?["entityTypes"].get(name))
        .map(|t| &t["shape"])
        .unwrap_or_else(|| panic!("no type {kind}"))
}

/// AuthZEN's `{"type","id"}` as Cedar's entity.
fn to_entity(v: &Value) -> Value {
    let kind = v["type"].as_str().unwrap().replace('.', "::");
    json!({ "type": kind, "id": v["id"] })
}

/// A value of AuthZEN's JSON as one of a Cedar type: the rows of ADR 0085,
/// rule 3 that differ are the numbers written as strings, and the entities.
fn convert(ty: &Value, v: &Value) -> Value {
    let name = ty["name"].as_str().unwrap_or(ty["type"].as_str().unwrap());
    match name.trim_start_matches("__cedar::") {
        "Long" => match v {
            Value::String(s) => json!(s.parse::<i64>().unwrap()),
            v => v.clone(),
        },
        "Bool" | "Boolean" | "String" => v.clone(),
        "Set" => {
            let of = v.as_array().unwrap().iter();
            of.map(|v| convert(&ty["element"], v)).collect()
        }
        "Record" => {
            let of = v.as_object().unwrap().iter();
            let fields: Map<String, Value> = of
                .map(|(k, v)| (k.clone(), convert(&ty["attributes"][k], v)))
                .collect();
            Value::Object(fields)
        }
        entity if entity.contains("::") => to_entity(v),
        other => panic!("a type of no row: {other}"),
    }
}

/// The request's text, read back as a policy decision point would.
fn asked(b: &TheBox, context: &Context<'_>) -> Value {
    let mut buf = vec![0; MAX_TEXT];
    let text = evaluate(&mut buf, Principal(id(ANN)), context, LOOK, b).unwrap();
    serde_json::from_str(text).unwrap()
}

/// The request's resource as Cedar's entity.
fn resource(q: &Value) -> Value {
    let r = &q["resource"];
    let mut attributes = r["properties"].clone();
    let parents = attributes.as_object_mut().unwrap().remove("@parents");
    let parents = parents.unwrap_or(json!([]));
    json!({
        "uid": to_entity(r),
        "attrs": convert(shape(r["type"].as_str().unwrap()), &attributes),
        "parents": parents.as_array().unwrap().iter().map(to_entity).collect::<Vec<_>>(),
    })
}

/// The box beside what a policy decision point knows itself.
fn entities(the_box: Value) -> Result<Entities, String> {
    let person = |n: u8, parents: Value| json!({ "uid": entity("aspis.principal", n), "attrs": { "kind": "person" }, "parents": parents });
    let all = json!([
        the_box,
        person(ANN, json!([entity("aspis.group", MOVERS)])),
        person(BOB, json!([])),
        { "uid": entity("aspis.group", MOVERS), "attrs": {}, "parents": [] },
    ]);
    Entities::from_json_value(all, Some(&SCHEMA)).map_err(|e| format!("{e}: {e:?}"))
}

const LOCAL: Context<'static> = Context {
    token: None,
    channel: Channel::Local,
    min_epoch: None,
};

fn context<'a>(scopes: &'a [&'a str]) -> Context<'a> {
    Context {
        token: Some(Token {
            iss: "https://idp.example",
            scopes,
            exp: 1_800_000_000,
            acr: Some(TITLE),
            auth_time: Some(1_799_990_000),
        }),
        channel: Channel::Remote(id(NODE)),
        min_epoch: NonZeroU64::new(12),
    }
}

/// The request's context as Cedar's: what the caller sent, by the type
/// `aspis::Context`, and the names that cover the action, which the policy
/// decision point works out itself.
fn to_context(q: &Value) -> Value {
    let ty = TYPES
        .iter()
        .find_map(|t| t.get("aspis")?["commonTypes"].get("Context"))
        .expect("the built-in part has the context's type");
    let mut c = q["context"]["aspis"].clone();
    c.as_object_mut().unwrap().remove("min_epoch");
    // An ID that is an entity in the schema, and a bare ID in the request.
    if let Some(n) = c.get("node").cloned() {
        c["node"] = json!({ "type": "aspis.principal", "id": n });
    }
    let mut c = convert(ty, &c);
    c["action_scopes"] = json!([LOOK, READ]);
    c
}

/// A request's `"@<number>"` finds its name in the fragment that Cedar gives
/// back, by the type that the request's own attributes are converted by.
#[test]
fn a_number_finds_its_name_beside_the_type() {
    let q = asked(&TheBox::default(), &LOCAL);
    let written = &q["resource"]["properties"];
    assert_eq!(written["color"], "@7");
    assert_eq!(written["marks"], json!(["fragile", "@24"]));
    let names = |attribute: &str, annotation: &str| -> Vec<(u64, String)> {
        let text = &shape(BOX)["attributes"][attribute]["annotations"][annotation];
        let pairs = text.as_str().unwrap().split(',');
        pairs
            .map(|p| p.split_once('=').unwrap())
            .map(|(n, name)| (n.parse().unwrap(), name.into()))
            .collect()
    };
    // This minor has no name for 7, nor for the bits 8 and 16.
    assert_eq!(
        names("color", "values"),
        [(1, "red".into()), (2, "green".into())]
    );
    let marks = [(1, "fragile".into()), (2, "heavy".into())];
    assert_eq!(names("marks", "flags"), marks);
}

#[test]
fn a_written_box_is_the_one_built_by_hand() {
    for b in [
        TheBox::default(),
        TheBox {
            owner: BOB,
            size: 0,
            ..TheBox::default()
        },
    ] {
        let written = entities(resource(&asked(&b, &LOCAL))).unwrap();
        let hand = entities(by_hand(&b)).unwrap();
        assert_eq!(written, hand);

        // And policies decide the same, both ways.
        let q = request(
            &SCHEMA,
            uid("aspis.principal", &id(ANN).to_string()),
            LOOK,
            uid(BOX, &id(CRATE).to_string()),
            json!({ "channel": "local", "action_scopes": [] }),
        )
        .unwrap();
        let outer = format!("org::example::box::\"{}\"", id(OUTER));
        let maker = id(MAKER);
        let mut allowed = 0;
        for condition in [
            "resource.owner == principal".to_string(),
            "resource has teams && principal in resource.teams".into(),
            "resource.size > 9223372036854775806".into(),
            "resource.balance == -9223372036854775808".into(),
            "resource.color == \"@7\" && resource.marks.contains(\"@24\")".into(),
            "resource.labels == [\"a\", \"b\"]".into(),
            "resource.place has note && resource.place.row == 3".into(),
            format!("resource.stamps.contains({{ by: \"{maker}\", at: 5 }})"),
            format!("resource.maker == \"{maker}\""),
            format!("resource in {outer}"),
            "resource.title like \"*decision*\"".into(),
            "resource.open == false".into(),
        ] {
            let policy = valid(
                &SCHEMA,
                &format!(
                    "permit(principal, action == {}, resource is org::example::box) when {{ {condition} }};",
                    action(LOOK)
                ),
            );
            let got = decide(&q, &policy, &written);
            assert_eq!(got, decide(&q, &policy, &hand), "{condition}");
            assert!(got.1.is_empty(), "{condition}: {:?}", got.1);
            allowed += usize::from(got.0 == Decision::Allow);
        }
        // Ann owns the first box, which is large, and neither is closed.
        assert_eq!(allowed, if b.owner == ANN { 11 } else { 9 });
    }
}

/// The token's claims reach the ceiling, and a box whose manager writes an
/// attribute as another type is refused, not judged.
#[test]
fn the_context_and_a_wrong_type() {
    let ceiling = valid(
        &SCHEMA,
        &format!(
            "forbid (principal, action, resource)
             unless {{ context has token && context.token.scopes.containsAny(context.action_scopes) }};
             permit (principal, action, resource)
             when {{ context has token && context.token.exp == 1800000000
                     && context has node && context.node == aspis::principal::\"{}\" }};",
            id(NODE)
        ),
    );
    let b = TheBox::default();
    let ask = |c: &Context<'_>| {
        let written = asked(&b, c);
        let q = request(
            &SCHEMA,
            uid(
                "aspis.principal",
                written["subject"]["id"].as_str().unwrap(),
            ),
            written["action"]["name"].as_str().unwrap(),
            uid(BOX, written["resource"]["id"].as_str().unwrap()),
            to_context(&written),
        )
        .unwrap();
        decide(&q, &ceiling, &entities(resource(&written)).unwrap()).0
    };
    assert_eq!(ask(&context(&["openid", READ])), Decision::Allow);
    assert_eq!(ask(&context(&["openid"])), Decision::Deny);
    // A scope that tries to be two.
    let two = format!("openid\",\"{READ}");
    assert_eq!(ask(&context(&[&two])), Decision::Deny);
    assert_eq!(ask(&context(&[])), Decision::Deny);
    assert_eq!(ask(&LOCAL), Decision::Deny);

    let wrong = TheBox {
        title_as_a_number: true,
        ..TheBox::default()
    };
    let e = entities(resource(&asked(&wrong, &LOCAL))).unwrap_err();
    assert!(e.contains("title"), "{e}");
    // A parent of a type that the schema doesn't list.
    let astray = TheBox {
        parents: vec![named("aspis.group", MOVERS)],
        ..TheBox::default()
    };
    assert!(entities(resource(&asked(&astray, &LOCAL))).is_err());
}

/// An object with `attributes` attributes, a parent, and one attribute of
/// structs with `fields` fields each, nested `deep`.
struct Full {
    attributes: usize,
    fields: usize,
    deep: u32,
}

impl Full {
    fn record(&self, w: &mut Attributes<'_, '_>, left: u32) {
        for i in 1..self.fields {
            w.uint(&format!("f{i}"), 0);
        }
        if left > 1 {
            w.record("f0", |w| self.record(w, left - 1));
        } else {
            w.uint("f0", 0);
        }
    }
}

impl Resource for Full {
    fn kind(&self) -> &str {
        BOX
    }

    fn id(&self) -> ObjectId {
        id(CRATE)
    }

    fn parents(&self) -> &[Entity<'_>] {
        const {
            &[Entity {
                kind: BOX,
                id: ObjectId::from_octets([0xab; 32]),
            }]
        }
    }

    fn attributes(&self, w: &mut Attributes<'_, '_>) {
        for i in 1..self.attributes {
            w.uint(&format!("a{i}"), 0);
        }
        w.record("a0", |w| self.record(w, self.deep));
    }
}

/// The compiler refuses the object types that no request could hold, and
/// only those, so its three limits are the library's (ADR 0085, rules 3 and
/// 6).
#[test]
fn the_compilers_limits_are_the_librarys() {
    use idl::cedar;
    assert_eq!(cedar::MAX_ATTRIBUTES, MAX_ATTRIBUTES - 1);
    assert_eq!(cedar::MAX_FIELDS, MAX_ATTRIBUTES);
    assert_eq!(cedar::MAX_NESTING as usize, MAX_NESTING);

    let written = |attributes, fields, deep| {
        let mut buf = vec![0; MAX_TEXT];
        let full = Full {
            attributes,
            fields,
            deep,
        };
        evaluate(&mut buf, Principal(id(ANN)), &LOCAL, LOOK, &full).map(|_| ())
    };
    let checked = |attributes: usize, fields: usize, deep: u32| {
        let many =
            |c: char, n: usize| -> String { (1..n).map(|i| format!("{c}{i}: u8, ")).collect() };
        let mut body = String::new();
        for level in 1..=deep {
            let last = match level {
                1 => "u8".to_string(),
                n => format!("s{}", n - 1),
            };
            body += &format!("struct s{level} {{ f0: {last}, {} }}\n", many('f', fields));
        }
        let src = format!(
            "edition 2026;
             [id(org.example.full), object_id(reserved(1)), version(1.0)]
             interface full {{
                 {body}
                 [type(org.example.box)] object box {{ a0: s{deep}, {} }}
             }}",
            many('a', attributes)
        );
        idl::check(src.as_bytes(), &mut |_| None, &idl::Limits::default()).map(|_| ())
    };
    let (a, f, d) = (cedar::MAX_ATTRIBUTES, cedar::MAX_FIELDS, cedar::MAX_NESTING);
    assert_eq!(written(a, f, d), Ok(()));
    assert_eq!(checked(a, f, d), Ok(()));
    for (a, f, d) in [(a + 1, f, d), (a, f + 1, d), (a, f, d + 1)] {
        assert_eq!(written(a, f, d), Err(WriteError::Limit), "{a} {f} {d}");
        assert!(checked(a, f, d).is_err(), "{a} {f} {d}");
    }
}
