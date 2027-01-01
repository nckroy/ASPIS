// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policies that a new realm's tree holds, over exactly the schema
//! fragments that go into that tree (C35; ADR 0085, rules 5 and 9; ADR 0092,
//! proposed, rule 11): Cedar's strict validation takes them without a word,
//! and what they decide.

mod common;

use std::{collections::BTreeSet, sync::LazyLock};

use aspis_ceremony::{
    genesis::{FRAGMENTS, POLICIES, Policy},
    ids::Ids,
};
use aspis_object_id::{Class, ObjectId, Uuid, well_known};
use cedar_policy::{ActionConstraint, Decision, Entities, PolicySet, Schema};
use common::{decide, join, policies, request, uid, valid, validate};
use fuzz_cedar::Text;
use serde_json::{Value, json};

/// The committed files, before anything is put in.
const CEILING: &str = include_str!("../../../crates/ceremony/policies/token-ceiling.cedar");
const ASK: &str = include_str!("../../../crates/ceremony/policies/administrators-ask.cedar");
const EXTERNAL: &str = include_str!("../../../crates/ceremony/policies/external-principals.cedar");
const CHANGE: &str = include_str!("../../../crates/ceremony/policies/administrators-change.cedar");
const CERTIFY: &str = include_str!("../../../crates/ceremony/policies/nodes-certify.cedar");
const OPERATE: &str =
    include_str!("../../../crates/ceremony/policies/administrators-operate.cedar");
const DIRECTORIES: &str =
    include_str!("../../../crates/ceremony/policies/administrators-directories.cedar");
const LOOK: &str = include_str!("../../../crates/ceremony/policies/people-look.cedar");
const PEOPLE: &str = include_str!("../../../crates/ceremony/policies/administrators-people.cedar");
const ME: &str = include_str!("../../../crates/ceremony/policies/people-me.cedar");
const SETTINGS: &str =
    include_str!("../../../crates/ceremony/policies/administrators-settings.cedar");
const OWN_SETTINGS: &str = include_str!("../../../crates/ceremony/policies/people-settings.cedar");

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
    let texts: Vec<_> = FRAGMENTS
        .iter()
        .map(|f| Text {
            of: format!("{}/{}", f.interface, f.major),
            text: f.text.to_string(),
        })
        .collect();
    join(&texts).unwrap()
});

/// Samples of a realm's objects.
fn ids() -> Ids {
    let node = Uuid::v8_from_hash(&[7; 16]);
    let id = |n: u8, class: Class| {
        let mut octets = [0x5a; 32];
        octets[23] = n;
        octets[24] = 1;
        octets[25..27].copy_from_slice(&class.0.to_be_bytes());
        ObjectId::from_octets(octets)
    };
    Ids {
        realm: id(0, Class::REALM),
        rpc_ca: id(1, Class::GENERAL),
        https_ca: id(2, Class::GENERAL),
        administrator: id(3, Class::PRINCIPAL),
        administrators: id(4, Class::GROUP),
        service: id(5, Class::PRINCIPAL),
        registry: id(6, Class::PRINCIPAL),
        dm: id(7, Class::PRINCIPAL),
        node: well_known::node_object(node).unwrap(),
    }
}

fn group() -> ObjectId {
    ids().administrators
}

fn root_directory() -> ObjectId {
    well_known::root_directory(ids().node.authority()).unwrap()
}

fn text(name: &str) -> String {
    Policy::named(name).unwrap().text(&ids()).unwrap()
}

fn ask_text() -> String {
    text("administrators-ask")
}

fn change_text() -> String {
    text("administrators-change")
}

/// All that a new realm has.
fn first_tree() -> PolicySet {
    let all: String = POLICIES.iter().map(|p| p.text(&ids()).unwrap()).collect();
    let set = valid(&SCHEMA, &all);
    assert_eq!(set.policies().count(), 12);
    set
}

/// The administrator, who is in the group, and somebody who isn't.
fn entities() -> Entities {
    let of = |t: &str, id: &str| json!({ "type": t, "id": id });
    let group = of("aspis::group", &group().to_string());
    let person = json!({ "kind": "person" });
    let root = of("aspis::directory", &root_directory().to_string());
    let inner = of("aspis::directory", "inner");
    Entities::from_json_value(
        json!([
            { "uid": group, "attrs": {}, "parents": [] },
            { "uid": of("aspis::principal", "admin"), "attrs": person, "parents": [group] },
            { "uid": of("aspis::principal", "eve"), "attrs": person, "parents": [] },
            { "uid": of("aspis::principal", "service"), "attrs": { "kind": "service" }, "parents": [] },
            { "uid": of("aspis::principal", "node"), "attrs": { "kind": "node" }, "parents": [] },
            // In the group by mistake.
            { "uid": of("aspis::principal", "external"), "attrs": { "kind": "external" }, "parents": [group] },
            { "uid": of("aspis::pdp", "pdp"), "attrs": {}, "parents": [] },
            { "uid": root, "attrs": {}, "parents": [] },
            { "uid": inner, "attrs": {}, "parents": [root] },
            { "uid": of("aspis::directory", "below"), "attrs": {}, "parents": [inner] },
            // Another node's root directory.
            { "uid": of("aspis::directory", "other"), "attrs": {}, "parents": [] },
        ]),
        Some(&SCHEMA),
    )
    .unwrap()
}

/// What the policies decide when `who` calls this method of `aspis.pdp`,
/// with a token of these scopes or with none. No policy may raise an error.
fn asks(p: &PolicySet, who: &str, method: &str, scopes: Option<&[&str]>) -> Decision {
    let group = match method {
        "evaluate" | "evaluations" => "@decide",
        _ => "@search",
    };
    let covers = [method, group].map(|m| format!("aspis.pdp/1/{m}"));
    let mut context: Value = json!({ "channel": "local", "action_scopes": covers });
    if let Some(scopes) = scopes {
        context["token"] =
            json!({ "iss": "https://idp.example", "scopes": scopes, "exp": 1_800_000_000 });
    }
    let (principal, pdp) = (uid("aspis.principal", who), uid("aspis.pdp", "pdp"));
    let name = format!("aspis.pdp/1/{method}");
    let q = request(&SCHEMA, principal, &name, pdp, context).unwrap();
    let (decision, errors) = decide(&q, p, &entities());
    assert_eq!(errors, Vec::<String>::new());
    decision
}

const METHODS: [&str; 4] = ["evaluate", "evaluations", "search_subject", "search_action"];
const DISCOVER: &str = "aspis.catalog/1/discover";
/// Every method of a directory but `mount`.
const CHANGES: [&str; 9] = [
    "link",
    "link_symbolic",
    "link_variant",
    "make_directory",
    "open",
    "open_collection",
    "rename",
    "unlink",
    "walk",
];
const SCOPES: [&str; 2] = ["aspis.pdp/1/@decide", "aspis.pdp/1/@search"];

#[test]
fn strict_validation_takes_every_policy() {
    let files = [
        CEILING,
        EXTERNAL,
        ASK,
        CHANGE,
        CERTIFY,
        OPERATE,
        LOOK,
        DIRECTORIES,
        PEOPLE,
        ME,
        SETTINGS,
        OWN_SETTINGS,
    ];
    assert_eq!(files.len(), POLICIES.len());
    for (policy, file) in POLICIES.iter().zip(files) {
        assert_eq!(policy.file, file);
        let whole = file
            .replace("{{administrators}}", &group().to_string())
            .replace("{{root_directory}}", &root_directory().to_string());
        assert_eq!(text(policy.name), whole);
        assert_eq!(valid(&SCHEMA, &whole).policies().count(), 1);
    }
    first_tree();
    // So a name that no fragment declares would be found.
    let wrong = ask_text().replace("@search", "@serch");
    assert!(!validate(&SCHEMA, &policies(&wrong)).0.is_empty());
}

/// A text's one policy, in Cedar's own form.
fn parsed(text: &str) -> Value {
    let set = policies(text);
    let all: Vec<_> = set.policies().collect();
    assert_eq!(all.len(), 1, "{text}");
    all[0].to_json().unwrap()
}

/// What the policies are about, whole, as Cedar reads them. Most actions are
/// of interfaces that no object type has yet, so no decision would show a
/// scope that is too wide. It would begin to permit when one has.
#[test]
fn the_policies_have_this_scope_and_no_other() {
    let action = |name: &str| json!({ "type": "aspis::Action", "id": name });
    let group = json!({ "type": "aspis::group", "id": group().to_string() });
    let actions = [DISCOVER, SCOPES[0], SCOPES[1]].map(action);
    let ask = json!({
        "effect": "permit",
        "principal": { "op": "in", "entity": group },
        "action": { "op": "in", "entities": actions },
        "resource": { "op": "is", "entity_type": "aspis::pdp" },
        "conditions": [],
    });
    assert_eq!(parsed(&ask_text()), ask);

    let context = json!({ "Var": "context" });
    let of = |left: &Value, attr: &str| json!({ ".": { "left": left, "attr": attr } });
    let scopes = of(&of(&context, "token"), "scopes");
    let has = json!({ "has": { "left": context, "attr": "token" } });
    let covered = json!({ "&&": {
        "left": has,
        "right": { "containsAny": { "left": scopes, "right": of(&context, "action_scopes") } },
    } });
    // The way through without a token, for a node's certificate.
    let two = ["aspis.ca/1/@enroll", "aspis.ca/1/@renew"].map(action);
    let set = two
        .each_ref()
        .map(|a| json!({ "Value": { "__entity": a } }));
    let is_node = json!({ "==": {
        "left": of(&json!({ "Var": "principal" }), "kind"),
        "right": { "Value": "node" },
    } });
    let a_node_without = json!({ "&&": {
        "left": { "&&": { "left": { "!": { "arg": has } }, "right": is_node } },
        "right": { "in": { "left": { "Var": "action" }, "right": { "Set": set } } },
    } });
    let ceiling = json!({
        "effect": "forbid",
        "principal": { "op": "All" },
        "action": { "op": "All" },
        "resource": { "op": "All" },
        "conditions": [{
            "kind": "unless",
            "body": { "||": { "left": covered, "right": a_node_without } },
        }],
    });
    assert_eq!(parsed(CEILING), ceiling);

    let certify = json!({
        "effect": "permit",
        "principal": { "op": "All" },
        "action": { "op": "in", "entities": two },
        "resource": { "op": "is", "entity_type": "aspis::ca" },
        "conditions": [{ "kind": "when", "body": is_node }],
    });
    assert_eq!(parsed(CERTIFY), certify);

    let on_a_node = |groups: &[&str]| -> Value {
        let groups = groups.iter().map(|g| action(&format!("aspis.node/1/@{g}")));
        let all: Vec<_> = [action(DISCOVER)].into_iter().chain(groups).collect();
        json!({ "op": "in", "entities": all })
    };
    let of_a_node = json!({ "op": "is", "entity_type": "aspis::node" });
    let all = [
        "time",
        "set_time",
        "network",
        "servers",
        "logs",
        "shutdown",
        "fonts",
        "set_fonts",
    ];
    let operate = json!({
        "effect": "permit",
        "principal": { "op": "in", "entity": group },
        "action": on_a_node(&all),
        "resource": of_a_node,
        "conditions": [],
    });
    assert_eq!(parsed(&text("administrators-operate")), operate);
    let is_person = json!({ "==": {
        "left": of(&json!({ "Var": "principal" }), "kind"),
        "right": { "Value": "person" },
    } });
    let look = json!({
        "effect": "permit",
        "principal": { "op": "All" },
        "action": on_a_node(&["time", "network", "servers", "fonts"]),
        "resource": of_a_node,
        "conditions": [{ "kind": "when", "body": is_person }],
    });
    assert_eq!(parsed(LOOK), look);

    let actions = [
        DISCOVER,
        "aspis.directory/1/@lookup",
        "aspis.directory/1/@list",
        "aspis.directory/1/@change",
        "aspis.collection/1/@read",
        "aspis.base/1/@describe",
    ]
    .map(action);
    let root = json!({ "type": "aspis::directory", "id": root_directory().to_string() });
    let directories = json!({
        "effect": "permit",
        "principal": { "op": "in", "entity": group },
        "action": { "op": "in", "entities": actions },
        "resource": { "op": "in", "entity": root },
        "conditions": [],
    });
    assert_eq!(parsed(&text("administrators-directories")), directories);

    let found_and = |name: &str| [DISCOVER, name].map(action);
    let people = json!({
        "effect": "permit",
        "principal": { "op": "in", "entity": group },
        "action": { "op": "in", "entities": found_and("aspis.people/1/@see") },
        "resource": { "op": "is", "entity_type": "aspis::people" },
        "conditions": [],
    });
    assert_eq!(parsed(&text("administrators-people")), people);

    let me = json!({
        "effect": "permit",
        "principal": { "op": "All" },
        "action": { "op": "in", "entities": found_and("aspis.people/1/@me") },
        "resource": { "op": "is", "entity_type": "aspis::people" },
        "conditions": [{ "kind": "when", "body": is_person }],
    });
    assert_eq!(parsed(ME), me);

    // The realm's settings and a node's. A list of types has no form in a
    // policy's head, so the condition has both.
    let is = |t: &str| json!({ "is": { "left": { "Var": "resource" }, "entity_type": t } });
    let either = json!({ "||": {
        "left": is("aspis::settings"),
        "right": is("aspis::node"),
    } });
    let on_settings = |groups: [&str; 2]| -> Value {
        let [one, other] = groups.map(|g| action(&format!("aspis.settings/1/@{g}")));
        json!({ "op": "in", "entities": [action(DISCOVER), one, other] })
    };
    // And the one before it leaves the way to the policy service alone.
    let way = json!({ "kind": "unless", "body": { "&&": {
        "left": { "in": {
            "left": { "Var": "principal" },
            "right": { "Value": { "__entity": group } },
        } },
        "right": is("aspis::policy"),
    } } });
    let settings = json!({
        "effect": "permit",
        "principal": { "op": "in", "entity": group },
        "action": on_settings(["read", "change"]),
        "resource": { "op": "All" },
        "conditions": [way, { "kind": "when", "body": either }],
    });
    assert_eq!(parsed(&text("administrators-settings")), settings);
    let own = json!({
        "effect": "permit",
        "principal": { "op": "All" },
        "action": on_settings(["read", "own"]),
        "resource": { "op": "All" },
        "conditions": [way, {
            "kind": "when",
            "body": { "&&": { "left": is_person, "right": either } },
        }],
    });
    assert_eq!(parsed(&text("people-settings")), own);
}

/// The names of all the actions in the tree's schema that a policy's list
/// covers.
fn covered(text: &str) -> BTreeSet<String> {
    let set = policies(text);
    let ActionConstraint::In(scope) = set.policies().next().unwrap().action_constraint() else {
        panic!("a list of actions");
    };
    let actions = SCHEMA.action_entities().unwrap();
    let all: Vec<_> = actions.iter().map(|entity| entity.uid()).collect();
    assert!(all.len() > 60, "{}", all.len());
    all.iter()
        .filter(|a| {
            scope
                .iter()
                .any(|s| *a == s || actions.is_ancestor_of(s, a))
        })
        .map(|a| a.id().unescaped().to_string())
        .collect()
}

/// For the policy decision point these are discovery, the two groups of
/// questions, and their four methods.
#[test]
fn the_group_may_do_these_actions_alone() {
    let names = METHODS.map(|m| format!("aspis.pdp/1/{m}"));
    let names = names.iter().map(String::as_str).chain(SCOPES);
    let names = names.chain([DISCOVER]).map(str::to_string);
    assert_eq!(covered(&ask_text()), names.collect());
}

/// With directories it is all but to mount, and to read what every object
/// says of itself.
#[test]
fn the_group_may_do_all_with_directories_but_mount() {
    let groups = [
        (
            "aspis.directory/1",
            "@change",
            &["link", "link_symbolic", "link_variant"][..],
        ),
        (
            "aspis.directory/1",
            "@change",
            &["make_directory", "rename", "unlink"],
        ),
        ("aspis.directory/1", "@list", &["open_collection"]),
        ("aspis.directory/1", "@lookup", &["open", "walk"]),
        ("aspis.collection/1", "@read", &["list", "watch"]),
        ("aspis.base/1", "@describe", &["describe", "supports"]),
        ("aspis.catalog/1", "discover", &[]),
    ];
    let mut want = BTreeSet::new();
    for (of, group, methods) in groups {
        for name in methods.iter().chain([&group]) {
            want.insert(format!("{of}/{name}"));
        }
    }
    assert_eq!(covered(&text("administrators-directories")), want);
}

/// The founding node's root directory and what is below it, at any depth, and
/// no other node's.
#[test]
fn administrators_have_the_root_directory_and_all_below() {
    let p = first_tree();
    let root = root_directory().to_string();
    for who in ["admin", "eve", "service", "node", "external"] {
        for (directory, is_below) in [
            (&*root, true),
            ("inner", true),
            ("below", true),
            ("other", false),
            ("unknown", false),
        ] {
            let context = json!({
                "channel": "local",
                "action_scopes": [DISCOVER],
                "token": { "iss": "https://idp.example", "scopes": [DISCOVER], "exp": 1_800_000_000 },
            });
            let (principal, resource) = (
                uid("aspis.principal", who),
                uid("aspis.directory", directory),
            );
            let q = request(&SCHEMA, principal, DISCOVER, resource, context).unwrap();
            let (decision, errors) = decide(&q, &p, &entities());
            assert_eq!(errors, Vec::<String>::new());
            let may = who == "admin" && is_below;
            assert_eq!(decision == Decision::Allow, may, "{who}, {directory}");
        }
    }
}

/// **The right on the root holds for the root itself and for all that is below
/// it,** and for no directory that isn't.
#[test]
fn an_administrators_right_on_directories_is_the_roots() {
    let p = first_tree();
    let top = root_directory().to_string();
    let of = |who: &str, directory: &str, method: &str, group: &str| {
        let name = format!("aspis.directory/1/{method}");
        let covers = [name.clone(), format!("aspis.directory/1/@{group}")];
        let context = json!({
            "channel": "local", "action_scopes": covers,
            "token": { "iss": "https://idp.example", "scopes": ["aspis.directory/1/@lookup",
                "aspis.directory/1/@change", "aspis.directory/1/@mount"], "exp": 1_800_000_000 },
        });
        let (who, what) = (
            uid("aspis.principal", who),
            uid("aspis.directory", directory),
        );
        let q = request(&SCHEMA, who, &name, what, context).unwrap();
        let (decision, errors) = decide(&q, &p, &entities());
        assert_eq!(errors, Vec::<String>::new());
        decision == Decision::Allow
    };
    for (directory, want) in [
        (&*top, true),
        ("below", true),
        ("inner", true),
        ("other", false),
    ] {
        for (method, group) in [("walk", "lookup"), ("make_directory", "change")] {
            assert_eq!(of("admin", directory, method, group), want, "{directory}");
            assert!(!of("eve", directory, method, group));
            assert!(!of("external", directory, method, group));
        }
        assert!(!of("admin", directory, "mount", "mount"));
    }
}

#[test]
fn an_administrator_asks_with_a_token_that_covers_it() {
    let p = valid(&SCHEMA, &format!("{CEILING}{}", ask_text()));
    for method in METHODS {
        assert_eq!(asks(&p, "admin", method, Some(&SCOPES)), Decision::Allow);
        assert_eq!(asks(&p, "eve", method, Some(&SCOPES)), Decision::Deny);
        assert_eq!(asks(&p, "admin", method, Some(&[])), Decision::Deny);
        assert_eq!(asks(&p, "admin", method, None), Decision::Deny);
    }
    let decide_only = Some(&SCOPES[..1]);
    let found = METHODS.map(|m| asks(&p, "admin", m, decide_only));
    use Decision::{Allow, Deny};
    assert_eq!(found, [Allow, Allow, Deny, Deny]);
}

/// The ceiling is what stops a request without a token.
#[test]
fn without_the_ceiling_a_decision_changes() {
    let both = valid(&SCHEMA, &format!("{CEILING}{}", ask_text()));
    let without = valid(&SCHEMA, &ask_text());
    for method in METHODS {
        for scopes in [None, Some(&[][..])] {
            assert_eq!(asks(&both, "admin", method, scopes), Decision::Deny);
            assert_eq!(asks(&without, "admin", method, scopes), Decision::Allow);
        }
    }
    // Alone it permits nothing.
    let alone = valid(&SCHEMA, CEILING);
    let found = asks(&alone, "admin", "evaluate", Some(&SCOPES));
    assert_eq!(found, Decision::Deny);
}

/// **What a new realm permits, whole:** every method that any type of object
/// has, asked by each sort of principal, with a token that covers it, with one
/// that doesn't, and with none. An administrator asks, changes, operates the
/// nodes, looks after directories and people, and sets what holds for the realm
/// and for a node. Every other person sees how a node does and what is set, asks
/// about themselves, and chooses their own time until the lock. Nodes get through for their
/// certificate, with no token, and nobody else does without one.
#[test]
fn who_may_do_what_in_a_new_realm() {
    let p = first_tree();
    let of_a_node = [
        "choose_font",
        "clock",
        "font_disk",
        "font_task",
        "fonts",
        "load_font",
        "logs",
        "network",
        "remove_font",
        "servers",
        "set_time",
        "shutdown",
        "time",
    ];
    let administer = [
        "check",
        "put_policy",
        "remove_policy",
        "put_template",
        "remove_template",
        "put_fragment",
        "grant",
        "revoke",
        "start_over",
        "passed_on",
    ];
    let on = |kind: &str, major: &str, methods: &[&str]| -> Vec<(String, String)> {
        let one = |m: &&str| (kind.to_string(), format!("{major}/{m}"));
        methods.iter().map(one).collect()
    };
    let want: BTreeSet<_> = [
        on("aspis::pdp", "aspis.pdp/1", &METHODS),
        on("aspis::pdp", "aspis.catalog/1", &["discover"]),
        on("aspis::policy", "aspis.policy/1", &administer),
        on("aspis::policy", "aspis.catalog/1", &["discover"]),
        on("aspis::node", "aspis.catalog/1", &["discover"]),
        on("aspis::node", "aspis.node/1", &of_a_node),
        on("aspis::directory", "aspis.catalog/1", &["discover"]),
        on("aspis::directory", "aspis.directory/1", &CHANGES),
        on("aspis::directory", "aspis.collection/1", &["list", "watch"]),
        on(
            "aspis::directory",
            "aspis.base/1",
            &["describe", "supports"],
        ),
        on("aspis::people", "aspis.catalog/1", &["discover"]),
        on(
            "aspis::people",
            "aspis.people/1",
            &["accounts", "logins", "me"],
        ),
        on("aspis::settings", "aspis.catalog/1", &["discover"]),
        on(
            "aspis::settings",
            "aspis.settings/1",
            &["change", "own", "read", "set_own"],
        ),
        on(
            "aspis::node",
            "aspis.settings/1",
            &["change", "own", "read", "set_own"],
        ),
    ]
    .concat()
    .into_iter()
    .collect();
    assert_eq!(want.len(), 57);
    let person: BTreeSet<_> = [
        on("aspis::node", "aspis.catalog/1", &["discover"]),
        on(
            "aspis::node",
            "aspis.node/1",
            &["font_disk", "fonts", "network", "servers", "time"],
        ),
        on("aspis::people", "aspis.catalog/1", &["discover"]),
        on("aspis::people", "aspis.people/1", &["me"]),
        on("aspis::settings", "aspis.catalog/1", &["discover"]),
        on(
            "aspis::settings",
            "aspis.settings/1",
            &["own", "read", "set_own"],
        ),
        on(
            "aspis::node",
            "aspis.settings/1",
            &["own", "read", "set_own"],
        ),
    ]
    .concat()
    .into_iter()
    .collect();
    let certify: BTreeSet<_> = on("aspis::ca", "aspis.ca/1", &["enroll", "renew"])
        .into_iter()
        .collect();

    let actions = SCHEMA.action_entities().unwrap();
    let mut asked = BTreeSet::new();
    for who in ["admin", "eve", "service", "node", "external"] {
        let (mut permitted, mut without) = (BTreeSet::new(), BTreeSet::new());
        for action in SCHEMA.actions() {
            let name = action.id().unescaped();
            let groups = actions.ancestors(action).unwrap();
            let covers: Vec<_> = groups.map(|g| g.id().unescaped()).chain([name]).collect();
            for kind in SCHEMA.resources_for_action(action).into_iter().flatten() {
                let dotted = kind.to_string().replace("::", ".");
                let it = match &*dotted {
                    "aspis.directory" => "below",
                    _ => "it",
                };
                let ask = |scopes: Option<&[&str]>| {
                    let mut context = json!({ "channel": "local", "action_scopes": covers });
                    if let Some(scopes) = scopes {
                        context["token"] = json!({
                            "iss": "https://idp.example", "scopes": scopes, "exp": 1_800_000_000,
                        });
                    }
                    let (who, what) = (uid("aspis.principal", who), uid(&dotted, it));
                    let q = request(&SCHEMA, who, name, what, context).unwrap();
                    let (decision, errors) = decide(&q, &p, &entities());
                    assert_eq!(errors, Vec::<String>::new());
                    decision
                };
                let pair = (kind.to_string(), name.to_string());
                if ask(Some(&covers)) == Decision::Allow {
                    permitted.insert(pair.clone());
                }
                // A token for something else, and none.
                assert_eq!(ask(Some(&["aspis.other/1/@all"])), Decision::Deny);
                assert_eq!(ask(Some(&[])), Decision::Deny);
                if ask(None) == Decision::Allow {
                    without.insert(pair.clone());
                }
                asked.insert(pair);
            }
        }
        match who {
            "admin" => assert_eq!(permitted, want),
            "node" => assert_eq!(permitted, certify),
            "eve" => assert_eq!(permitted, person),
            _ => assert!(permitted.is_empty(), "{who}: {permitted:?}"),
        }
        match who {
            "node" => assert_eq!(without, certify),
            _ => assert!(without.is_empty(), "{who}: {without:?}"),
        }
    }
    // `pass_on` is for whoever holds a grant, and the CA for nodes. The
    // registry has bind grants. Nobody mounts anything. What the policy decision
    // point says to managers besides its decisions is for those with a bind
    // grant, whom no policy names. No other type of object is there to ask
    // about.
    let rest: Vec<_> = asked.difference(&want).cloned().collect();
    let registry = [
        "addresses",
        "admit",
        "node",
        "nodes",
        "passed_on",
        "resume",
        "revoke",
        "withdraw",
    ];
    let for_managers = [
        "begin_again",
        "done",
        "fates",
        "newest",
        "place",
        "realm",
        "remove",
        "wait_points",
    ];
    let others = [
        on("aspis::ca", "aspis.ca/1", &["enroll", "renew"]),
        on("aspis::ca", "aspis.catalog/1", &["discover"]),
        on("aspis::directory", "aspis.directory/1", &["mount"]),
        on("aspis::pdp", "aspis.pdp/1", &for_managers),
        on("aspis::policy", "aspis.policy/1", &["pass_on"]),
        on("aspis::registry", "aspis.catalog/1", &["discover"]),
        on("aspis::registry", "aspis.registry/1", &registry),
    ];
    assert_eq!(rest, others.concat());
}

/// **Only an administrator changes a setting, the realm's or a node's.** Every
/// person reads them and chooses their own time until the lock. A service, a
/// node and a principal of another realm may do none of it, the last one not
/// even in the administrators' group.
#[test]
fn who_sets_what() {
    let p = first_tree();
    for (who, change, own) in [
        ("admin", true, true),
        ("eve", false, true),
        ("service", false, false),
        ("node", false, false),
        ("external", false, false),
    ] {
        for object in ["aspis.settings", "aspis.node", "aspis.people"] {
            for (method, group, may) in [
                ("read", "@read", own),
                ("change", "@change", change),
                ("own", "@own", own),
                ("set_own", "@own", own),
            ] {
                let covers = [method, group].map(|m| format!("aspis.settings/1/{m}"));
                let context = json!({
                    "channel": "local", "action_scopes": covers,
                    "token": { "iss": "https://idp.example", "scopes": [covers[1]],
                        "exp": 1_800_000_000 },
                });
                let (who_, what) = (uid("aspis.principal", who), uid(object, "it"));
                let q = request(&SCHEMA, who_, &covers[0], what, context);
                // Nothing else has settings, so nobody can even ask.
                if object == "aspis.people" {
                    assert!(q.is_err());
                    continue;
                }
                let (decision, errors) = decide(&q.unwrap(), &p, &entities());
                assert_eq!(errors, Vec::<String>::new());
                let is = decision == Decision::Allow;
                assert_eq!(is, may, "{who}, {object}, {method}");
            }
        }
    }
}

/// The ceiling alone lets no node in: without `nodes-certify` none gets a
/// certificate. And that one alone, without the ceiling's way through, doesn't
/// either.
#[test]
fn a_certificate_takes_both_policies() {
    let old = "forbid (principal, action, resource) unless { context has token && \
               context.token.scopes.containsAny(context.action_scopes) };";
    for (texts, want) in [
        ([CEILING, CERTIFY], Decision::Allow),
        ([CEILING, ""], Decision::Deny),
        ([old, CERTIFY], Decision::Deny),
    ] {
        let p = valid(&SCHEMA, &texts.concat());
        for method in ["enroll", "renew"] {
            let covers = [method, &format!("@{method}")].map(|m| format!("aspis.ca/1/{m}"));
            let context = json!({ "channel": "local", "action_scopes": covers });
            let (node, ca) = (uid("aspis.principal", "node"), uid("aspis.ca", "ca"));
            let q = request(&SCHEMA, node, &covers[0], ca, context).unwrap();
            assert_eq!(decide(&q, &p, &entities()), (want, vec![]), "{method}");
        }
    }
}

/// A principal of another provider may do nothing, whatever permits it.
#[test]
fn external_principals_may_do_nothing() {
    let everything = "permit (principal, action, resource);";
    let p = valid(&SCHEMA, &format!("{everything}{EXTERNAL}"));
    let context = json!({ "channel": "local", "action_scopes": [] });
    for (kind, want) in [
        ("person", Decision::Allow),
        ("service", Decision::Allow),
        ("node", Decision::Allow),
        ("external", Decision::Deny),
    ] {
        let of = |t: &str, id: &str| json!({ "type": t, "id": id });
        let who = json!({
            "uid": of("aspis::principal", "who"), "attrs": { "kind": kind }, "parents": [],
        });
        let pdp = json!({ "uid": of("aspis::pdp", "pdp"), "attrs": {}, "parents": [] });
        let entities = Entities::from_json_value(json!([who, pdp]), Some(&SCHEMA)).unwrap();
        for name in ["aspis.pdp/1/evaluate", "aspis.catalog/1/discover"] {
            let (who, pdp) = (uid("aspis.principal", "who"), uid("aspis.pdp", "pdp"));
            let q = request(&SCHEMA, who, name, pdp, context.clone()).unwrap();
            assert_eq!(decide(&q, &p, &entities), (want, vec![]), "{kind}");
        }
    }
}

/// What an administrator may do with the policy service, whole, as Cedar reads
/// it.
#[test]
fn administrators_change_policies_and_nothing_else() {
    let text = change_text();
    let action = |name: &str| json!({ "type": "aspis::Action", "id": name });
    let actions = ["aspis.catalog/1/discover", "aspis.policy/1/@administer"].map(action);
    let change = json!({
        "effect": "permit",
        "principal": {
            "op": "in",
            "entity": { "type": "aspis::group", "id": group().to_string() },
        },
        "action": {
            "op": "in",
            "entities": actions,
        },
        "resource": { "op": "is", "entity_type": "aspis::policy" },
        "conditions": [],
    });
    assert_eq!(parsed(&text), change);
    valid(&SCHEMA, &text);
}
