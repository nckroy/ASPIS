// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The four policies that a new realm's tree holds, over exactly the schema
//! fragments that go into that tree (C35; ADR 0085, rules 5 and 9; ADR 0092,
//! proposed, rule 11): Cedar's strict validation takes them without a word,
//! and what they decide.

mod common;

use std::{collections::BTreeSet, sync::LazyLock};

use aspis_ceremony::genesis::{
    FRAGMENTS, administrators_ask, administrators_change, external_principals, nodes_certify,
    token_ceiling,
};
use aspis_object_id::ObjectId;
use cedar_policy::{ActionConstraint, Decision, Entities, PolicySet, Schema};
use common::{action, decide, join, policies, request, uid, valid, validate};
use fuzz_cedar::Text;
use serde_json::{Value, json};

/// The committed files, before anything is put in.
const CEILING: &str = include_str!("../../../crates/ceremony/policies/token-ceiling.cedar");
const ASK: &str = include_str!("../../../crates/ceremony/policies/administrators-ask.cedar");
const EXTERNAL: &str = include_str!("../../../crates/ceremony/policies/external-principals.cedar");
const CHANGE: &str = include_str!("../../../crates/ceremony/policies/administrators-change.cedar");
const CERTIFY: &str = include_str!("../../../crates/ceremony/policies/nodes-certify.cedar");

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

/// A sample of the administrators' group's ID.
fn group() -> ObjectId {
    let mut octets = [0x5a; 32];
    octets[24] = 1;
    ObjectId::from_octets(octets)
}

fn ask_text() -> String {
    administrators_ask(&group())
}

fn change_text() -> String {
    administrators_change(&group())
}

/// All that a new realm has.
fn first_tree() -> PolicySet {
    let (ask, change) = (ask_text(), change_text());
    let own = [token_ceiling(), external_principals(), nodes_certify()];
    let set = valid(&SCHEMA, &format!("{}{ask}{change}", own.concat()));
    assert_eq!(set.policies().count(), 5);
    set
}

/// The administrator, who is in the group, and somebody who isn't.
fn entities() -> Entities {
    let of = |t: &str, id: &str| json!({ "type": t, "id": id });
    let group = of("aspis::group", &group().to_string());
    let person = json!({ "kind": "person" });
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
const SCOPES: [&str; 2] = ["aspis.pdp/1/@decide", "aspis.pdp/1/@search"];

#[test]
fn strict_validation_takes_every_policy() {
    assert_eq!(token_ceiling(), CEILING);
    assert_eq!(external_principals(), EXTERNAL);
    assert_eq!(nodes_certify(), CERTIFY);
    let whole = |text: &str| text.replace("{{administrators}}", &group().to_string());
    assert_eq!(ask_text(), whole(ASK));
    assert_eq!(change_text(), whole(CHANGE));
    for text in [CEILING, EXTERNAL, CERTIFY, &ask_text(), &change_text()] {
        assert_eq!(valid(&SCHEMA, text).policies().count(), 1);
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
}

/// Of all the actions in the tree's schema, the list covers discovery, the two
/// groups, and their four methods of `aspis.pdp`.
#[test]
fn the_group_may_do_these_actions_alone() {
    let text = ask_text();
    let set = policies(&text);
    let ActionConstraint::In(scope) = set.policies().next().unwrap().action_constraint() else {
        panic!("a list of actions");
    };
    let actions = SCHEMA.action_entities().unwrap();
    let all: Vec<_> = actions.iter().map(|entity| entity.uid()).collect();
    assert!(all.len() > 60, "{}", all.len());
    let covered: BTreeSet<_> = all
        .iter()
        .filter(|a| {
            scope
                .iter()
                .any(|s| *a == s || actions.is_ancestor_of(s, a))
        })
        .map(ToString::to_string)
        .collect();
    let names = METHODS.map(|m| format!("aspis.pdp/1/{m}"));
    let names = names.iter().map(String::as_str).chain(SCOPES);
    let names = names.chain([DISCOVER]);
    assert_eq!(covered, names.map(|n| action(n).to_string()).collect());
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
/// that doesn't, and with none. Nodes get through for their certificate, with
/// no token, and nobody else does without one.
#[test]
fn administrators_ask_and_change_nodes_certify_and_nobody_else_does_anything() {
    let p = first_tree();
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
    ]
    .concat()
    .into_iter()
    .collect();
    assert_eq!(want.len(), 16);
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
                let ask = |scopes: Option<&[&str]>| {
                    let mut context = json!({ "channel": "local", "action_scopes": covers });
                    if let Some(scopes) = scopes {
                        context["token"] = json!({
                            "iss": "https://idp.example", "scopes": scopes, "exp": 1_800_000_000,
                        });
                    }
                    let (who, what) = (uid("aspis.principal", who), uid(&dotted, "it"));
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
            _ => assert!(permitted.is_empty(), "{who}: {permitted:?}"),
        }
        match who {
            "node" => assert_eq!(without, certify),
            _ => assert!(without.is_empty(), "{who}: {without:?}"),
        }
    }
    // `pass_on` is for whoever holds a grant, and the CA for nodes. The
    // registry has bind grants, and a directory and the realm's people are
    // for nobody yet. No other type of object is there to ask about.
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
    let others = [
        on("aspis::ca", "aspis.ca/1", &["enroll", "renew"]),
        on("aspis::ca", "aspis.catalog/1", &["discover"]),
        on("aspis::directory", "aspis.catalog/1", &["discover"]),
        on("aspis::people", "aspis.catalog/1", &["discover"]),
        on(
            "aspis::people",
            "aspis.people/1",
            &["accounts", "logins", "me"],
        ),
        on("aspis::policy", "aspis.policy/1", &["pass_on"]),
        on("aspis::registry", "aspis.catalog/1", &["discover"]),
        on("aspis::registry", "aspis.registry/1", &registry),
    ];
    assert_eq!(rest, others.concat());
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
