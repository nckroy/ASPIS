// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The two policies that a new realm's tree holds, over exactly the schema
//! fragments that go into that tree (C35; ADR 0085, rules 5 and 9): Cedar's
//! strict validation takes them without a word, and what they decide.

mod common;

use std::sync::LazyLock;

use aspis_ceremony::genesis::{FRAGMENTS, administrators_ask, token_ceiling};
use aspis_object_id::ObjectId;
use cedar_policy::{Decision, Entities, PolicySet, Schema};
use common::{decide, join, policies, request, uid, valid, validate};
use fuzz_cedar::Text;
use serde_json::{Value, json};

/// The committed files, before anything is put in.
const CEILING: &str = include_str!("../../../crates/ceremony/policies/token-ceiling.cedar");
const ASK: &str = include_str!("../../../crates/ceremony/policies/administrators-ask.cedar");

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
const SCOPES: [&str; 2] = ["aspis.pdp/1/@decide", "aspis.pdp/1/@search"];

#[test]
fn strict_validation_takes_both_policies() {
    assert_eq!(token_ceiling(), CEILING);
    assert_eq!(
        ask_text(),
        ASK.replace("{{administrators}}", &group().to_string())
    );
    for text in [CEILING, &ask_text(), &format!("{CEILING}{}", ask_text())] {
        valid(&SCHEMA, text);
    }
    assert_eq!(policies(CEILING).policies().count(), 1);
    assert_eq!(policies(&ask_text()).policies().count(), 1);
    // So a name that no fragment declares would be found.
    let wrong = ask_text().replace("@search", "@serch");
    assert!(!validate(&SCHEMA, &policies(&wrong)).0.is_empty());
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

/// Discovery is no part of what the group may do.
#[test]
fn the_group_may_do_no_more_than_ask() {
    let p = valid(&SCHEMA, &format!("{CEILING}{}", ask_text()));
    let name = "aspis.catalog/1/discover";
    let context = json!({
        "channel": "local",
        "action_scopes": [name],
        "token": { "iss": "https://idp.example", "scopes": [name], "exp": 1_800_000_000 },
    });
    let (who, pdp) = (uid("aspis.principal", "admin"), uid("aspis.pdp", "pdp"));
    let q = request(&SCHEMA, who, name, pdp, context).unwrap();
    assert_eq!(decide(&q, &p, &entities()), (Decision::Deny, vec![]));
}
