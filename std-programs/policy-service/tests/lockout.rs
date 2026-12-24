// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **No change locks the administrators out** (ADR 0092, rule 11): not with a
//! policy that denies just the tokens that a try doesn't look like, not by
//! taking something away, and not through a fragment.

mod common;

use aspis_interfaces::aspis::policy::v1::types::{Load, Lockout};
use aspis_policy::shipped::{
    ADMINISTRATORS_ASK, ADMINISTRATORS_CHANGE, EXTERNAL_PRINCIPALS, Kept, Shipped, TOKEN_CEILING,
};
use aspis_policy_service::{Service, outside::Change, refusal::Refusal};
use common::*;

/// The line that lets the administrators by.
fn way(admins: u64) -> String {
    let admins = group(admins);
    format!("unless {{ principal in aspis::group::\"{admins}\" && resource is aspis::policy }}")
}

fn form(admins: u64) -> Refusal {
    let (how, add) = (Lockout::FORM, Some(way(admins)));
    Refusal::LocksOut { how, add }
}

const NOBODY: Refusal = Refusal::LocksOut {
    how: Lockout::NOBODY,
    add: None,
};

/// Every administrator gets in with every token.
#[track_caller]
fn all_get_in(s: &Service<Model>, admins: &[u64]) {
    for who in admins {
        for token in tokens() {
            let may = may_change(&s.outside().there, person(*who), &token);
            assert!(may, "{who} is locked out with {token:?}");
        }
    }
}

/// Conditions that hold, or end in an error, for some administrator with some
/// token, and never for the one of the service's own try.
fn conditions() -> Vec<String> {
    let node = realm::node(1);
    [
        "context has token && context.token has acr",
        "context has token && context.token has acr && context.token.acr == \"password\"",
        "context has token && !(context.token has acr) && context.token.exp < 1",
        "context has token && context.token has auth_time",
        "context has token && context.token has auth_time && context.token.auth_time < 5",
        "context has token && context.token.exp < 1900000000",
        "context has token && context.token.iss == \"https://id.example.org\"",
        "context.channel == \"remote\"",
        "context has node",
        // Past the largest number: an error, which is a no.
        "context has token && context.token.exp + 9223372036854775807 > 0",
        "context has token && context.token has auth_time && context.token.auth_time * 9223372036854775807 > 0",
        "true",
    ]
    .iter()
    .map(|c| c.to_string())
    .chain([format!("context has node && context.node == aspis::principal::\"{node}\"")])
    .collect()
}

/// Each condition in a `forbid`, and in a `permit` where only an error harms:
/// refused as it is, and taken with the line in front. Then everybody with
/// every token gets in. **Without the line, somebody wouldn't:** so none of
/// these is refused for nothing.
#[test]
fn a_rule_that_could_stop_an_administrator_needs_the_line() {
    let heads = [
        "forbid (principal, action, resource)",
        "forbid (principal, action, resource is aspis::policy)",
        "forbid (principal, action in [aspis::Action::\"aspis.policy/1/@administer\"], resource)",
        "forbid (principal, action == aspis::Action::\"aspis.policy/1/put_policy\", resource)",
        "forbid (principal is aspis::principal, action == aspis::Action::\"aspis.catalog/1/discover\", resource)",
    ];
    let conditions = conditions();
    for (n, condition) in conditions.iter().enumerate() {
        let mut s = service();
        s.outside_mut().put(other_node());
        // Each condition behind one head, and the first few behind each.
        let some = if n < 2 {
            &heads[..]
        } else {
            &heads[n % heads.len()..][..1]
        };
        for (m, head) in some.iter().enumerate() {
            let name = format!("rule {m}");
            let text = format!("{head} when {{ {condition} }};");
            assert_eq!(
                refused(&mut s, &put_policy(&name, &text)),
                form(ADMINS),
                "{text}"
            );

            let mut without = s.outside().there.clone();
            without.put(realm::policy(&name, &text));
            let may = |t: &_| may_change(&without, person(ALICE), t);
            assert!(!tokens().iter().all(may), "{text}: it stops nobody");

            let with = format!("{head} {} when {{ {condition} }};", way(ADMINS));
            made(&mut s, &put_policy(&name, &with));
        }
        all_get_in(&s, &[ALICE, BOB]);
    }
}

/// The same for a `permit`, which can't deny, but whose error does.
#[test]
fn an_error_in_a_permit_stops_an_administrator_too() {
    let head = "permit (principal in aspis::group::\"g\", action, resource)";
    let overflow = "context has token && context.token.exp + 9223372036854775807 > 0";
    let mut s = service();
    s.outside_mut().put(other_node());
    let text = format!("{head} when {{ {overflow} }};");
    assert_eq!(refused(&mut s, &put_policy("p", &text)), form(ADMINS));
    // Not even with the line behind the condition.
    let behind = format!("{head} when {{ {overflow} }} {};", way(ADMINS));
    assert_eq!(refused(&mut s, &put_policy("p", &behind)), form(ADMINS));
    let with = format!("{head} {} when {{ {overflow} }};", way(ADMINS));
    made(&mut s, &put_policy("p", &with));
    // Without conditions there is nothing to go wrong.
    made(&mut s, &put_policy("q", &format!("{head};")));
    all_get_in(&s, &[ALICE, BOB]);
}

/// The line has to name the administrators, all of the service, and stand
/// first.
#[test]
fn the_line_is_the_one_that_is_meant() {
    let mut s = service();
    let forbid = "forbid (principal, action, resource)";
    let right = way(ADMINS);
    for line in [
        way(INNER),
        right.replace("unless", "when"),
        right.replace("&&", "||"),
        right.replace("resource is aspis::policy", "resource is aspis::pdp"),
        right.replace(
            " && resource is aspis::policy",
            " && context has token && resource is aspis::policy",
        ),
        format!("when {{ context has token }} {right}"),
        String::new(),
    ] {
        let text = format!("{forbid} {line};");
        assert_eq!(
            refused(&mut s, &put_policy("p", &text)),
            form(ADMINS),
            "{text}"
        );
    }
    // Wider than it has to be is no harm that this check has to find.
    made(&mut s, &put_policy("p", &format!("{forbid} {right};")));
}

/// **Form comes before the try.** A rule that locks out everybody is told what
/// it lacks, not only that it does.
#[test]
fn what_is_missing_is_said_first() {
    let mut s = service();
    s.outside_mut().revoke_id(person(ALICE));
    s.outside_mut().revoke_id(person(BOB));
    let text = "forbid (principal, action, resource);";
    assert_eq!(refused(&mut s, &put_policy("p", text)), form(ADMINS));
    let text = format!("forbid (principal, action, resource) {};", way(ADMINS));
    assert_eq!(refused(&mut s, &put_policy("p", &text)), NOBODY);
}

/// A group of administrators has to have one who can act: active, a person or
/// a service, at any level of groups.
#[test]
fn an_administrator_has_to_be_left() {
    let harmless =
        "permit (principal in aspis::group::\"g\", action, resource is org::example::box);";
    let mut s = service();
    s.outside_mut().revoke_id(person(ALICE));
    let kind = aspis_tree::record::PrincipalKind::PERSON;
    let state = aspis_tree::record::PrincipalState::SUSPENDED;
    s.outside_mut()
        .put(realm::principal(person(BOB), kind, state, &[group(ADMINS)]));
    assert_eq!(refused(&mut s, &put_policy("p", harmless)), NOBODY);
    // In a group that is in it.
    s.outside_mut()
        .put(realm::group_record(group(OUTER), &[group(ADMINS)]));
    made(&mut s, &put_policy("p", harmless));
    s.outside_mut().put(other_node());
    all_get_in(&s, &[CAROL]);

    // Their group was revoked, so nobody is in it, whatever a record says.
    let mut s = service();
    s.outside_mut().revoke_id(group(ADMINS));
    assert_eq!(refused(&mut s, &put_policy("p", harmless)), NOBODY);
}

/// A new group takes two calls, one for each policy that names it. Then the
/// old one's line is worth nothing.
#[test]
fn the_administrators_become_others() {
    let mut s = service();
    s.outside_mut().put(other_node());
    let text = |shipped: Shipped| shipped.text(&group(OUTER));
    let ours = format!(
        "forbid (principal, action, resource) {} when {{ context has node }};",
        way(ADMINS)
    );
    made(&mut s, &put_policy("ours", &ours));
    let change = put_again(&s, "administrators-change", &text(ADMINISTRATORS_CHANGE));
    assert_eq!(refused(&mut s, &change), form(OUTER));
    assert!(
        s.outside().lines.iter().all(|l| l.contains("already")),
        "{:?}",
        s.outside().lines
    );
    assert_eq!(s.outside().lines.len(), 2);

    let (path, record) = realm::policy("ours", &ours);
    let was = aspis_tree::hash::record(&record);
    s.outside_mut().change(&[Change::Delete { path, was }]);
    let change = put_again(&s, "administrators-change", &text(ADMINISTRATORS_CHANGE));
    made(&mut s, &change);
    let change = put_again(&s, "administrators-ask", &text(ADMINISTRATORS_ASK));
    made(&mut s, &change);
    all_get_in(&s, &[CAROL]);
    assert!(!may_change(&s.outside().there, person(ALICE), &tokens()[0]));
    assert_eq!(refused(&mut s, &put_policy("ours", &ours)), form(OUTER));
}

const fn needed(mut shipped: Shipped) -> Shipped {
    shipped.kept = Kept::Needed;
    shipped
}

/// Taking away is a change like another: here a realm whose shipped policies
/// may go, if somebody insists.
#[test]
fn taking_a_policy_away_is_checked_too() {
    static LIST: [Shipped; 4] = [
        TOKEN_CEILING,
        EXTERNAL_PRINCIPALS,
        needed(ADMINISTRATORS_ASK),
        needed(ADMINISTRATORS_CHANGE),
    ];
    let mut s = service_with(&LIST);
    for name in ["administrators-ask", "administrators-change"] {
        let change = remove_policy(&s, name, false);
        assert_eq!(refused(&mut s, &change), Refusal::Needed);
    }
    let change = remove_policy(&s, "administrators-change", true);
    assert_eq!(refused(&mut s, &change), NOBODY);
    let change = remove_policy(&s, "administrators-ask", true);
    made(&mut s, &change);
    // What is protected stays, though somebody insists.
    let change = remove_policy(&s, "token-ceiling", true);
    assert_eq!(refused(&mut s, &change), Refusal::Protected);
    // And under a name that ships there is never another text.
    let other = ADMINISTRATORS_ASK
        .text(&group(ADMINS))
        .replace("@search", "@decide");
    let change = put_policy("administrators-ask", &other);
    assert_eq!(refused(&mut s, &change), Refusal::Protected);
}

/// **The try is more than the form.** A policy that ships isn't asked for its
/// form, so a release with a bad one is only seen by trying: here it forbids
/// all of the service's methods, or just one of them.
#[test]
fn a_release_that_would_lock_everybody_out() {
    let forbid = |what: &str| -> &'static str {
        format!("forbid (principal, action {what}, resource is aspis::policy);").leak()
    };
    let one = |method: &str| forbid(&format!("== aspis::Action::\"{method}\""));
    let mut texts = vec![
        forbid("in [aspis::Action::\"aspis.policy/1/@administer\"]"),
        one("aspis.catalog/1/discover"),
    ];
    for method in [
        "check",
        "put_policy",
        "put_fragment",
        "revoke",
        "start_over",
    ] {
        texts.push(one(&format!("aspis.policy/1/{method}")));
    }
    for text in texts {
        let bad = Shipped::new("bad", text, Kept::Protected);
        let list = vec![
            TOKEN_CEILING,
            EXTERNAL_PRINCIPALS,
            ADMINISTRATORS_ASK,
            ADMINISTRATORS_CHANGE,
            bad,
        ];
        let mut s = service_with(list.leak());
        assert_eq!(refused(&mut s, &put_policy("bad", text)), NOBODY, "{text}");
    }
}

/// A bad policy got there past every check. Nothing else can be changed, the
/// log says which one it is, and to take it away is possible.
#[test]
fn a_stored_policy_in_the_way_is_named() {
    let mut s = service();
    let bad = realm::policy("bad", "forbid (principal, action, resource);");
    let at = aspis_policy_load::tree::name_of(&bad.0);
    s.outside_mut().put(bad);
    let harmless =
        "permit (principal in aspis::group::\"g\", action, resource is org::example::box);";
    assert_eq!(refused(&mut s, &put_policy("p", harmless)), form(ADMINS));
    assert!(
        s.outside().lines[0].contains(&at),
        "{:?}",
        s.outside().lines
    );
    let change = remove_policy(&s, "bad", false);
    made(&mut s, &change);
    made(&mut s, &put_policy("p", harmless));
}

const POLICY: &str = include_str!("../../product/interfaces/aspis/policy/v1.cedarschema");

/// A fragment can turn a harmless policy into one that isn't: here the service
/// becomes something that can be in a box, and a rule about a box is there.
#[test]
fn a_fragment_is_checked_too() {
    let mut s = service();
    let rule = "forbid (principal, action, resource in org::example::box::\"b\");";
    made(&mut s, &put_policy("p", rule));
    let boxed = POLICY.replace("entity policy;", "entity policy in [org::example::box];");
    assert_ne!(boxed, POLICY);
    let change = put_fragments(&s, &[(known("aspis.policy"), 1, &boxed)]);
    assert_eq!(refused(&mut s, &change), form(ADMINS));
    let change = remove_policy(&s, "p", false);
    made(&mut s, &change);
    let change = put_fragments(&s, &[(known("aspis.policy"), 1, &boxed)]);
    made(&mut s, &change);
    assert_eq!(refused(&mut s, &put_policy("p", rule)), form(ADMINS));
}

/// A realm whose fragments lack the service's own can't be changed, rather
/// than changed by nobody knows whom.
#[test]
fn a_schema_without_the_service() {
    let mut s = service();
    let (path, record) = fragment_record(known("aspis.policy"), 0, POLICY);
    let was = aspis_tree::hash::record(&record);
    s.outside_mut().change(&[Change::Delete { path, was }]);
    let harmless =
        "permit (principal in aspis::group::\"g\", action, resource is org::example::box);";
    let why = refused(&mut s, &put_policy("p", harmless));
    // The decision point's fragment names the type, so they don't even join.
    assert!(
        matches!(
            why,
            Refusal::NotLoaded {
                what: Load::STORED,
                ..
            }
        ),
        "{why:?}"
    );
}
