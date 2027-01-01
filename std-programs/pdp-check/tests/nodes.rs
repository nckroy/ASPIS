// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **Who gets a certificate:** the policies of a realm's first tree, the
//! ceiling among them, in the decision point itself (ADR 0095). It is asked for
//! every state and kind of a principal, and every action on every type of
//! object that the committed fragments have. The answers are compared with
//! `aspis_policy::principals::may_ask`, which stands for the decision point in
//! the tests of the registry.

mod common;

use std::{collections::BTreeSet, num::NonZeroU64};

use aspis_object_id::ObjectId;
use aspis_pdp::{At, End};
use aspis_policy::{
    principals::may_ask,
    roles::{Managed, Role, SHIPPED as ROLES},
    shipped::SHIPPED,
};
use aspis_tree::record::{PrincipalKind, PrincipalState};
use common::{
    shared::realm::{names, shipped},
    *,
};
use serde_json::json;

const ENROLL: &str = "aspis.ca/1/enroll";
/// What every active person may ask of the realm's people, with a token: to
/// find them, and about themselves (`people-me`).
const OF_PEOPLE: [&str; 2] = ["aspis.catalog/1/discover", "aspis.people/1/me"];
const RENEW: &str = "aspis.ca/1/renew";

/// What every person may do with a node, by `people-look`.
const LOOKS: [&str; 6] = [
    "aspis.catalog/1/discover",
    "aspis.node/1/font_disk",
    "aspis.node/1/fonts",
    "aspis.node/1/network",
    "aspis.node/1/servers",
    "aspis.node/1/time",
];

/// What every person may do with what is set for the realm, by
/// `people-settings`: with a node's settings all but the first.
const SETTINGS: [&str; 4] = [
    "aspis.catalog/1/discover",
    "aspis.settings/1/own",
    "aspis.settings/1/read",
    "aspis.settings/1/set_own",
];

/// Every action, with each type of object that it is for.
fn every_question() -> BTreeSet<(String, String)> {
    let schema = shared::joined_by_cedar();
    let mut all = BTreeSet::new();
    for action in schema.actions() {
        let name = action.id().unescaped();
        for of in schema.resources_for_action(action).into_iter().flatten() {
            let of = of.to_string().replace("::", ".");
            // The others are the compiler's fixtures.
            if of.starts_with("aspis.") {
                all.insert((name.to_string(), of));
            }
        }
    }
    all
}

const fn of(name: &'static str) -> Managed<'static> {
    Managed { name, id: None }
}

/// The types that no role manages yet.
static OTHERS: Role<'static> = Role {
    number: 9,
    types: &[of("aspis.pdp")],
    may_search: false,
    may_place: false,
};

fn role(of: &str) -> &'static Role<'static> {
    let mut rows = ROLES.rows().iter().chain([&OTHERS]);
    let found = rows.find(|row| row.manages(of).is_some());
    found.unwrap_or_else(|| panic!("nobody manages {of}"))
}

/// Whom the test asks about, by a state and a kind. Any other of them stands
/// for what a later version adds.
fn everybody() -> Vec<(PrincipalState, PrincipalKind, ObjectId)> {
    let mut all = Vec::new();
    for state in [1, 2, 3, 77].map(PrincipalState) {
        for kind in [1, 2, 3, 4, 77].map(PrincipalKind) {
            let id = match kind {
                PrincipalKind::NODE => shared::realm::node(8),
                _ => person(8),
            };
            all.push((state, kind, id));
        }
    }
    all
}

/// The scopes of a token for the question about an action.
type Scopes<'a> = &'a dyn Fn(&str) -> Vec<String>;

/// Asks everything about everybody, without a token, and with one that covers
/// everything if `token` says so. `want` says who is to get through.
fn compare(
    realm: &mut Realm,
    token: Option<Scopes<'_>>,
    want: impl Fn(PrincipalState, PrincipalKind, &str, &str) -> bool,
) -> usize {
    let questions = every_question();
    let mut permitted = 0;
    for (state, kind, id) in everybody() {
        realm.tree.put(principal(id, kind, state, &[]));
        for (action, of) in &questions {
            let mut request = json!({
                "subject": entity("aspis.principal", id),
                "action": { "name": action },
                "resource": entity(of, object(1)),
                "context": { "aspis": { "channel": "local" } },
            });
            if let Some(scopes) = token {
                request["context"]["aspis"]["token"] = json!({
                    "iss": "https://example.org", "scopes": scopes(action), "exp": "2000",
                });
            }
            let at = At {
                records: &realm.tree,
                epoch: NonZeroU64::new(EPOCH).unwrap(),
                parents: &realm.parents,
                date: realm.date,
                role: role(of),
                look: &realm.clock,
            };
            let text: Result<String, End> = realm.rules.evaluate(&at, &request.to_string());
            let text = text.unwrap();
            let asked = aspis_authzen::Asked { min_epoch: None };
            let answer = one(&aspis_authzen::decision(&text, &asked).unwrap(), EPOCH);
            let yes = want(state, kind, action, of);
            assert_eq!(answer.is_some(), yes, "{state:?} {kind:?} {action} {of}");
            permitted += usize::from(yes);
            realm.clock.anew();
        }
    }
    permitted
}

/// A realm with the policies that ship, whose administrators are nobody that
/// asks.
fn first_realm() -> Realm {
    let admins = group(5);
    let texts = SHIPPED.map(|policy| (policy.name, policy.text(&names(admins))));
    let texts: Vec<_> = texts.iter().map(|(name, text)| (*name, &**text)).collect();
    let mut realm = Realm::new(&texts);
    realm.tree.put(group_record(admins, &[]));
    // As the ceremony writes them.
    for policy in &SHIPPED {
        let (path, record) = shipped(policy, admins);
        assert_eq!(realm.tree.records.get(&path), Some(&record));
    }
    realm
}

/// **An approved node gets through for `enroll` and for nothing else, an
/// active one for `renew` too.** No other kind and no other state does. A
/// person needs a token for everything, for `me` too.
#[test]
fn nodes_get_their_certificates_and_nothing_else() {
    let mut realm = first_realm();
    let want = |state, kind, action: &str, _: &str| {
        let may = matches!(
            (state, action),
            (PrincipalState::ACTIVE, ENROLL | RENEW) | (PrincipalState::ADMITTED, ENROLL)
        );
        may && kind == PrincipalKind::NODE
    };
    assert_eq!(compare(&mut realm, None, want), 3);
}

/// With a token that covers it, a node gets as far as without one, and a person
/// as far as `people-look`, `people-me` and `people-settings` say. One that covers something else
/// lets nobody through, though a node would get through with none at all.
#[test]
fn a_token_opens_what_it_covers() {
    let mut realm = first_realm();
    let covers = |action: &str| vec![action.to_string()];
    let want = |state, kind, action: &str, of: &str| {
        let permitted = match kind {
            PrincipalKind::NODE => matches!(action, ENROLL | RENEW),
            PrincipalKind::PERSON => match of {
                "aspis.people" => OF_PEOPLE.contains(&action),
                "aspis.node" => LOOKS.contains(&action) || SETTINGS.contains(&action),
                "aspis.settings" => SETTINGS.contains(&action),
                _ => false,
            },
            _ => false,
        };
        permitted && may_ask(state, kind, action)
    };
    let permitted = 3 + LOOKS.len() + OF_PEOPLE.len() + SETTINGS.len() + SETTINGS[1..].len();
    assert_eq!(compare(&mut realm, Some(&covers), want), permitted);
    let other = |_: &str| vec!["org.example.box/1/look".to_string()];
    assert_eq!(compare(&mut realm, Some(&other), |_, _, _, _| false), 0);
}

/// Where the policies permit everything, `may_ask` alone says who gets
/// through.
#[test]
fn may_ask_is_what_the_decision_point_does() {
    let mut realm = Realm::new(&[("all", "permit (principal, action, resource);")]);
    let permitted = compare(&mut realm, None, |state, kind, action, _| {
        may_ask(state, kind, action)
    });
    // Whoever is active and of a known kind, for everything, and one more.
    let questions = every_question();
    assert_eq!(permitted, 4 * questions.len() + 1);
    // What this test asks about, by name, so that an empty list can't pass.
    let types: BTreeSet<_> = questions.iter().map(|(_, of)| &**of).collect();
    let all = [
        "ca",
        "directory",
        "node",
        "pdp",
        "people",
        "policy",
        "registry",
        "settings",
    ];
    assert_eq!(
        types.into_iter().collect::<Vec<_>>(),
        all.map(|t| format!("aspis.{t}"))
    );
}
