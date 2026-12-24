// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One policy at a time: the verdict is that of Cedar's authorizer over the
//! whole set, a set that was cut off has none, and a template says without a
//! link what its grant would say with one.

mod common;

use aspis_object_id::ObjectId;
use aspis_policy::{People, parents::Table, request};
use aspis_policy_load::{
    Kind, Policies, Schemas, Templates,
    ask::{Asking, Failed, Verdict, verdict},
};
use cedar_policy::{Authorizer, Decision, EntityUid};
use common::{
    READ, SCHEMAS,
    realm::{Flat, Rng, active, group, group_record, object, person},
};
use serde_json::json;

const LOOK: &str = "org.example.shelf/1/look";
/// An addition that overflows.
const OVERFLOWS: &str = "9223372036854775807 + 1 == 1";

/// Ann, in a group in a group, asks about an item that is hers.
fn asked<R>(
    schemas: &Schemas,
    then: impl FnOnce(&aspis_policy_load::question::Question<'_>) -> R,
) -> R {
    let mut tree = Flat::default();
    tree.put(active(person(1), &[group(1)]))
        .put(group_record(group(1), &[group(2)]))
        .put(group_record(group(2), &[]));
    let id = |id: ObjectId| id.to_string();
    let text = json!({
        "subject": { "type": "aspis.principal", "id": id(person(1)) },
        "action": { "name": LOOK },
        "resource": { "type": "org.example.box.item", "id": id(object(1)) },
        "context": { "aspis": { "channel": "local" } },
    })
    .to_string();
    let read = request::evaluate(&text).unwrap();
    let mut people = People::new(&tree);
    let parents = Table::new();
    let question = schemas.question(
        &mut people,
        &read.subject,
        &read.context,
        &read.question,
        &parents,
    );
    then(&question.unwrap())
}

/// A policy with this effect whose condition holds, doesn't, or ends in an
/// error.
fn policy(forbid: bool, what: usize) -> String {
    let effect = if forbid { "forbid" } else { "permit" };
    let condition = ["true", "false", OVERFLOWS][what];
    format!("{effect} (principal, action, resource) when {{ {condition} }};")
}

fn go_on() -> impl FnMut() -> Result<(), ()> {
    || Ok(())
}

/// **300 sets of up to 12 policies.** The authorizer permits if a `permit`
/// holds and no `forbid` does. The verdict also denies on an error.
#[test]
fn the_verdict_is_the_authorizers() {
    let mut seen = [0; 4];
    asked(&SCHEMAS, |q| {
        let asking = Asking::new(&q.request, &q.entities);
        let mut rng = Rng(0xa5c);
        for _ in 0..300 {
            let mut set = Policies::new();
            // Most `forbid`s don't hold, or nothing would ever be open.
            for n in 0..rng.below(13) {
                let forbid = rng.below(3) == 0;
                let what = [0, 1, 1, 1, 1, 2][rng.below(6)];
                let what = if forbid && what == 0 && rng.below(2) == 0 {
                    1
                } else {
                    what
                };
                let text = policy(forbid, what);
                set.load(Kind::Policy, &format!("p{n}"), &text).unwrap();
            }
            let answer = Authorizer::new().is_authorized(&q.request, set.set(), &q.entities);
            let diagnostics = answer.diagnostics();
            let mut reasons: Vec<_> = diagnostics.reason().map(ToString::to_string).collect();
            reasons.sort();
            let errors: Vec<_> = diagnostics
                .errors()
                .map(|e| match e {
                    cedar_policy::AuthorizationError::PolicyEvaluationError(e) => {
                        e.policy_id().to_string()
                    }
                })
                .collect();
            match verdict(set.set(), &asking, &mut go_on()).unwrap() {
                Verdict::Permitted(mut by) => {
                    by.sort();
                    assert_eq!((answer.decision(), errors.len()), (Decision::Allow, 0));
                    assert_eq!(by, reasons);
                    seen[0] += 1;
                }
                Verdict::Open => {
                    assert_eq!((answer.decision(), errors.len()), (Decision::Deny, 0));
                    assert!(reasons.is_empty());
                    seen[1] += 1;
                }
                Verdict::Denied(by) if errors.contains(&by) => seen[2] += 1,
                Verdict::Denied(by) => {
                    assert_eq!(answer.decision(), Decision::Deny);
                    assert!(reasons.contains(&by));
                    seen[3] += 1;
                }
            }
        }
    });
    assert!(seen.iter().all(|&n| n > 20), "{seen:?}");
}

/// Ten policies that permit, and at last one that forbids. A caller that stops
/// before any of them has no verdict, and no word of the ten.
#[test]
fn a_set_that_was_cut_off_says_nothing() {
    let mut set = Policies::new();
    for n in 0..10 {
        let text = policy(false, 0);
        set.load(Kind::Policy, &format!("p{n}"), &text).unwrap();
    }
    set.load(Kind::Policy, "last", &policy(true, 0)).unwrap();
    asked(&SCHEMAS, |q| {
        let asking = Asking::new(&q.request, &q.entities);
        for most in 0..=11 {
            let mut asked = 0;
            let answer = verdict(set.set(), &asking, &mut || {
                if asked == most {
                    return Err(asked);
                }
                asked += 1;
                Ok(())
            });
            let whole = Ok(Verdict::Denied("last".into()));
            assert_eq!(answer, if most < 11 { Err(most) } else { whole });
        }
        // After the first `forbid` nothing more is asked.
        let mut set = Policies::new();
        set.load(Kind::Policy, "first", &policy(true, 0)).unwrap();
        set.load(Kind::Policy, "second", &policy(false, 0)).unwrap();
        let mut asked = 0;
        let answer = verdict(set.set(), &asking, &mut || {
            asked += 1;
            Ok::<_, ()>(())
        });
        assert_eq!(answer, Ok(Verdict::Denied("first".into())));
        assert_eq!(asked, 1);
    });
}

#[test]
fn a_template_says_what_its_grant_would() {
    let texts = [
        ("resource == ?resource", "true"),
        ("resource in ?resource", "true"),
        ("resource == ?resource", "context has token"),
        ("resource == ?resource", OVERFLOWS),
    ];
    let mut templates = Templates::new();
    for (n, (resource, condition)) in texts.iter().enumerate() {
        let text = format!(
            "permit (principal in ?principal, action in [aspis::Action::\"{READ}\"], {resource}) \
             when {{ {condition} }};"
        );
        templates.load(&format!("t{n}"), &text).unwrap();
    }
    let who = |id: &ObjectId| SCHEMAS.grantee(id).unwrap();
    let what = |n: u64| SCHEMAS.object("org.example.box.item", &object(n)).unwrap();
    let grantees: Vec<EntityUid> = [person(1), group(1), group(2), person(2), group(3)]
        .iter()
        .map(who)
        .collect();
    asked(&SCHEMAS, |q| {
        let asking = Asking::new(&q.request, &q.entities);
        let mut seen = [0; 3];
        for n in 0..texts.len() {
            for (g, grantee) in grantees.iter().enumerate() {
                for of in [1, 2] {
                    let name = format!("t{n}");
                    let one = templates.permits(&name, grantee.clone(), what(of), &asking);
                    templates
                        .link(&name, "grant", grantee.clone(), what(of))
                        .unwrap();
                    let said = templates.ask(&q.request, &q.entities);
                    templates.unlink_all();
                    let linked = match (said.permit.len(), said.errors) {
                        (1, 0) => Ok(true),
                        (0, 0) => Ok(false),
                        (0, 1) => Err(Failed),
                        other => panic!("{other:?}"),
                    };
                    assert_eq!(one, Some(linked), "{n} {g} {of}");
                    seen[linked.map_or(2, usize::from)] += 1;
                }
            }
        }
        // The first three grantees, about the object itself.
        assert_eq!(seen, [31, 6, 3]);
        let missing = templates.permits("t9", grantees[0].clone(), what(1), &asking);
        assert_eq!(missing, None);
        assert_eq!(templates.links(), 0);
    });
}
