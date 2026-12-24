// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thirteen refusals of ADR 0092, rule 8: each is refused, and what is
//! just within it is made. A table names every kind of each, and the test
//! fails if one has no case, or a case isn't in the table.

mod common;

use std::collections::BTreeSet;

use aspis_interfaces::aspis::policy::v1::{consts, types::Change as Asked};
use aspis_policy::{limits, shipped::SHIPPED};
use aspis_policy_load::{TEXT, tree::STATICS};
use aspis_policy_service::{Service, refusal::Refusal};
use aspis_tree::Hash;
use common::*;

const PILE: &str = include_str!("../../policy-load/tests/data/pile.cedarschema");

/// Prepares a realm, and gives the change that is refused and the one that is
/// made after it.
type Case = fn(&mut Service<Model>) -> (Do, Then);
/// It may need what the refused one didn't, so it is made late.
type Then = Box<dyn Fn(&mut Service<Model>) -> Do>;

fn then(change: Do) -> Then {
    Box::new(move |_| change.clone())
}

/// What a refusal is, without what only a person reads.
fn named(why: &Refusal) -> String {
    match why {
        Refusal::NotValid { at, .. } => format!("not_valid stored={}", at.is_some()),
        Refusal::NotATemplate { misfit, name } => {
            assert_eq!(name.is_some(), misfit.0 == 5);
            format!("not_a_template {}", misfit.0)
        }
        Refusal::OpenPermit => "open_permit".into(),
        Refusal::Protected => "protected".into(),
        Refusal::ExternalGrantee => "external_grantee".into(),
        Refusal::LocksOut { how, add } => {
            assert_eq!(add.is_some(), how.0 == 1);
            format!("locks_out {}", how.0)
        }
        Refusal::Unusable { part, state } => format!("unusable {} {}", part.0, state.0),
        Refusal::Exceeds(how) => format!("exceeds {}", how.0),
        Refusal::NotLoaded { what, why } => {
            assert!(!why.is_empty() && why.len() <= 512);
            format!("not_loaded {}", what.0)
        }
        Refusal::UnknownAbove { left } => format!("unknown_above {left}"),
        Refusal::NoSuchValue {
            how,
            attribute,
            name,
        } => format!("no_such_value {} {attribute} {name:?}", how.0),
        Refusal::TooManyGrants(limit) => format!("too_many_grants {}", limit.0),
        Refusal::BadEnd { how, latest } => {
            assert_eq!(latest.is_some(), how.0 == 2);
            format!("bad_end {}", how.0)
        }
        other => panic!("{other:?} isn't one of the thirteen"),
    }
}

/// A policy for one person, on boxes.
fn dave(rest: &str) -> String {
    let dave = person(DAVE);
    format!(
        "permit (principal == aspis::principal::\"{dave}\", action == aspis::Action::\"{LOOK}\", \
         resource is org::example::box) {rest};"
    )
}

fn way() -> String {
    let admins = group(ADMINS);
    format!("unless {{ principal in aspis::group::\"{admins}\" && resource is aspis::policy }}")
}

/// As many grants on an object as are asked for, straight into the tree: on
/// each of the first level so many beneath it, the first ones.
fn fill(service: &mut Service<Model>, object: aspis_object_id::ObjectId, first: u32, beneath: u32) {
    let model = service.outside_mut();
    let mut put = |at: At| {
        let grant = realm::GrantAt {
            object,
            at,
            grantee: person(DAVE),
            template: looker().2,
            passes: 2 - u8::from(at.2 != 0),
            expires: None,
        };
        model.there.put(grant.record());
    };
    let mut left = beneath;
    for n in 1..=first {
        put(At(1, 0x1_0000 + n, 0, 0));
        for m in 1..=left.min(32) {
            put(At(1, 0x1_0000 + n, m as u16, 0));
        }
        left -= left.min(32);
    }
    assert_eq!(left, 0);
    model.seen.clone_from(&model.there);
}

const DAY: i64 = 86_400;

/// Every kind of each refusal, and its cases.
#[rustfmt::skip]
const TABLE: &[(&str, Case)] = &[
    // 1. Strict validation.
    ("not_valid stored=false", |_| (
        put_policy("p", &dave("when { resource.opened }")),
        then(put_policy("p", &dave("when { resource.open }"))),
    )),
    ("not_valid stored=false", |_| (
        put_template("t", &[LOOK], &permits(&[LOOK], " when { resource.owner == principal }"), None),
        then(put_template("t", &[LOOK],
            &permits(&[LOOK], " when { resource has owner && resource.owner == principal }"), None)),
    )),
    // A stored policy that a fragment makes invalid.
    ("not_valid stored=true", |s| {
        let shelf = interface(0);
        let there = the_fragment_with(s, "org.example.pile/1/lift");
        assert!(there.is_none());
        let pile = interface(100);
        put_fragments(s, &[(pile, 1, PILE)]).make(s).unwrap();
        let text = "permit (principal in aspis::group::\"g\", \
            action == aspis::Action::\"org.example.pile/1/lift\", resource) when { resource.height > 3 };";
        put_policy("p", text).make(s).unwrap();
        // A heap has no height.
        let heaps = PILE.replace("resource: [org::example::pile], context",
            "resource: [org::example::pile, org::example::heap], context");
        assert_ne!(heaps, PILE);
        let wider = PILE.replace("\"height\": Long", "\"height\": Long, \"depth\"?: Long");
        assert_ne!(shelf, pile);
        (put_fragments(s, &[(pile, 2, &heaps)]), then(put_fragments(s, &[(pile, 2, &wider)])))
    }),

    // 2. A grant's form.
    ("not_a_template 1", |_| (
        put_template("t", &[LOOK], &permits(&[LOOK], "").replace("permit", "forbid"), None),
        then(put_template("t", &[LOOK], &permits(&[LOOK], ""), None)),
    )),
    ("not_a_template 2", |_| (
        put_template("t", &[LOOK], &permits(&[LOOK], "").replace(" in ?principal", " == ?principal"), None),
        then(put_template("t", &[LOOK], &permits(&[LOOK], ""), None)),
    )),
    ("not_a_template 3", |_| (
        put_template("t", &[], "permit (principal in ?principal, action, resource == ?resource);", None),
        then(put_template("t", &[LOOK], &permits(&[LOOK], ""), None)),
    )),
    ("not_a_template 4", |_| (
        put_template("t", &[LOOK], &permits(&[LOOK], "").replace("resource == ?resource", "resource"), None),
        then(put_template("t", &[LOOK], &permits(&[LOOK], "").replace("==", "in"), None)),
    )),
    ("not_a_template 5", |_| (
        put_template("t", &[LOOK, SHAKE], &permits(&[LOOK], ""), None),
        then(put_template("t", &[LOOK, SHAKE], &permits(&[LOOK, SHAKE], ""), None)),
    )),

    // 3. Something for everybody.
    ("open_permit", |_| {
        let open = format!("permit (principal, action == aspis::Action::\"{LOOK}\", resource is org::example::box);");
        let closed = open.replace("principal,", "principal in aspis::group::\"g\",");
        (put_policy("p", &open), then(put_policy("p", &closed)))
    }),

    // 4. The policies that ship.
    ("protected", |s| {
        let text = realm_text("token-ceiling");
        let other = text.replace("containsAny", "containsAll");
        (put_again(s, "token-ceiling", &other), then(put_again(s, "token-ceiling", &text)))
    }),
    ("protected", |s| {
        put_policy("ours", &dave("")).make(s).unwrap();
        (remove_policy(s, "external-principals", true), then(remove_policy(s, "ours", false)))
    }),

    // 5. External principals.
    ("external_grantee", |_| (
        Give::to(person(EXTERNAL)).grant(), then(Give::to(person(DAVE)).grant()),
    )),
    ("external_grantee", |s| {
        let first = Give { passes: 1, ..Give::to(person(DAVE)) };
        let above = give(s, &first);
        let pass = |to| Give::to(person(to)).pass_on(Some(person(DAVE)), &above);
        (pass(EXTERNAL), then(pass(CAROL)))
    }),

    // 6. The lock-out.
    ("locks_out 1", |_| {
        let text = "forbid (principal, action, resource) when { context.channel == \"remote\" };";
        let with = text.replace("when", &format!("{} when", way()));
        (put_policy("p", text), then(put_policy("p", &with)))
    }),
    ("locks_out 2", |s| {
        // Another group, which has nobody in it, and one that has.
        let to = |s: &Service<Model>, n| {
            put_again(s, "administrators-change", &shipped_text("administrators-change", n))
        };
        (to(s, OUTER + 1), then(to(s, INNER)))
    }),

    // 7. What a grant names.
    ("unusable 1 1", |_| (Give::to(person(77)).grant(), then(Give::to(person(DAVE)).grant()))),
    ("unusable 1 2", |s| {
        s.outside_mut().revoke_id(person(DAVE));
        (Give::to(person(DAVE)).grant(), then(Give::to(person(CAROL)).grant()))
    }),
    ("unusable 1 3", |_| (Give::to(person(SUSPENDED)).grant(), then(Give::to(group(OUTER)).grant()))),
    ("unusable 2 1", |_| {
        let good = Give::to(person(DAVE));
        (Give { template: Hash::from_octets([7; 32]), ..good }.grant(), then(good.grant()))
    }),
    ("unusable 2 2", |s| {
        let prefix = aspis_tree::Prefix::whole(&shaker().0);
        s.outside_mut().change(&[aspis_policy_service::outside::Change::Revoke { prefix }]);
        let good = Give::to(person(DAVE));
        (Give { template: shaker().2, ..good }.grant(), then(good.grant()))
    }),
    // Its key has 31 of the hash's 32 octets.
    ("unusable 2 4", |_| {
        let good = Give::to(person(DAVE));
        let mut near = good.template.octets();
        near[31] ^= 1;
        (Give { template: Hash::from_octets(near), ..good }.grant(), then(good.grant()))
    }),
    ("unusable 3 1", |s| {
        give(s, &Give::to(person(DAVE)));
        (start_over(object(2)), then(start_over(object(1))))
    }),
    ("unusable 3 2", |s| {
        // Its generation is revoked, and the head wasn't raised.
        let path = give(s, &Give::to(person(DAVE)));
        let prefix = aspis_tree::Prefix::new(&path, 8 * 26).unwrap();
        s.outside_mut().change(&[aspis_policy_service::outside::Change::Revoke { prefix }]);
        (Give::to(person(DAVE)).grant(), then(start_over(object(1))))
    }),
    ("unusable 3 4", |s| {
        let good = Give::to(person(DAVE));
        give(s, &good);
        (Give { object_type: realm::id(0x40_0001, aspis_object_id::Class::TYPE), ..good }.grant(), then(good.grant()))
    }),
    ("unusable 4 1", |s| {
        let first = Give { passes: 1, ..Give::to(person(DAVE)) };
        let above = give(s, &first);
        let missing = first.at(At(1, 2, 0, 0));
        let pass = |above| Give::to(person(CAROL)).pass_on(Some(person(DAVE)), above);
        (pass(&missing), then(pass(&above)))
    }),
    ("unusable 4 2", |s| {
        let first = Give { passes: 1, ..Give::to(person(DAVE)) };
        let gone = give(s, &first);
        let above = give(s, &first);
        revoke(&[gone]).make(s).unwrap();
        let pass = |above| Give::to(person(CAROL)).pass_on(Some(person(DAVE)), above);
        (pass(&gone), then(pass(&above)))
    }),
    ("unusable 4 3", |s| {
        // Its own time is up.
        let end = Some((TODAY + DAY, 0));
        let first = Give { passes: 1, expires: end, ..Give::to(person(DAVE)) };
        let gone = give(s, &first);
        let above = give(s, &Give { expires: None, ..first });
        s.outside_mut().date.as_mut().unwrap().at.seconds = TODAY + DAY - WITHIN;
        let pass = move |above| Give { expires: Some((TODAY + 9 * DAY, 0)), ..Give::to(person(CAROL)) }
            .pass_on(Some(person(DAVE)), above);
        (pass(&gone), then(pass(&above)))
    }),

    // 8. No more than the one above.
    ("exceeds 1", |s| {
        let above = give(s, &Give { passes: 1, ..Give::to(group(OUTER)) });
        let pass = |by| Give::to(person(ALICE)).pass_on(Some(person(by)), &above);
        // Carol is in a group that is in it.
        (pass(DAVE), then(pass(CAROL)))
    }),
    ("exceeds 2", |s| {
        let above = give(s, &Give { passes: 1, ..Give::to(person(DAVE)) });
        let pass = |passes| Give { passes, ..Give::to(person(ALICE)) }.pass_on(Some(person(DAVE)), &above);
        (pass(1), then(pass(0)))
    }),
    ("exceeds 3", |s| {
        let above = give(s, &Give { passes: 1, ..Give::to(person(DAVE)) });
        let pass = |template| Give { template, ..Give::to(person(ALICE)) }.pass_on(Some(person(DAVE)), &above);
        (pass(shaker().2), then(pass(narrower().2)))
    }),
    ("exceeds 3", |_| {
        let put = |to: &[&str]| put_template("t", to, &permits(to, ""), Some(looker().2));
        (put(&[LOOK, SHAKE]), then(put(&[LOOK])))
    }),

    // 9. What no decision point would load.
    ("not_loaded 1", |_| {
        let long = |n: usize| {
            let text = dave("");
            format!("{text}{}", " ".repeat(n - text.len()))
        };
        (put_policy("p", &long(TEXT + 1)), then(put_policy("p", &long(TEXT))))
    }),
    ("not_loaded 2", |s| {
        // Twenty of them have more parts than all may have.
        let many = |n: usize| dave(&format!("when {{ [{}].contains(1) }}", vec!["1"; n].join(", ")));
        let mut last = String::new();
        for n in 0..40 {
            last = format!("p{n}");
            let put = put_policy(&last, &many(400));
            if s.check(&asked(&put)).is_err() {
                assert!(n > 4);
                break;
            }
            put.make(s).unwrap();
        }
        (put_policy(&last, &many(400)), then(put_policy(&last, &dave(""))))
    }),
    ("not_loaded 3", |s| {
        for n in SHIPPED.len()..STATICS {
            let policy = realm::policy(&format!("p{n}"), &dave(""));
            s.outside_mut().there.put(policy);
        }
        let model = s.outside_mut();
        model.seen.clone_from(&model.there);
        (put_policy("one more", &dave("")), then(put_again(s, "p9", &dave("when { resource.open }"))))
    }),
    ("not_loaded 4", |_| (
        put_policy("p", &dave("when {")), then(put_policy("p", &dave("when { true }"))),
    )),
    ("not_loaded 5", |s| {
        let nothing = PILE.replace("org::example::box", "org::example::tub");
        (put_fragments(s, &[(interface(100), 1, &nothing)]), then(put_fragments(s, &[(interface(100), 1, PILE)])))
    }),
    ("not_loaded 6", |s| {
        // Put there past every check.
        s.outside_mut().put(realm::policy("broken", "permit ("));
        (put_policy("p", &dave("")), then(remove_policy(s, "broken", false)))
    }),

    ("not_loaded 7", |s| {
        // Three are there.
        let model = s.outside_mut();
        for n in 3..consts::MAX_TEMPLATES {
            let of = template_record(&format!("t{n}"), &[LOOK], &permits(&[LOOK], ""), None);
            model.there.put(two(of));
        }
        model.seen.clone_from(&model.there);
        let last = template_record("t9", &[LOOK], &permits(&[LOOK], ""), None).2;
        let one_more = put_template("one more", &[LOOK], &permits(&[LOOK], ""), None);
        // One that is there may be written again, and one may be taken away.
        put_template("t9", &[LOOK], &permits(&[LOOK], ""), None).make(s).unwrap();
        let again = one_more.clone();
        (one_more, Box::new(move |s| {
            remove_template(&last).make(s).unwrap();
            again.clone()
        }))
    }),

    // 10. What a decision point has loaded.
    ("unknown_above resource.next", |s| {
        put_fragments(s, &[(interface(100), 1, PILE)]).make(s).unwrap();
        let on = |left: &str| format!(
            "permit (principal in aspis::group::\"g\", action == aspis::Action::\"org.example.pile/1/lift\", \
             resource) when {{ {left} in org::example::box::\"b\" }};"
        );
        (put_policy("p", &on("resource.next")), then(put_policy("p", &on("resource"))))
    }),

    // 11. The names of values.
    ("no_such_value 1 color Some(\"rde\")", |_| (
        put_policy("p", &dave("when { resource.color == \"rde\" }")),
        then(put_policy("p", &dave("when { resource.color == \"red\" }"))),
    )),
    ("no_such_value 2 color None", |_| (
        put_policy("p", &dave("when { resource.color like \"r*\" }")),
        then(put_policy("p", &dave("when { resource.color != \"red\" }"))),
    )),

    // Both, in a template.
    ("unknown_above resource.next", |s| {
        put_fragments(s, &[(interface(100), 1, PILE)]).make(s).unwrap();
        const LIFT: &str = "org.example.pile/1/lift";
        let on = |left: &str| {
            let when = format!(" when {{ {left} in org::example::box::\"b\" }}");
            put_template("t", &[LIFT], &permits(&[LIFT], &when), None)
        };
        (on("resource.next"), then(on("resource")))
    }),
    ("no_such_value 1 color Some(\"rde\")", |_| {
        let on = |color: &str| {
            let when = format!(" when {{ resource is org::example::box && resource.color == \"{color}\" }}");
            put_template("t", &[LOOK], &permits(&[LOOK], &when), None)
        };
        (on("rde"), then(on("red")))
    }),

    // 12. How many grants. A marker counts like one.
    ("too_many_grants 1", |s| {
        give(s, &Give::to(person(DAVE)));
        fill(s, object(1), 1_022, 0);
        let last = give(s, &Give::to(person(DAVE)));
        revoke(&[last]).make(s).unwrap();
        let to = |n| Give { object: object(n), ..Give::to(person(DAVE)) }.grant();
        (to(1), then(to(2)))
    }),
    ("too_many_grants 2", |s| {
        let above = give(s, &Give { passes: 2, ..Give::to(person(DAVE)) });
        fill(s, object(1), 24, 767);
        let last = pass(s, person(DAVE), &above, &Give::to(person(CAROL)));
        revoke(&[last]).make(s).unwrap();
        (Give::to(person(CAROL)).pass_on(Some(person(DAVE)), &above), then(Give::to(person(DAVE)).grant()))
    }),
    ("too_many_grants 3", |s| {
        let above = give(s, &Give { passes: 2, ..Give::to(person(DAVE)) });
        let other = give(s, &Give { passes: 2, ..Give::to(person(DAVE)) });
        for n in 0..limits::BENEATH_ONE {
            let path = pass(s, person(DAVE), &above, &Give::to(person(CAROL)));
            if n % 2 == 0 {
                revoke(&[path]).make(s).unwrap();
            }
        }
        let pass = |above| Give::to(person(CAROL)).pass_on(Some(person(DAVE)), above);
        (pass(&above), then(pass(&other)))
    }),

    // 13. When it ends.
    ("bad_end 1", |_| {
        // The latest that it can be now is `WITHIN` later than the date.
        let to = |nanos| Give { expires: Some((TODAY + WITHIN, nanos)), ..Give::to(person(DAVE)) }.grant();
        (to(0), then(to(1)))
    }),
    ("bad_end 2", |s| {
        let end = TODAY + DAY;
        let above = give(s, &Give { passes: 1, expires: Some((end, 5)), ..Give::to(person(DAVE)) });
        let pass = |nanos| Give { expires: Some((end, nanos)), ..Give::to(person(CAROL)) }
            .pass_on(Some(person(DAVE)), &above);
        (pass(6), then(pass(5)))
    }),
    ("bad_end 2", |s| {
        // One without an end, beneath one that has one.
        let end = Some((TODAY + DAY, 0));
        let above = give(s, &Give { passes: 1, expires: end, ..Give::to(person(DAVE)) });
        let pass = |expires| Give { expires, ..Give::to(person(CAROL)) }.pass_on(Some(person(DAVE)), &above);
        (pass(None), then(pass(end)))
    }),
    ("bad_end 3", |s| {
        s.outside_mut().date = None;
        let to = |expires| Give { expires, ..Give::to(person(DAVE)) }.grant();
        (to(Some((TODAY + 9 * DAY, 0))), then(to(None)))
    }),
];

/// The thirteen, and every kind that the interface gives each. A grantee's or
/// an object's path has its whole ID or its type, so a few kinds can't be met:
/// a grantee and a grant above that are something else, and an object that
/// isn't active.
const KINDS: &[&str] = &[
    "not_valid stored=false",
    "not_valid stored=true",
    "not_a_template 1",
    "not_a_template 2",
    "not_a_template 3",
    "not_a_template 4",
    "not_a_template 5",
    "open_permit",
    "protected",
    "external_grantee",
    "locks_out 1",
    "locks_out 2",
    "unusable 1 1",
    "unusable 1 2",
    "unusable 1 3",
    "unusable 2 1",
    "unusable 2 2",
    "unusable 2 4",
    "unusable 3 1",
    "unusable 3 2",
    "unusable 3 4",
    "unusable 4 1",
    "unusable 4 2",
    "unusable 4 3",
    "exceeds 1",
    "exceeds 2",
    "exceeds 3",
    "not_loaded 1",
    "not_loaded 2",
    "not_loaded 3",
    "not_loaded 4",
    "not_loaded 5",
    "not_loaded 6",
    "not_loaded 7",
    "unknown_above",
    "no_such_value 1",
    "no_such_value 2",
    "too_many_grants 1",
    "too_many_grants 2",
    "too_many_grants 3",
    "bad_end 1",
    "bad_end 2",
    "bad_end 3",
];

fn asked(change: &Do) -> Asked<'static> {
    let Do::Change(change) = change else {
        panic!("`check` doesn't take it")
    };
    change.clone()
}

fn realm_text(name: &str) -> String {
    shipped_text(name, ADMINS)
}

fn shipped_text(name: &str, admins: u64) -> String {
    let shipped = aspis_policy::shipped::Shipped::named(name).unwrap();
    shipped.text(&group(admins))
}

/// A stored fragment that has this action.
fn the_fragment_with(service: &Service<Model>, action: &str) -> Option<usize> {
    let mut records = service.outside().there.records.values();
    records.position(|r| r.windows(action.len()).any(|w| w == action.as_bytes()))
}

#[test]
fn every_refusal_is_made_and_what_is_just_within_it_is_not() {
    for (n, (want, case)) in TABLE.iter().enumerate() {
        let mut service = service();
        let (no, yes) = case(&mut service);
        let why = refused(&mut service, &no);
        assert_eq!(named(&why), *want, "case {n}: {why:?}");
        let yes = yes(&mut service);
        let checked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| made(&mut service, &yes)));
        assert!(checked.is_ok(), "case {n}, {want}: {yes:?}");
    }
}

#[test]
fn no_refusal_is_without_a_case() {
    let met: BTreeSet<_> = TABLE.iter().map(|(name, _)| *name).collect();
    let is_kind = |kind: &&str, name: &&str| {
        name.strip_prefix(*kind)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    };
    for kind in KINDS {
        assert!(met.iter().any(|name| is_kind(kind, name)), "{kind}");
    }
    for name in met {
        assert!(KINDS.iter().any(|kind| is_kind(kind, &name)), "{name}");
    }
    let of = |kind: &&str| kind.split(' ').next().unwrap().to_string();
    let refusals: BTreeSet<_> = KINDS.iter().map(of).collect();
    assert_eq!(refusals.len(), 13);
}
