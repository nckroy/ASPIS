// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One question: what the static policies say, which grants count and which
//! one an answer names, what an answer rests on, and what ends a call.

mod common;

use std::num::NonZeroU64;

use aspis_object_id::ObjectId;
use aspis_pdp::{At, End, Piece, Rules, cost::PAIRS};
use aspis_policy::{
    grants::Moment,
    request::Fault,
    roles::{Managed, Role, SHIPPED as ROLES},
};
use aspis_tree::{
    Key, Prefix,
    key::ObjectKey,
    record::{PrincipalKind, PrincipalState},
};
use common::*;
use serde_json::json;

const EQ: &str = "resource == ?resource";
const IN: &str = "resource in ?resource";

#[test]
fn static_policies_come_first() {
    let yes = &*text("permit", "true");
    let no = &*text("permit", "false");
    let forbid = &*text("forbid", "true");
    let idle = &*text("forbid", "false");
    let fails = &*text("permit", OVERFLOWS);
    let bad_forbid = &*text("forbid", OVERFLOWS);
    for (policies, with_grant, want) in [
        // What the grant alone would permit.
        (vec![], true, Some(vec![])),
        (vec![], false, None),
        (vec![("a", no), ("b", idle)], true, Some(vec![])),
        (vec![("a", no), ("b", idle)], false, None),
        // Every static policy that permits is named, and then no grant.
        (
            vec![("a", yes), ("b", no), ("c", yes)],
            true,
            Some(vec!["a", "c"]),
        ),
        (vec![("a", yes), ("b", idle)], false, Some(vec!["a"])),
        // A `forbid`, and any error, denies whatever else permits.
        (vec![("a", yes), ("b", forbid)], true, None),
        (vec![("a", forbid)], true, None),
        (vec![("a", yes), ("b", fails)], true, None),
        (vec![("a", fails)], true, None),
        (vec![("a", yes), ("b", bad_forbid)], true, None),
        (vec![("a", bad_forbid)], true, None),
    ] {
        let mut realm = Realm::new(&policies);
        let reader = realm.reader();
        let grant = with_grant.then(|| realm.grant(Place(1, 1, 0, 0), person(1), reader));
        let answer = realm.ask(&asked(LOOK)).unwrap();
        let named = answer.as_ref().map(|p| p.policies.clone());
        let want = want.map(|names| match &names[..] {
            [] => vec![grant.unwrap()],
            names => paths(
                &names
                    .iter()
                    .map(|n| Key::policy(n).path())
                    .collect::<Vec<_>>(),
            ),
        });
        assert_eq!(named, want, "{policies:?}");
        if let Some(permit) = answer.filter(|p| Some(p.policies[0]) != grant) {
            // Ann and her groups.
            let of = [path(person(1)), path(group(1)), path(group(2))];
            assert_eq!(permit.depends, paths(&of));
            assert_eq!(permit.expires, None);
        }
    }
}

/// An answer, letter by letter.
#[test]
fn what_is_written() {
    let mut realm = Realm::new(&[]);
    let text = |realm: &mut Realm| {
        let answer = realm.call(Rules::evaluate, &asked(LOOK).to_string());
        answer.unwrap()
    };
    let denial = r#"{"decision":false,"context":{"aspis":{"epoch":"4127"}}}"#;
    assert_eq!(text(&mut realm), denial);
    let reader = realm.reader();
    let at = Place(1, 1, 0, 0);
    let grant = realm.grant_that(at, group(2), reader, 0, Some((5_000, 1)));
    let hex = aspis_policy_load::tree::name_of;
    let depends = paths(&[
        path(person(1)),
        path(group(1)),
        path(group(2)),
        Key::template(&reader).path(),
    ]);
    let depends: Vec<_> = depends.iter().map(hex).collect();
    let permit = json!({
        "decision": true,
        "context": { "aspis": {
            "policies": [hex(&grant)], "depends": depends, "epoch": "4127", "expires": "5000"
        }},
    });
    let written = text(&mut realm);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&written).unwrap(),
        permit
    );
}

#[test]
fn a_type_that_the_caller_does_not_manage_is_denied() {
    // Nothing of the tree is read: this one ends every question that does.
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    let mut ask = |role: &aspis_policy::roles::Role<'_>, request: &serde_json::Value| {
        let clock = Clock::default();
        let at = At {
            records: &Broken,
            epoch: NonZeroU64::MIN,
            parents: &realm.parents,
            date: None,
            role,
            look: &clock,
        };
        realm.rules.evaluate(&at, &request.to_string())
    };
    let denial = r#"{"decision":false,"context":{"aspis":{"epoch":"1"}}}"#;
    let shipped = &ROLES.rows()[0];
    assert_eq!(ask(shipped, &asked(LOOK)).as_deref(), Ok(denial));
    // Not even that there is no such type or action is said.
    let mut unknown = asked("org.example.shelf/1/lick");
    assert_eq!(ask(shipped, &unknown).as_deref(), Ok(denial));
    unknown["resource"]["type"] = "org.example.nothing".into();
    assert_eq!(ask(shipped, &unknown).as_deref(), Ok(denial));
    assert_eq!(ask(&ROLE, &unknown), Err(SHAPE));
    assert_eq!(ask(&ROLE, &asked(LOOK)), Err(End::Damaged));
    // In a batch it is no for that question alone.
    let mut two = batch(&[object(1), object(2)], "execute_all");
    two["evaluations"][0]["resource"]["type"] = "aspis.directory".into();
    let answers = realm.batch(&two).unwrap();
    assert_eq!([answers[0].is_some(), answers[1].is_some()], [false, true]);
}

#[test]
fn a_token_ends() {
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    let mut ask = |exp: i64, date: Option<i64>| {
        realm.date = date.map(|seconds| Moment { seconds, nanos: 0 });
        let mut request = asked(LOOK);
        request["context"]["aspis"]["token"] = token(exp);
        realm.permits(&request)
    };
    assert!(ask(1_000, Some(999)));
    assert!(!ask(1_000, Some(1_000)));
    assert!(!ask(1_000, Some(i64::MAX)));
    // Nobody knows the date, as with a grant that ends some day.
    assert!(!ask(1_000, None));
    assert!(!ask(i64::MAX, None));
    // A session without a token has no such end.
    realm.date = None;
    assert!(realm.permits(&asked(LOOK)));
}

/// All that a box has, in the form of a request.
fn a_boxs_properties() -> serde_json::Value {
    struct ABox;
    impl aspis_authzen::Resource for ABox {
        fn kind(&self) -> &str {
            BOX
        }
        fn id(&self) -> aspis_object_id::ObjectId {
            object(1)
        }
        fn parents(&self) -> &[aspis_authzen::Entity<'_>] {
            &[]
        }
        fn attributes(&self, w: &mut aspis_authzen::Attributes<'_, '_>) {
            w.bool("open", true);
            w.uint("tier", 1);
            w.uint("weight", 0);
            w.i64("balance", 0);
            w.u64("size", 0);
            w.string("title", "a box");
            w.uuid("serial", aspis_object_id::Uuid::MAX);
            w.id("maker", object(9));
            let owner = aspis_authzen::Entity {
                kind: "aspis.principal",
                id: person(2),
            };
            w.entity("owner", owner);
            w.enumeration("color", aspis_authzen::EnumValue::Known("red"));
            w.flags("marks", &[], 0);
            w.seq("labels", |_| {});
            w.record("place", |r| r.uint("row", 3));
            w.seq("stamps", |_| {});
        }
    }
    let mut buf = vec![0; aspis_authzen::MAX_TEXT];
    let ann = aspis_authzen::Principal(person(1));
    let context = aspis_authzen::Context {
        token: None,
        channel: aspis_authzen::Channel::Local,
        min_epoch: None,
    };
    let text = aspis_authzen::evaluate(&mut buf, ann, &context, LOOK, &ABox).unwrap();
    let request: serde_json::Value = serde_json::from_str(text).unwrap();
    request["resource"]["properties"].clone()
}

/// **The type of an object is its asker's word, and the tree knows better.** A
/// caller that says that somebody else's object is one of its own gets no
/// permit by the object's grants, and no list of people.
#[test]
fn an_object_that_is_said_to_be_of_another_type() {
    let mut realm = Realm::new(&[("a", &text("forbid", "false"))]);
    let reader = realm.reader();
    let wide = realm.template(&[READ], IN, "true", None);
    realm.grant(Place(1, 1, 0, 0), person(1), reader);
    realm.grant(Place(1, 2, 0, 0), person(1), wide);
    let properties = a_boxs_properties();
    let as_box = |mut request: serde_json::Value| {
        request["resource"]["type"] = BOX.into();
        request["resource"]["properties"] = properties.clone();
        request
    };
    let found = |realm: &mut Realm, request| realm.subjects(&request).unwrap().0;
    // As a box that it is, all of that holds.
    realm.tree.put(head_as(object(1), &BOXES, 1));
    assert!(realm.permits(&as_box(asked(LOOK))));
    assert_eq!(found(&mut realm, as_box(who())), [person(1)]);
    assert!(!realm.permits(&asked(LOOK)));
    assert_eq!(found(&mut realm, who()), []);
    // And the other way round.
    realm.tree.put(head_as(object(1), &ITEMS, 1));
    assert!(realm.permits(&asked(LOOK)));
    assert_eq!(found(&mut realm, who()), [person(1)]);
    assert!(!realm.permits(&as_box(asked(LOOK))));
    assert_eq!(found(&mut realm, as_box(who())), []);
    assert_eq!(realm.actions(&as_box(what())).unwrap().0, [""; 0]);
    let mut two = batch(&[object(1), object(1)], "execute_all");
    two["evaluations"][0]["resource"] = as_box(asked(LOOK))["resource"].clone();
    let answers = realm.batch(&two).unwrap();
    assert_eq!([answers[0].is_some(), answers[1].is_some()], [false, true]);

    // A static policy of the realm permits it no more than a grant.
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    assert!(realm.permits(&as_box(asked(LOOK))), "nobody knows it yet");
    realm.tree.put(head(object(1), 1));
    assert!(!realm.permits(&as_box(asked(LOOK))));
    assert!(realm.permits(&asked(LOOK)));
    // The shipped row's type has an ID, and a row whose type has none denies
    // whatever has a head.
    let shipped = &ROLES.rows()[0];
    let unnumbered = &Role {
        types: &[Managed {
            name: POLICY,
            id: None,
        }],
        ..*shipped
    };
    let mut request = asked("aspis.policy/1/put_policy");
    request["resource"]["type"] = POLICY.into();
    let mut ask = |tree: &Flat, role| {
        let clock = Clock::default();
        let at = At {
            records: tree,
            epoch: NonZeroU64::MIN,
            parents: &realm.parents,
            date: None,
            role,
            look: &clock,
        };
        let answer = realm.rules.evaluate(&at, &request.to_string()).unwrap();
        answer.contains("\"decision\":true")
    };
    assert!(!ask(&realm.tree, shipped));
    assert!(!ask(&realm.tree, unnumbered));
    realm.tree.put(head_as(object(1), &shipped.types[0], 1));
    assert!(ask(&realm.tree, shipped));
    assert!(!ask(&realm.tree, unnumbered));
    realm
        .tree
        .records
        .remove(&Key::Head(ObjectKey::of(&object(1))).path());
    assert!(ask(&realm.tree, shipped));
    assert!(ask(&realm.tree, unnumbered));
}

#[test]
fn whom_a_grant_is_for() {
    for (grantee, want) in [
        (person(1), true),
        (person(2), false),
        (group(1), true),
        (group(2), true),
        (group(3), false),
    ] {
        let mut realm = Realm::new(&[]);
        let reader = realm.reader();
        let grant = realm.grant(Place(1, 1, 0, 0), grantee, reader);
        let answer = realm.ask(&asked(LOOK)).unwrap();
        assert_eq!(answer.is_some(), want, "{grantee}");
        assert!(answer.is_none_or(|p| p.policies == [grant]));
        // Another action, and another object.
        assert!(!realm.permits(&asked(SHAKE)));
        let mut other = asked(LOOK);
        other["resource"]["id"] = object(2).to_string().into();
        assert!(!realm.permits(&other));
        // Taken out of the group.
        realm.tree.put(active(person(1), &[]));
        assert_eq!(realm.permits(&asked(LOOK)), grantee == person(1));
    }
}

#[test]
fn a_grant_with_an_end() {
    let mut realm = Realm::new(&[]);
    let reader = realm.reader();
    let at = Place(1, 1, 0, 0);
    realm.grant_that(at, person(1), reader, 0, Some((1_000, 501)));
    let answer = realm.ask(&asked(LOOK)).unwrap().unwrap();
    assert_eq!(answer.expires, Some(1_000));
    realm.date = Some(Moment { nanos: 501, ..NOW });
    assert!(!realm.permits(&asked(LOOK)));
    realm.date = None;
    assert!(!realm.permits(&asked(LOOK)));
    // One with no end needs no date.
    realm.grant(Place(1, 2, 0, 0), person(1), reader);
    let answer = realm.ask(&asked(LOOK)).unwrap().unwrap();
    assert_eq!(answer.expires, None);
}

/// Of several grants that permit, the one that ends last is named, then the
/// one that was passed on least, then the first by its path. One that doesn't
/// permit, or ends in an error, changes nothing.
#[test]
fn which_grant_is_named() {
    let ends = |seconds| Some((seconds, 0));
    let first = |n| Place(1, n, 0, 0);
    // Grant 1 may be passed on, and so may the one beneath it.
    for (what, grants, want) in [
        ("no end", vec![(first(2), ends(9_000)), (first(3), None)], 1),
        (
            "a later end",
            vec![(first(2), ends(8_000)), (first(3), ends(9_000))],
            1,
        ),
        (
            "nanoseconds",
            vec![(first(2), Some((9_000, 1))), (first(3), Some((9_000, 2)))],
            1,
        ),
        ("the path", vec![(first(3), None), (first(2), None)], 1),
        (
            "passed on least",
            vec![(Place(1, 1, 1, 0), None), (first(2), None)],
            1,
        ),
        (
            "passed on once, not twice",
            vec![(Place(1, 1, 1, 1), None), (Place(1, 1, 2, 0), None)],
            1,
        ),
        (
            "an end before how often it was passed on",
            vec![(Place(1, 1, 1, 0), ends(9_000)), (first(2), ends(8_000))],
            0,
        ),
    ] {
        for useless in [false, true] {
            let mut realm = Realm::new(&[]);
            let reader = realm.reader();
            // What was passed on hangs under grants of Bob's.
            realm.grant_that(first(1), person(2), reader, 2, None);
            realm.grant_that(Place(1, 1, 1, 0), person(2), reader, 1, None);
            let mut at = Vec::new();
            for (place, end) in &grants {
                let passes = 2 - (u8::from(place.2 != 0) + u8::from(place.3 != 0));
                at.push(realm.grant_that(*place, person(1), reader, passes, *end));
            }
            if useless {
                let never = realm.template(&[READ], EQ, "false", None);
                let fails = realm.template(&[READ], EQ, OVERFLOWS, None);
                let unread = realm.raw_template(&[READ], "permit (principal", None);
                for (n, template) in [never, fails, unread].into_iter().enumerate() {
                    realm.grant(first(100 + n as u32), person(1), template);
                }
            }
            let answer = realm.ask(&asked(LOOK)).unwrap().unwrap();
            assert_eq!(answer.policies, [at[want]], "{what}, {useless}");
            let end = grants[want].1.map(|(seconds, _)| seconds as u64);
            assert_eq!(answer.expires, end, "{what}");
        }
    }
}

/// An answer by a grant that was passed on rests on those above it, and ends
/// with the first of them. Its template has to narrow theirs, by its text.
#[test]
fn a_grant_that_was_passed_on() {
    let mut realm = Realm::new(&[]);
    let wide = realm.template(&[READ], IN, "true", None);
    let narrow = realm.template(
        &[LOOK],
        EQ,
        "true && context.channel == \"local\"",
        Some(wide),
    );
    let first = realm.grant_that(Place(1, 1, 0, 0), person(2), wide, 2, Some((3_000, 0)));
    let second = realm.grant_that(Place(1, 1, 7, 0), person(2), wide, 1, None);
    let third = realm.grant_that(Place(1, 1, 7, 3), group(2), narrow, 0, Some((4_000, 0)));
    let answer = realm.ask(&asked(LOOK)).unwrap().unwrap();
    assert_eq!(answer.policies, [third]);
    let rests_on = [
        path(person(1)),
        path(group(1)),
        path(group(2)),
        first,
        second,
        Key::template(&wide).path(),
        Key::template(&narrow).path(),
    ];
    assert_eq!(answer.depends, paths(&rests_on));
    assert_eq!(answer.expires, Some(3_000));
    // The comparison was made once, and is kept.
    assert_eq!(realm.clock.count(Piece::Compare), 1);
    assert!(realm.permits(&asked(LOOK)));
    assert_eq!(realm.clock.count(Piece::Compare), 1);

    // Its record says that it narrows, and its text says that it doesn't.
    for (actions, resource, condition) in [
        (&[LOOK, SHAKE][..], EQ, "true"),
        (&[READ], IN, "context.channel == \"local\""),
        (&[READ], EQ, "context.channel == \"remote\" || true"),
    ] {
        let mut realm = Realm::new(&[]);
        let upper = realm.template(&[READ], EQ, "context.channel == \"local\"", None);
        let lower = realm.template(actions, resource, condition, Some(upper));
        realm.grant_that(Place(1, 1, 0, 0), person(2), upper, 1, None);
        realm.grant(Place(1, 1, 1, 0), person(1), lower);
        assert!(
            !realm.permits(&asked(LOOK)),
            "{actions:?} {resource} {condition}"
        );
        // The same two are fine as first grants.
        realm.grant(Place(1, 2, 0, 0), person(1), lower);
        assert!(realm.permits(&asked(LOOK)));
    }
}

/// 256 comparisons are kept. The one after them empties the cache.
#[test]
fn comparisons_are_kept_and_forgotten() {
    let mut realm = Realm::new(&[]);
    let wide = realm.reader();
    realm.grant_that(Place(1, 1, 0, 0), person(2), wide, 1, None);
    let put = |realm: &mut Realm, n: usize| {
        let lower = realm.template(&[LOOK], EQ, &format!("true && 0 == {n}"), Some(wide));
        realm.grant(Place(1, 1, 1 + n as u16, 0), person(1), lower);
    };
    for n in 1..=PAIRS {
        put(&mut realm, n);
    }
    let compares = |realm: &mut Realm| {
        realm.clock.anew();
        assert!(!realm.permits(&asked(LOOK)));
        realm.clock.count(Piece::Compare)
    };
    assert_eq!(compares(&mut realm), PAIRS);
    assert_eq!(compares(&mut realm), 0);
    put(&mut realm, PAIRS + 1);
    assert_eq!(compares(&mut realm), 1);
    // Only that one is left. The others fill the cache, and the last of them
    // empties it before it comes to the one that was there.
    assert_eq!(compares(&mut realm), PAIRS + 1);
}

/// The objects above an object: a grant on one of them holds below it if its
/// template says `in`.
#[test]
fn a_grant_on_an_object_above() {
    let mut below = asked(LOOK);
    below["resource"]["properties"] = json!({ "@parents": [entity(BOX, object(2))] });
    for (resource, want) in [(IN, true), (EQ, false)] {
        let mut realm = Realm::new(&[]);
        let template = realm.template(&[READ], resource, "true", None);
        let at = Place(3, 1, 0, 0);
        let grant = realm.grant_on(object(3), at, person(1), template, 0, None);
        // Nobody knows the box, and then where the next one is.
        assert!(!realm.permits(&below));
        realm.put_directory(object(2), BOX, Some(object(3)));
        assert!(!realm.permits(&below));
        realm.put_directory(object(3), BOX, None);
        let answer = realm.ask(&below).unwrap();
        assert_eq!(answer.map(|p| p.policies), want.then(|| vec![grant]));
        // It is another object that isn't in there.
        assert!(!realm.permits(&asked(LOOK)));
        // Another type than the manager says.
        realm.put_directory(object(2), "org.example.shelf", Some(object(3)));
        assert!(!realm.permits(&below));
    }
}

/// **Nobody is shut out by grants that somebody else gave them:** 1,024 on one
/// object, of which the last to be asked permits.
#[test]
fn a_thousand_grants_shut_nobody_out() {
    // By 300 templates, which don't fit into the cache together.
    let mut realm = Realm::new(&[]);
    let useless: Vec<_> = (0..300)
        .map(|n| realm.template(&[READ], EQ, &format!("0 == {}", n + 1), None))
        .collect();
    for n in 0..1_023 {
        realm.grant(Place(1, 1 + n, 0, 0), person(1), useless[n as usize % 300]);
    }
    let reader = realm.reader();
    let last = Place(1, 0xff_ffff, 0, 0);
    let grant = realm.grant_that(last, person(1), reader, 0, Some((2_000, 0)));
    let answer = realm.ask(&asked(LOOK)).unwrap().unwrap();
    assert_eq!(answer.policies, [grant]);
    assert_eq!(realm.clock.count(Piece::Ask), 301);
    // Once more for the one that didn't fit.
    assert_eq!(realm.clock.count(Piece::Load), 302);

    // By one template, which Cedar is asked about once.
    let mut realm = Realm::new(&[]);
    let useless = realm.template(&[READ], EQ, "false", None);
    for n in 0..1_023 {
        realm.grant(Place(1, 1 + n, 0, 0), person(1), useless);
    }
    let reader = realm.reader();
    let grant = realm.grant_that(last, person(1), reader, 0, Some((2_000, 0)));
    let answer = realm.ask(&asked(LOOK)).unwrap().unwrap();
    assert_eq!(answer.policies, [grant]);
    assert_eq!(realm.clock.count(Piece::Ask), 2);
    assert_eq!(realm.clock.count(Piece::Load), 2);

    // One more is over the bound, which the policy service keeps.
    realm.grant(Place(1, 5_000, 0, 0), person(1), useless);
    assert_eq!(realm.ask(&asked(LOOK)), Err(LIMIT));
}

/// An answer rests on at most 512 records.
#[test]
fn an_answer_is_never_shortened() {
    // Ann, her groups and one template.
    for (groups, want) in [(510, Ok(512)), (511, Err(LIMIT))] {
        let mut realm = Realm::new(&[]);
        let above: Vec<_> = (0..groups).map(|n| group(100 + n)).collect();
        for id in &above[..255] {
            realm.tree.put(group_record(*id, &[]));
        }
        // A person is directly in 255 at most here, and the first of these in
        // the rest.
        let (direct, rest) = above.split_at(255);
        for id in rest {
            realm.tree.put(group_record(*id, &[]));
        }
        realm
            .tree
            .put(group_record(direct[0], &rest[..rest.len().min(255)]));
        realm
            .tree
            .put(group_record(direct[1], &rest[rest.len().min(255)..]));
        realm.tree.put(active(person(1), direct));
        let reader = realm.reader();
        realm.grant(Place(1, 1, 0, 0), person(1), reader);
        let answer = realm.ask(&asked(LOOK));
        assert_eq!(answer.map(|p| p.unwrap().depends.len()), want);
    }
    // 64 answers that rest on some 100 records each are over 65,536 octets.
    // Half of them fit.
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    let above: Vec<_> = (0..24).map(|n| group(100 + n)).collect();
    for id in &above {
        realm.tree.put(group_record(*id, &[]));
    }
    realm.tree.put(active(person(1), &above));
    let about: Vec<_> = (1..=64).map(object).collect();
    assert_eq!(realm.batch(&batch(&about, "execute_all")), Err(LIMIT));
    let half = realm.batch(&batch(&about[..32], "execute_all")).unwrap();
    assert!(half.len() == 32 && half.iter().all(Option::is_some));
}

#[test]
fn what_ends_a_call() {
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    let bad = |fault| Err(End::Bad(fault));
    assert_eq!(realm.call(Rules::evaluate, "{"), bad(Fault::Syntax));
    assert_eq!(realm.call(Rules::evaluate, "{}"), bad(Fault::Shape));
    let long = format!("{}{}", asked(LOOK), " ".repeat(65_536));
    assert_eq!(realm.call(Rules::evaluate, &long), bad(Fault::Limit));
    // An action that no fragment declares, and one that this type hasn't.
    assert_eq!(realm.ask(&asked("org.example.shelf/1/lick")), Err(SHAPE));
    assert_eq!(realm.ask(&asked("aspis.pdp/1/evaluate")), Ok(None));
    // In a batch the first is a mistake of the whole request.
    let mut two = batch(&[object(1), object(2)], "execute_all");
    two["evaluations"][1]["action"]["name"] = "org.example.shelf/1/lick".into();
    assert_eq!(realm.batch(&two), Err(SHAPE));

    // The caller has seen a newer tree.
    for (least, want) in [
        (1, Ok(true)),
        (EPOCH, Ok(true)),
        (
            EPOCH + 1,
            Err(End::Stale(NonZeroU64::new(EPOCH + 1).unwrap())),
        ),
    ] {
        for (method, mut request) in every_method() {
            request["context"]["aspis"]["min_epoch"] = least.to_string().into();
            let answer = realm.call(method, &request.to_string());
            assert_eq!(answer.map(|_| true), want);
        }
    }
    // Who asks isn't there, or was revoked, or isn't active.
    let ask = |realm: &mut Realm| realm.permits(&asked(LOOK));
    assert!(ask(&mut realm));
    realm.tree.revoke_id(&group(2));
    assert!(!ask(&mut realm));
}

/// Each method, with a request about item 1.
fn every_method() -> [(Method, serde_json::Value); 4] {
    [
        (Rules::evaluate, asked(LOOK)),
        (Rules::evaluations, batch(&[object(1)], "execute_all")),
        (Rules::search_subject, who()),
        (Rules::search_action, what()),
    ]
}

/// A tree that breaks at any of the reads of a decision ends the call.
#[test]
fn damage_is_never_an_answer() {
    use aspis_policy::{Records, records::Each};
    use aspis_tree_replica::{Damaged, tree::Held};
    use std::cell::Cell;

    struct Breaks<'a>(&'a Flat, Cell<usize>);
    impl Breaks<'_> {
        fn read(&self) -> Result<(), Damaged> {
            let left = self.1.get();
            self.1.set(left.saturating_sub(1));
            if left == 0 { Err(Damaged) } else { Ok(()) }
        }
    }
    impl Records for Breaks<'_> {
        fn get(&self, path: &aspis_tree::Path) -> Result<Held<'_>, Damaged> {
            self.read()?;
            self.0.get(path)
        }
        fn walk<'a>(
            &'a self,
            under: Prefix,
            after: Option<aspis_tree::Path>,
            each: Each<'_, 'a>,
        ) -> Result<(), Damaged> {
            self.read()?;
            self.0.walk(under, after, each)
        }
    }

    let mut realm = Realm::new(&[]);
    let reader = realm.reader();
    realm.grant(Place(1, 1, 0, 0), person(1), reader);
    let head = Key::Head(ObjectKey::of(&object(1))).path();
    assert!(realm.tree.records.contains_key(&head));
    for (method, request) in every_method() {
        let mut reads = 0;
        loop {
            assert!(reads < 100);
            let tree = Breaks(&realm.tree, Cell::new(reads));
            let clock = Clock::default();
            let at = At {
                records: &tree,
                epoch: NonZeroU64::MIN,
                parents: &realm.parents,
                date: None,
                role: &ROLE,
                look: &clock,
            };
            match method(&mut realm.rules, &at, &request.to_string()) {
                Err(why) => assert_eq!(why, End::Damaged),
                Ok(_) => break,
            }
            reads += 1;
        }
        assert!(reads >= 5, "{reads}");
    }
}

// ---- What a removed person owned (ADR 0085, rule 13) -----------------------

/// The groups of Bob, who owns item 1 in the tests below until he is removed.
/// Nobody else is in the first. The second is above it.
const HIS: u64 = 3;
const ABOVE_HIS: u64 = 4;
const CAT: u64 = 5;

/// A realm in which Bob has his groups and Cat is in nothing.
fn bobs(policies: &[(&str, &str)]) -> Realm {
    let mut realm = Realm::new(policies);
    realm
        .tree
        .put(active(person(2), &[group(HIS)]))
        .put(active(person(CAT), &[]))
        .put(group_record(group(HIS), &[group(ABOVE_HIS)]))
        .put(group_record(group(ABOVE_HIS), &[]));
    realm
}

/// Somebody asks for a look at what Bob owns.
fn asks(who: ObjectId) -> serde_json::Value {
    let mut request = owned_by(person(2), asked(LOOK));
    request["subject"]["id"] = who.to_string().into();
    request
}

fn in_group(who: &str, n: u64) -> String {
    format!("{who} in aspis::group::\"{}\"", group(n))
}

const OWNER_REVOKED: &str = "resource has owner && resource.owner.kind == \"revoked\"";

/// **The decision itself:** whoever had access keeps it when the owner is
/// removed, by a grant or by a static policy, and whoever had none has none.
#[test]
fn the_others_keep_what_they_had() {
    for by_grant in [true, false] {
        let members = text("permit", &in_group("principal", 1));
        let policies = [("members", &*members)];
        let mut realm = bobs(if by_grant { &[] } else { &policies });
        let reader = realm.reader();
        let named = match by_grant {
            true => realm.grant(Place(1, 1, 0, 0), person(1), reader),
            false => Key::policy("members").path(),
        };
        let ann = [path(person(1)), path(group(1)), path(group(2))];
        let mut before = [ann.as_slice(), &[path(person(2))]].concat();
        // While he is there it rests on his groups too. Afterward it rests on
        // the marker alone, which is where his record was.
        let mut after = before.clone();
        before.extend([path(group(HIS)), path(group(ABOVE_HIS))]);
        if by_grant {
            before.push(Key::template(&reader).path());
            after.push(Key::template(&reader).path());
        }
        for (depends, removed) in [(before, false), (after, true)] {
            if removed {
                realm.tree.revoke_id(&person(2));
            }
            let answer = realm.ask(&asks(person(1))).unwrap().unwrap();
            assert_eq!(answer.policies, [named]);
            assert_eq!(answer.depends, paths(&depends));
            // Cat never had any.
            assert!(!realm.permits(&asks(person(CAT))), "{removed}");
            // Nor does Ann have another right.
            let mut shake = asks(person(1));
            shake["action"]["name"] = SHAKE.into();
            assert_eq!(realm.permits(&shake), !by_grant, "{removed}");
        }
        // Ann herself is removed.
        realm.tree.revoke_id(&person(1));
        assert!(!realm.permits(&asks(person(1))));
    }
}

/// **The removed person gains nothing,** in any place that a session has, and
/// whatever permits.
#[test]
fn the_removed_person_has_nothing() {
    let everybody = text("permit", "true");
    let owner = text(
        "permit",
        "resource has owner && resource.owner == principal",
    );
    let revoked = text("permit", OWNER_REVOKED);
    let kind = text("permit", "principal.kind == \"revoked\"");
    for policies in [
        vec![],
        vec![("everybody", &*everybody)],
        vec![("owner", &*owner)],
        vec![("revoked", &*revoked), ("kind", &*kind)],
    ] {
        let mut realm = bobs(&policies);
        let reader = realm.reader();
        realm.grant(Place(1, 1, 0, 0), person(2), reader);
        realm.grant(Place(1, 2, 0, 0), group(HIS), reader);
        let mut with_token = asks(person(2));
        with_token["context"]["aspis"]["token"] = token(9_000);
        let node = shared::realm::node(1);
        realm.tree.put(principal(
            node,
            PrincipalKind::NODE,
            PrincipalState::ACTIVE,
            &[],
        ));
        let remote = json!({ "channel": "remote", "node": node.to_string() });
        let mut from_a_node = asks(person(2));
        from_a_node["context"]["aspis"] = remote.clone();
        // About something of somebody else's, and of nobody's.
        let mut others = owned_by(person(1), asked(LOOK));
        others["subject"]["id"] = person(2).to_string().into();
        let mut nobodys = asked(LOOK);
        nobodys["subject"]["id"] = person(2).to_string().into();
        let requests = [asks(person(2)), with_token, from_a_node, others, nobodys];
        for request in &requests {
            assert!(realm.permits(request), "{policies:?} {request}");
        }
        realm.tree.revoke_id(&person(2));
        for request in &requests {
            assert!(!realm.permits(request), "{policies:?} {request}");
        }

        // A node that was removed is no way in for the others, whether it owns
        // the item or not.
        realm.grant(Place(1, 3, 0, 0), person(1), reader);
        for owner in [person(2), node] {
            let mut request = owned_by(owner, asked(LOOK));
            request["context"]["aspis"] = remote.clone();
            let before = realm.tree.clone();
            assert!(realm.permits(&request), "{policies:?} {owner}");
            realm.tree.revoke_id(&node);
            assert!(!realm.permits(&request), "{policies:?} {owner}");
            // From this node, the same one may look.
            assert!(realm.permits(&owned_by(owner, asked(LOOK))));
            realm.tree = before;
        }
    }
}

/// **No grant comes back** that was made to the owner, through a group of the
/// owner's, or that was itself revoked. One that the owner passed on goes on
/// (ADR 0092, rule 10).
#[test]
fn no_grant_through_the_owner_comes_back() {
    let through = format!("resource has owner && {}", in_group("resource.owner", HIS));
    let above = format!(
        "resource has owner && {}",
        in_group("resource.owner", ABOVE_HIS)
    );
    let is_person = "resource has owner && resource.owner.kind == \"person\"";
    let is_revoked = OWNER_REVOKED;
    // By which template Ann has a grant, and what she may before and after.
    for (condition, before, after) in [
        ("true", true, true),
        (&*through, true, false),
        (&*above, true, false),
        (is_person, true, false),
        (is_revoked, false, true),
    ] {
        let mut realm = bobs(&[]);
        let template = realm.template(&[READ], EQ, condition, None);
        realm.grant(Place(1, 1, 0, 0), person(1), template);
        assert_eq!(realm.permits(&asks(person(1))), before, "{condition}");
        realm.tree.revoke_id(&person(2));
        assert_eq!(realm.permits(&asks(person(1))), after, "{condition}");
    }

    // To the owner, and to a group of the owner's: nobody has those.
    let mut realm = bobs(&[]);
    let reader = realm.reader();
    realm.grant_that(Place(1, 1, 0, 0), person(2), reader, 1, None);
    realm.grant(Place(1, 2, 0, 0), group(HIS), reader);
    realm.grant(Place(1, 3, 0, 0), group(ABOVE_HIS), reader);
    // To Ann, and it was revoked before Bob was.
    let hers = Place(1, 4, 0, 0);
    realm.grant(hers, person(1), reader);
    assert!(realm.permits(&asks(person(1))));
    realm.tree.revoke(hers.branch(&object(1)));
    for removed in [false, true] {
        if removed {
            realm.tree.revoke_id(&person(2));
        }
        for who in [person(1), person(CAT)] {
            assert!(!realm.permits(&asks(who)), "{who} {removed}");
        }
        assert_eq!(realm.permits(&asks(person(2))), !removed);
    }
    // What he passed on to Ann goes on, until somebody revokes it.
    let passed_on = realm.grant(Place(1, 1, 1, 0), person(1), reader);
    let answer = realm.ask(&asks(person(1))).unwrap().unwrap();
    assert_eq!(answer.policies, [passed_on]);
    realm.tree.revoke(Place(1, 1, 0, 0).branch(&object(1)));
    assert!(!realm.permits(&asks(person(1))));
}

/// What a `forbid` about the owner does before and after. **One about the
/// owner's group stops holding:** that cost was taken with the decision. One
/// that names the state goes on, and none of them ends in an error.
#[test]
fn a_forbid_about_an_owner_that_was_revoked() {
    let everybody = text("permit", "true");
    let has = |then: &str| format!("if resource has owner then {then} else false");
    let his = in_group("resource.owner", HIS);
    let kind = "resource.owner.kind == \"revoked\"";
    // Whether Ann may look while Bob is there, and once he isn't.
    for (forbid, before, after) in [
        // By the state.
        (text("forbid", &has(kind)), true, false),
        // By the group: the cost.
        (text("forbid", &has(&his)), false, true),
        // By either.
        (
            text("forbid", &has(&format!("{his} || {kind}"))),
            false,
            false,
        ),
        // Unless it is in the group.
        (
            format!(
                "forbid (principal, action, resource) unless {{ {} }};",
                has(&his)
            ),
            true,
            false,
        ),
        // By what the owner was.
        (
            text("forbid", &has("resource.owner.kind == \"person\"")),
            false,
            true,
        ),
        // By who it is, which stays known.
        (
            text(
                "forbid",
                &has(&format!(
                    "resource.owner == aspis::principal::\"{}\"",
                    person(2)
                )),
            ),
            false,
            false,
        ),
    ] {
        let mut realm = bobs(&[("a", &everybody), ("b", &forbid)]);
        assert_eq!(realm.permits(&asks(person(1))), before, "{forbid}");
        realm.tree.revoke_id(&person(2));
        assert_eq!(realm.permits(&asks(person(1))), after, "{forbid}");
        // A denial could be an error. So the same condition the other way
        // round, as a `permit`: one that errs would deny there too.
        let (head, condition) = forbid.split_once("{").unwrap();
        let permits_when = head.replace("forbid", "permit");
        let mut realm = bobs(&[("a", &format!("{permits_when}{{{condition}"))]);
        realm.tree.revoke_id(&person(2));
        assert_eq!(realm.permits(&asks(person(1))), !after, "{forbid}");
    }
}

/// An error still denies, also one that comes only once the owner is gone.
#[test]
fn an_error_denies_with_a_revoked_owner() {
    let everybody = text("permit", "true");
    let then = format!("if {OWNER_REVOKED} then {OVERFLOWS} else false");
    for (effect, condition, before) in [
        ("permit", OVERFLOWS, false),
        ("forbid", OVERFLOWS, false),
        ("permit", &*then, true),
        ("forbid", &*then, true),
    ] {
        let bad = text(effect, condition);
        let mut realm = bobs(&[("a", &everybody), ("b", &bad)]);
        let reader = realm.reader();
        realm.grant(Place(1, 1, 0, 0), person(1), reader);
        assert_eq!(realm.permits(&asks(person(1))), before, "{bad}");
        realm.tree.revoke_id(&person(2));
        assert!(!realm.permits(&asks(person(1))), "{bad}");
    }
}

/// **Every other owner of whom nothing is known still closes the item to
/// everybody,** whatever permits.
#[test]
fn an_owner_that_nobody_knows_still_closes() {
    let everybody = text("permit", "true");
    let mut realm = bobs(&[("a", &everybody)]);
    let reader = realm.reader();
    realm.grant(Place(1, 1, 0, 0), person(1), reader);
    let admitted = PrincipalState::ADMITTED;
    realm
        .tree
        .put(principal(person(6), PrincipalKind::PERSON, admitted, &[]))
        .put(active(person(7), &[group(9)]))
        .put((path(person(8)), vec![1; 40]))
        .put(active(person(9), &[group(10)]))
        .revoke_id(&group(10))
        .revoke_id(&person(2));
    let may = |realm: &mut Realm, owner| realm.permits(&owned_by(owner, asked(LOOK)));
    assert!(may(&mut realm, person(2)));
    for (what, owner) in [
        ("never in the tree", person(99)),
        ("not in use yet", person(6)),
        ("in a group that isn't there", person(7)),
        ("unreadable", person(8)),
        ("in a group that was revoked", person(9)),
        ("a group", group(1)),
        ("a group that was revoked", group(10)),
        ("a group that isn't there", group(9)),
    ] {
        assert!(!may(&mut realm, owner), "{what}");
    }
    // The whole authority of people, which nobody of this realm asks with.
    let authority = Prefix::new(&path(person(2)), 17 * 8).unwrap();
    realm.tree.revoke(authority);
    let node = shared::realm::node(1);
    let state = PrincipalState::ACTIVE;
    realm
        .tree
        .put(principal(node, PrincipalKind::NODE, state, &[]));
    let mut request = asked(LOOK);
    request["subject"]["id"] = node.to_string().into();
    assert!(realm.permits(&request));
    for owner in [person(2), person(99)] {
        assert!(!realm.permits(&owned_by(owner, request.clone())), "{owner}");
    }
}

// ---- What a suspended person owns (ADR 0085, rule 13) ----------------------

/// Bob in this state, with the groups that [`bobs`] gives him.
fn bob_is(realm: &mut Realm, state: PrincipalState) {
    let record = principal(person(2), PrincipalKind::PERSON, state, &[group(HIS)]);
    realm.tree.put(record);
}

/// Active, then suspended, then active again.
const AND_BACK: [PrincipalState; 3] = [
    PrincipalState::ACTIVE,
    PrincipalState::SUSPENDED,
    PrincipalState::ACTIVE,
];

/// **The decision itself:** whoever had access keeps it while the owner is
/// suspended, by a grant or by a static policy, and whoever had none has none.
/// The whole answer is the same.
#[test]
fn a_suspension_changes_nothing_for_the_others() {
    for by_grant in [true, false] {
        let members = text("permit", &in_group("principal", 1));
        let policies = [("members", &*members)];
        let mut realm = bobs(if by_grant { &[] } else { &policies });
        let reader = realm.reader();
        let named = match by_grant {
            true => realm.grant(Place(1, 1, 0, 0), person(1), reader),
            false => Key::policy("members").path(),
        };
        let everybody = [1, 2].map(person).into_iter();
        let groups = [1, 2, HIS, ABOVE_HIS].map(group);
        let mut depends: Vec<_> = everybody.chain(groups).map(path).collect();
        if by_grant {
            depends.push(Key::template(&reader).path());
        }
        for state in AND_BACK {
            bob_is(&mut realm, state);
            let answer = realm.ask(&asks(person(1))).unwrap().unwrap();
            assert_eq!(answer.policies, [named]);
            assert_eq!(answer.depends, paths(&depends), "{state:?}");
            // Cat never had any.
            assert!(!realm.permits(&asks(person(CAT))), "{state:?}");
            // Nor does Ann have another right.
            let mut shake = asks(person(1));
            shake["action"]["name"] = SHAKE.into();
            assert_eq!(realm.permits(&shake), !by_grant, "{state:?}");
        }
    }
}

/// **The suspended person has nothing,** in any place that a session has, and
/// whatever permits. Once active again, all of it is back.
#[test]
fn the_suspended_person_has_nothing() {
    let everybody = text("permit", "true");
    let owner = text(
        "permit",
        "resource has owner && resource.owner == principal",
    );
    let kind = text("permit", "principal.kind == \"person\"");
    let node = shared::realm::node(1);
    let a_node = |state| principal(node, PrincipalKind::NODE, state, &[]);
    for policies in [
        vec![],
        vec![("everybody", &*everybody)],
        vec![("owner", &*owner)],
        vec![("kind", &*kind)],
    ] {
        // By a grant to Bob, and by one to his group alone.
        for grantee in [person(2), group(HIS), group(ABOVE_HIS)] {
            let mut realm = bobs(&policies);
            let reader = realm.reader();
            realm.grant(Place(1, 1, 0, 0), grantee, reader);
            realm.tree.put(a_node(PrincipalState::ACTIVE));
            let remote = json!({ "channel": "remote", "node": node.to_string() });
            let mut with_token = asks(person(2));
            with_token["context"]["aspis"]["token"] = token(9_000);
            let mut from_a_node = asks(person(2));
            from_a_node["context"]["aspis"] = remote.clone();
            // About something of somebody else's, and of nobody's.
            let mut others = owned_by(person(1), asked(LOOK));
            others["subject"]["id"] = person(2).to_string().into();
            let mut nobodys = asked(LOOK);
            nobodys["subject"]["id"] = person(2).to_string().into();
            let requests = [asks(person(2)), with_token, from_a_node, others, nobodys];
            for state in AND_BACK {
                bob_is(&mut realm, state);
                let may = state == PrincipalState::ACTIVE;
                for request in &requests {
                    assert_eq!(realm.permits(request), may, "{policies:?} {request}");
                }
            }

            // A node that is suspended is no way in for the others, whether it
            // owns the item or not. As an owner it closes nothing.
            realm.grant(Place(1, 2, 0, 0), person(1), reader);
            for owner in [person(2), node] {
                let from_here = owned_by(owner, asked(LOOK));
                let mut request = from_here.clone();
                request["context"]["aspis"] = remote.clone();
                for state in AND_BACK {
                    realm.tree.put(a_node(state));
                    let may = state == PrincipalState::ACTIVE;
                    assert_eq!(realm.permits(&request), may, "{policies:?} {owner}");
                    assert!(realm.permits(&from_here), "{policies:?} {owner}");
                }
            }
        }
    }
}

/// **Every rule about the owner goes on while the owner is suspended,** and
/// changes only with a removal, as it does then for one who was active.
#[test]
fn rules_about_a_suspended_owner_go_on() {
    let everybody = text("permit", "true");
    let bob = format!("resource.owner == aspis::principal::\"{}\"", person(2));
    // Whether each holds while Bob's record is there, and once he is removed.
    for (condition, before, after) in [
        (in_group("resource.owner", HIS), true, false),
        (in_group("resource.owner", ABOVE_HIS), true, false),
        (in_group("resource.owner", 1), false, false),
        ("resource.owner.kind == \"person\"".into(), true, false),
        ("resource.owner.kind == \"revoked\"".into(), false, true),
        (bob, true, true),
    ] {
        for (effect, word) in [
            ("permit", "when"),
            ("permit", "unless"),
            ("forbid", "when"),
            ("forbid", "unless"),
        ] {
            let rule = format!(
                "{effect} (principal, action, resource) {word} \
                 {{ if resource has owner then {condition} else false }};"
            );
            // Beside a `forbid` there has to be something that permits.
            let both = [("a", &*rule), ("b", &*everybody)];
            let mut realm = bobs(if effect == "forbid" {
                &both
            } else {
                &both[..1]
            });
            let permits = |holds| (holds == (word == "when")) == (effect == "permit");
            for state in AND_BACK.into_iter().chain([PrincipalState::SUSPENDED]) {
                bob_is(&mut realm, state);
                let got = realm.permits(&asks(person(1)));
                assert_eq!(got, permits(before), "{rule} {state:?}");
            }
            realm.tree.revoke_id(&person(2));
            assert_eq!(realm.permits(&asks(person(1))), permits(after), "{rule}");
        }
    }
}

/// **No grant comes back with a suspension,** nor with its end. One that the
/// owner passed on goes on (ADR 0092, rule 10).
#[test]
fn no_grant_comes_back_with_a_suspension() {
    let mut realm = bobs(&[]);
    let reader = realm.reader();
    realm.grant_that(Place(1, 1, 0, 0), person(2), reader, 1, None);
    realm.grant(Place(1, 2, 0, 0), group(HIS), reader);
    let hers = Place(1, 3, 0, 0);
    realm.grant(hers, person(1), reader);
    assert!(realm.permits(&asks(person(1))));
    realm.tree.revoke(hers.branch(&object(1)));
    for state in AND_BACK {
        bob_is(&mut realm, state);
        for who in [person(1), person(CAT)] {
            assert!(!realm.permits(&asks(who)), "{who} {state:?}");
        }
    }
    bob_is(&mut realm, PrincipalState::SUSPENDED);
    let passed_on = realm.grant(Place(1, 1, 1, 0), person(1), reader);
    let answer = realm.ask(&asks(person(1))).unwrap().unwrap();
    assert_eq!(answer.policies, [passed_on]);
    realm.tree.revoke(Place(1, 1, 0, 0).branch(&object(1)));
    assert!(!realm.permits(&asks(person(1))));
}

/// **A suspension opens nothing that was closed for another reason,** whatever
/// permits. Under a whole authority's marker, which the project owner's answer
/// doesn't name, what a suspended person owns closes like everybody's.
#[test]
fn a_suspended_owner_that_nobody_knows_still_closes() {
    let everybody = text("permit", "true");
    let mut realm = bobs(&[("a", &everybody)]);
    let node = shared::realm::node(1);
    let suspended =
        |id, kind, groups: &[ObjectId]| principal(id, kind, PrincipalState::SUSPENDED, groups);
    let (a_person, active) = (PrincipalKind::PERSON, PrincipalState::ACTIVE);
    realm
        .tree
        .put(principal(node, PrincipalKind::NODE, active, &[]))
        .put(suspended(person(6), PrincipalKind(9), &[]))
        .put(suspended(person(7), a_person, &[group(9)]))
        .put(suspended(person(8), a_person, &[group(10)]))
        .put(principal(person(9), a_person, PrincipalState(4), &[]))
        .revoke_id(&group(10));
    bob_is(&mut realm, PrincipalState::SUSPENDED);
    // A node asks, since its ID is of another authority than people's.
    let mut nobodys = asked(LOOK);
    nobodys["subject"]["id"] = node.to_string().into();
    let may = |realm: &mut Realm, owner| realm.permits(&owned_by(owner, nobodys.clone()));
    assert!(may(&mut realm, person(2)));
    for (what, owner) in [
        ("of a kind that nobody knows", person(6)),
        ("in a group that isn't there", person(7)),
        ("in a group that was revoked", person(8)),
        ("in a state that nobody knows", person(9)),
    ] {
        assert!(!may(&mut realm, owner), "{what}");
    }
    let authority = Prefix::new(&path(person(2)), 17 * 8).unwrap();
    realm.tree.revoke(authority);
    assert!(realm.permits(&nobodys));
    assert!(!may(&mut realm, person(2)));
}
