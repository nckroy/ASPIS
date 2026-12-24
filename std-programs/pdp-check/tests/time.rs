// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a call may cost, on a clock that moves by steps and never waits: each
//! limit at it and one past it, and a clock that ends in each piece of a call.
//! **Over the time there is no permit,** and no part of an answer.

mod common;

use std::time::Duration;

use aspis_pdp::{
    Piece, Rules,
    cost::{BATCH, PAGE, PAGE_PLACES},
};
use aspis_policy::shipped::{ADMINISTRATORS_CHANGE, SHIPPED};
use aspis_policy_load::tree::{STATICS, Statics};
use aspis_tree::Key;
use common::*;
use serde_json::Value;

const EQ: &str = "resource == ?resource";

/// A realm whose permits take every kind of piece: static policies that don't
/// decide, an object above, a grant that was passed on, and two templates.
fn realm() -> (Realm, Value) {
    let idle = &*text("forbid", "false");
    let mut realm = Realm::new(&[("a", idle), ("b", idle)]);
    let wide = realm.reader();
    let narrow = realm.template(&[LOOK], EQ, "true && true", Some(wide));
    let never = realm.template(&[LOOK], EQ, "false", None);
    realm.grant_that(Place(1, 1, 0, 0), person(2), wide, 1, None);
    realm.grant(Place(1, 1, 1, 0), person(1), narrow);
    realm.grant(Place(1, 2, 0, 0), person(1), never);
    realm.put_directory(object(9), BOX, None);
    let mut request = asked(LOOK);
    request["resource"]["properties"] = serde_json::json!({ "@parents": [entity(BOX, object(9))] });
    (realm, request)
}

const S: Duration = Duration::from_secs(1);

#[test]
fn one_question_has_four_seconds() {
    // In one piece, whichever it is.
    let all = [
        Piece::Read,
        Piece::Entities,
        Piece::Static,
        Piece::Grants,
        Piece::Compare,
        Piece::Load,
        Piece::Ask,
    ];
    for piece in all {
        let (mut realm, request) = realm();
        assert!(realm.permits(&request));
        let times = realm.clock.count(piece) as u32;
        assert!(times > 0, "{piece:?}");
        for (more, want) in [(Duration::ZERO, true), (TICK, false)] {
            let (mut realm, request) = self::realm();
            realm.clock.costs(piece, QUESTION / times + more);
            let answer = realm.ask(&request);
            assert_eq!(answer.is_ok_and(|a| a.is_some()), want, "{piece:?}");
            // A batch of one is a question alone.
            let (mut realm, request) = self::realm();
            realm.clock.costs(piece, QUESTION / times + more);
            let mut one = batch(&[object(1)], "execute_all");
            one["evaluations"][0]["resource"] = request["resource"].clone();
            let answer = realm.batch(&one);
            assert_eq!(answer.is_ok_and(|a| a[0].is_some()), want, "{piece:?}");
        }
    }
}

/// **In whichever piece the time runs out, the call has no answer.** Also in
/// the last one, after which there would be one.
#[test]
fn a_clock_that_ends_in_each_piece() {
    let with_static = || {
        let mut realm = Realm::new(&[
            ("a", &text("permit", "true")),
            ("b", &text("forbid", "false")),
        ]);
        realm.put_directory(object(9), BOX, None);
        realm
    };
    let two = batch(&[object(1), object(1)], "execute_all");
    let first = batch(&[object(1), object(1)], "permit_on_first_permit");
    type Make = Box<dyn Fn() -> Realm>;
    let cases: Vec<(Make, Method, Value, usize)> = vec![
        // Read, entities, two static, two objects, a comparison, two loads
        // and what each says.
        (Box::new(|| realm().0), Rules::evaluate, realm().1, 11),
        (Box::new(with_static), Rules::evaluate, asked(LOOK), 4),
        (Box::new(with_static), Rules::evaluations, two, 7),
        (Box::new(with_static), Rules::evaluations, first, 4),
    ];
    for (make, method, request, at_least) in cases {
        let request = request.to_string();
        let mut whole = make();
        let want = whole.call(method, &request).unwrap();
        assert!(want.contains("\"decision\":true"));
        let pieces = whole.clock.begun.borrow().len();
        assert!(pieces + 1 >= at_least, "{pieces}");
        for n in 0..pieces {
            // The caches are empty again each time, and then full.
            let mut realm = make();
            for _ in 0..2 {
                realm.clock.ends_in.set(Some(n));
                let answer = realm.call(method, &request);
                let ran = realm.clock.begun.borrow().len();
                if ran <= n {
                    // With what is cached it takes less than that.
                    assert_eq!(answer.as_ref(), Ok(&want));
                } else {
                    assert_eq!(answer, Err(LIMIT), "piece {n} of {pieces}");
                    // Nothing was begun after it.
                    assert_eq!(ran, n + 1);
                }
                realm.clock.anew();
            }
        }
    }
}

/// The caller's own deadline: before the call, between two pieces, and in the
/// last one.
#[test]
fn the_callers_deadline() {
    let (mut realm, request) = realm();
    assert!(realm.permits(&request));
    let pieces = realm.clock.begun.borrow().len() as u32;
    let each = Duration::from_millis(1);
    for after in 0..=pieces + 1 {
        let (mut realm, request) = self::realm();
        for piece in [
            Piece::Read,
            Piece::Entities,
            Piece::Static,
            Piece::Grants,
            Piece::Compare,
            Piece::Load,
            Piece::Ask,
        ] {
            realm.clock.costs(piece, each);
        }
        realm.clock.deadline.set(Some(each * after));
        let answer = realm.ask(&request);
        if after > pieces {
            assert!(answer.unwrap().is_some());
        } else {
            assert_eq!(answer, Err(LIMIT), "{after}");
            // The rest wasn't done.
            assert_eq!(realm.clock.begun.borrow().len(), after as usize);
        }
    }
}

#[test]
fn a_batch_has_two_seconds() {
    let policies = [("a", &*text("permit", "true"))];
    let ask = |questions: u64, each: Duration| {
        let mut realm = Realm::new(&policies);
        realm.clock.costs(Piece::Entities, each);
        let about: Vec<_> = (1..=questions).map(object).collect();
        let answers = realm.batch(&batch(&about, "execute_all"))?;
        assert!(answers.len() == about.len() && answers.iter().all(Option::is_some));
        Ok(realm.clock.count(Piece::Entities))
    };
    assert_eq!(ask(1, QUESTION), Ok(1));
    assert_eq!(ask(1, QUESTION + TICK), Err(LIMIT));
    assert_eq!(ask(2, BATCH / 2), Ok(2));
    assert_eq!(ask(2, BATCH / 2 + TICK), Err(LIMIT));
    assert_eq!(ask(64, BATCH / 64), Ok(64));
    assert_eq!(ask(64, BATCH / 64 + TICK), Err(LIMIT));

    // It ends early, and the time that it would have taken doesn't count.
    let mut realm = Realm::new(&policies);
    realm.clock.costs(Piece::Entities, S);
    let request = batch(&[object(1), object(2), object(3)], "permit_on_first_permit");
    assert_eq!(realm.batch(&request).unwrap().len(), 1);
}

/// What a manager does after `limit`: it asks half as many, down to one. **Then
/// each question has its answer, or is over 4 s by itself.**
#[test]
fn a_batch_that_is_halved_ends() {
    for (each, calls) in [
        (BATCH / 64, 1),
        (BATCH / 32, 3),
        (BATCH, 127),
        (QUESTION, 127),
    ] {
        let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
        realm.clock.costs(Piece::Entities, each);
        let mut open: Vec<Vec<_>> = vec![(1..=64).map(object).collect()];
        let (mut answered, mut asked) = (0, 0);
        while let Some(about) = open.pop() {
            asked += 1;
            assert!(asked <= 127);
            match realm.batch(&batch(&about, "execute_all")) {
                Ok(answers) => answered += answers.len(),
                Err(why) => {
                    assert_eq!(why, LIMIT);
                    assert!(about.len() > 1);
                    let (a, b) = about.split_at(about.len() / 2);
                    open.extend([a.to_vec(), b.to_vec()]);
                }
            }
        }
        assert_eq!((answered, asked), (64, calls), "{each:?}");
    }
}

/// Pages of a search whose places cost a second each. A page ends after 2 s with
/// what it has, and all pages together are the whole answer.
#[test]
fn a_page_ends_with_what_it_has() {
    let make = |each: Duration| {
        let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
        for n in 3..=20 {
            realm.tree.put(active(person(n), &[]));
        }
        realm.clock.costs(Piece::Entities, each);
        realm
    };
    let all: Vec<_> = (1..=20).map(person).collect();
    // How many a page has: the one that passes 2 s is its last.
    for (each, a_page) in [
        (Duration::ZERO, 20),
        (PAGE / 4, 5),
        (PAGE / 2, 3),
        (PAGE, 2),
        (PAGE + TICK, 1),
        // The second passes the 4 s, and the first is there.
        (QUESTION - TICK, 1),
        (QUESTION, 1),
    ] {
        let mut realm = make(each);
        let mut found = Vec::new();
        let mut request = who();
        for page in 1.. {
            let (some, next) = realm.subjects(&request).unwrap();
            assert!(
                some.len() == a_page || next.is_none(),
                "{each:?}: {}",
                some.len()
            );
            found.extend(some);
            let Some(next) = next else {
                assert!(page <= 20usize.div_ceil(a_page) + 1);
                break;
            };
            request["page"] = serde_json::json!({ "token": next });
        }
        assert_eq!(found, all, "{each:?}");
    }
    // Not even one.
    assert_eq!(make(QUESTION + TICK).subjects(&who()), Err(LIMIT));
    assert_eq!(make(QUESTION + TICK).actions(&what()), Err(LIMIT));
    // Two actions, one a page.
    let mut realm = make(PAGE + TICK);
    let (first, next) = realm.actions(&what()).unwrap();
    let mut request = what();
    request["page"] = serde_json::json!({ "token": next.unwrap() });
    let (second, next) = realm.actions(&request).unwrap();
    assert_eq!((first.len(), second.len()), (1, 1));
    assert!(first < second);
    // The page can't know that nothing else comes, or it can, and says so.
    assert!(next.is_none());
    const { assert!(PAGE_PLACES > 20) };
}

/// In whichever piece of a search the time runs out: a page that is right, and
/// a token that goes on, or none at all.
#[test]
fn a_search_whose_clock_ends() {
    let make = || {
        let mut realm = Realm::new(&[("a", &text("permit", "principal != resource"))]);
        for n in 3..=6 {
            realm.tree.put(active(person(n), &[]));
        }
        realm
    };
    let all: Vec<_> = (1..=6).map(person).collect();
    let mut whole = make();
    assert_eq!(whole.subjects(&who()).unwrap(), (all.clone(), None));
    let pieces = whole.clock.begun.borrow().len();
    let (mut none, mut some) = (0, 0);
    for n in 0..pieces {
        let mut realm = make();
        realm.clock.ends_in.set(Some(n));
        match realm.subjects(&who()) {
            Err(why) => {
                assert_eq!(why, LIMIT);
                none += 1;
            }
            Ok((mut found, next)) => {
                some += 1;
                realm.clock.anew();
                if let Some(next) = next {
                    let mut request = who();
                    request["page"] = serde_json::json!({ "token": next });
                    let (rest, next) = realm.subjects(&request).unwrap();
                    assert_eq!(next, None);
                    found.extend(rest);
                }
                assert_eq!(found, all, "piece {n}");
            }
        }
    }
    assert!(none >= 3 && some >= 10, "{none} {some}");
}

/// **An administrator can always take a slow policy away.** The realm has 48
/// static policies, of which 43 have the first condition that the policy
/// service asks of each. Behind it is an addition that overflows: had Cedar
/// gone on to it, the question would be denied. So it stopped there, and
/// whatever is behind it costs an administrator's question nothing.
#[test]
fn an_administrators_question_costs_the_same() {
    let administrators = group(1);
    let mut realm = Realm::new(&[]);
    for shipped in &SHIPPED {
        realm
            .tree
            .put(shared::realm::shipped(shipped, administrators));
    }
    let with = |realm: &mut Realm| {
        let statics = Statics::whole(&realm.tree).unwrap();
        realm.rules = Rules::new(schemas(), statics);
        realm.clock.anew();
    };
    let mut request = asked("aspis.policy/1/put_policy");
    request["resource"]["type"] = POLICY.into();
    let mut claims = token(2_000);
    claims["scopes"] = serde_json::json!(["aspis.policy/1/@administer"]);
    request["context"]["aspis"]["token"] = claims;
    with(&mut realm);
    let answer = realm.ask(&request).unwrap().unwrap();
    assert_eq!(
        answer.policies,
        [Key::policy(ADMINISTRATORS_CHANGE.name).path()]
    );
    assert_eq!(realm.clock.count(Piece::Static), SHIPPED.len());

    for n in SHIPPED.len()..STATICS {
        let effect = if n % 2 == 0 { "forbid" } else { "permit" };
        let text = format!(
            "{effect} (principal, action, resource) \
             unless {{ principal in aspis::group::\"{administrators}\" && resource is aspis::policy }} \
             when {{ {OVERFLOWS} }};"
        );
        realm.tree.put(policy(&format!("slow-{n}"), &text));
    }
    with(&mut realm);
    assert_eq!(realm.rules.statics().sizes().policies, STATICS);
    assert_eq!(realm.ask(&request).unwrap(), Some(answer));
    // One look at each policy, and no other piece more.
    assert_eq!(realm.clock.count(Piece::Static), STATICS);
    assert_eq!(realm.clock.begun.borrow().len(), STATICS + 2);
    // Anybody else's question goes on to what is behind.
    request["subject"]["id"] = person(2).to_string().into();
    assert!(!realm.permits(&request));
    assert!(realm.clock.count(Piece::Static) < 2 * STATICS);
}
