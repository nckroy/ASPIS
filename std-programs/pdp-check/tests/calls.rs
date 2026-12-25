// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Batches with their three semantics, and the two searches with their pages.

mod common;

use aspis_pdp::{
    Piece, Rules,
    cost::{PAGE_PLACES, SEARCHED},
};
use aspis_policy::principals::ENROLL;
use aspis_tree::record::{PrincipalKind, PrincipalState};
use common::{shared::realm::node, *};
use serde_json::{Value, json};

/// A realm in which Ann may look at the items with these numbers.
fn may_look_at(items: &[u64]) -> Realm {
    let mut realm = Realm::new(&[]);
    let reader = realm.reader();
    for n in items {
        let at = Place(1, 1, 0, 0);
        realm.grant_on(object(*n), at, person(1), reader, 0, None);
    }
    realm
}

/// Every batch of up to four questions, with each of the three semantics, is
/// each question alone. The answer that ends one early is its last.
#[test]
fn a_batch_is_its_questions() {
    let mut realm = may_look_at(&[1]);
    for len in 1..=4 {
        for bits in 0..1 << len {
            // Item 1 is permitted, and item 2 isn't.
            let about: Vec<_> = (0..len).map(|n| object(2 - (bits >> n & 1))).collect();
            let alone: Vec<_> = about
                .iter()
                .map(|id| {
                    let mut request = asked(LOOK);
                    request["resource"]["id"] = id.to_string().into();
                    realm.ask(&request).unwrap()
                })
                .collect();
            for (semantic, ends) in [
                ("execute_all", None),
                ("deny_on_first_deny", Some(false)),
                ("permit_on_first_permit", Some(true)),
            ] {
                let got = realm.batch(&batch(&about, semantic)).unwrap();
                let last = alone.iter().position(|a| Some(a.is_some()) == ends);
                let want = last.map_or(&alone[..], |n| &alone[..=n]);
                assert_eq!(got, want, "{about:?} {semantic}");
            }
        }
    }
    // Without `options` every question is answered.
    let mut request = batch(&[object(2), object(1)], "execute_all");
    request.as_object_mut().unwrap().remove("options");
    assert_eq!(realm.batch(&request).unwrap().len(), 2);
}

fn next(request: &Value, token: Option<String>) -> Value {
    let mut request = request.clone();
    request["page"] = json!({ "token": token.unwrap() });
    request
}

/// Everybody who is found, a page at a time, and how many pages there were.
fn everybody(realm: &mut Realm, request: &Value) -> (Vec<aspis_object_id::ObjectId>, usize) {
    let mut all = Vec::new();
    let mut page = request.clone();
    for pages in 1..100 {
        let (found, token) = realm.subjects(&page).unwrap();
        assert!(found.len() <= PAGE_PLACES);
        all.extend(found);
        if token.is_none() {
            return (all, pages);
        }
        page = next(request, token);
    }
    panic!("it never ends");
}

#[test]
fn who_may_do_something() {
    let mut realm = Realm::new(&[]);
    let reader = realm.reader();
    realm.grant(Place(1, 1, 0, 0), group(2), reader);
    // Ann is in it. Of 200 others every third is, and every fifth isn't active.
    let mut want = vec![person(1)];
    for n in 10..210 {
        let state = if n % 5 == 0 {
            PrincipalState::SUSPENDED
        } else {
            PrincipalState::ACTIVE
        };
        let groups = if n % 3 == 0 { &[group(1)][..] } else { &[] };
        realm
            .tree
            .put(principal(person(n), PrincipalKind::PERSON, state, groups));
        if n % 3 == 0 && n % 5 != 0 {
            want.push(person(n));
        }
    }
    want.sort();
    // 162 are active: Ann, Bob and 160 others.
    assert_eq!(everybody(&mut realm, &who()), (want.clone(), 3));
    // Each was asked about by itself, and the answers are the same.
    for n in 0..210 {
        let mut request = asked(LOOK);
        request["subject"]["id"] = person(n).to_string().into();
        assert_eq!(realm.permits(&request), want.contains(&person(n)), "{n}");
    }
    // Nobody may do another thing.
    let mut request = who();
    request["action"]["name"] = SHAKE.into();
    assert_eq!(everybody(&mut realm, &request).0, []);

    // Exactly one page, and one more.
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    for n in 3..=64 {
        realm.tree.put(active(person(n), &[]));
    }
    assert_eq!(everybody(&mut realm, &who()).0.len(), PAGE_PLACES);
    assert_eq!(everybody(&mut realm, &who()).1, 1);
    realm.tree.put(active(person(65), &[]));
    let (all, pages) = everybody(&mut realm, &who());
    assert_eq!((all.len(), pages), (65, 2));
}

/// Groups are records of the same kind of key. Many of them before the first
/// principal end nothing.
#[test]
fn a_search_goes_past_groups() {
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    // In order of their paths persons come before groups here, so the groups
    // are the tail. All pieces are walked, and none is walked twice.
    for n in 10..10 + 3 * SEARCHED as u64 {
        realm.tree.put(group_record(group(n), &[]));
    }
    assert_eq!(
        everybody(&mut realm, &who()),
        (vec![person(1), person(2)], 1)
    );
    assert_eq!(realm.clock.count(Piece::Search), 4);
}

/// Whoever may be enrolled isn't active yet.
#[test]
fn a_search_asks_who_may_ask() {
    let state = PrincipalState::ADMITTED;
    let put = |realm: &mut Realm| {
        let admitted = principal(node(7), PrincipalKind::NODE, state, &[]);
        realm.tree.put(admitted);
    };
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    put(&mut realm);
    let found = everybody(&mut realm, &who()).0;
    assert!(!found.contains(&node(7)));
    // The fragment of `aspis.ca` has the method, and no type of object that it
    // applies to: C36's program brings that. So nobody is found, and no
    // question is wrong.
    let mut request = who();
    request["action"]["name"] = ENROLL.into();
    assert_eq!(realm.subjects(&request), Ok((vec![], None)));
}

/// Somebody about whom there is no answer isn't among those who may, and
/// doesn't end the search for the others.
#[test]
fn one_over_a_bound_ends_no_search() {
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    let groups: Vec<_> = (0..9).map(|n| group(100 + n)).collect();
    for (n, id) in groups.iter().enumerate() {
        realm.tree.put(group_record(
            *id,
            groups.get(n + 1..n + 2).unwrap_or_default(),
        ));
    }
    // Nine levels.
    realm.tree.put(active(person(1), &groups[..1]));
    assert_eq!(realm.ask(&asked(LOOK)), Err(LIMIT));
    assert_eq!(everybody(&mut realm, &who()).0, [person(2)]);
}

/// **Whoever was removed is found by no search and answered in no batch,** not
/// even about what they own, while the others keep that (ADR 0085, rule 13).
#[test]
fn a_removed_owner_in_batches_and_searches() {
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    let reader = realm.reader();
    realm.grant(Place(1, 1, 0, 0), person(2), reader);
    let who = owned_by(person(2), who());
    let mut his = owned_by(person(2), what());
    his["subject"]["id"] = person(2).to_string().into();
    let hers = owned_by(person(2), what());
    // Items of the one who is removed, of nobody, of Ann, and of somebody who
    // never was.
    let owners = [Some(person(2)), None, Some(person(1)), Some(person(99))];
    let mut all = batch(&owners.map(|_| object(1)), "execute_all");
    for (n, owner) in owners.iter().enumerate() {
        if let Some(owner) = owner {
            let one = owned_by(*owner, asked(LOOK));
            all["evaluations"][n]["resource"] = one["resource"].clone();
        }
    }
    let mut his_batch = all.clone();
    his_batch["subject"]["id"] = person(2).to_string().into();
    let answers = |realm: &mut Realm, request: &Value| -> Vec<bool> {
        let answers = realm.batch(request).unwrap();
        answers.iter().map(Option::is_some).collect()
    };

    assert_eq!(everybody(&mut realm, &who).0, [person(1), person(2)]);
    let every = realm.actions(&hers).unwrap().0;
    assert!(every.len() > 1);
    assert_eq!(realm.actions(&his).unwrap().0, every);
    let to_all = [true, true, true, false];
    assert_eq!(answers(&mut realm, &all), to_all);
    assert_eq!(answers(&mut realm, &his_batch), to_all);

    realm.tree.revoke_id(&person(2));
    assert_eq!(everybody(&mut realm, &who).0, [person(1)]);
    assert_eq!(realm.actions(&hers).unwrap().0, every);
    assert_eq!(realm.actions(&his).unwrap().0, [""; 0]);
    assert_eq!(answers(&mut realm, &all), to_all);
    assert_eq!(answers(&mut realm, &his_batch), [false; 4]);
}

/// **Whoever is suspended is found by no search and answered in no batch,**
/// while the others keep all that they had, also on what the suspended one
/// owns. Once active again, that one has everything back.
#[test]
fn a_suspended_owner_in_batches_and_searches() {
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    let reader = realm.reader();
    realm.grant(Place(1, 1, 0, 0), person(2), reader);
    let bob = |state| principal(person(2), PrincipalKind::PERSON, state, &[]);
    let by = |who, mut request: Value| {
        request["subject"]["id"] = person(who).to_string().into();
        request
    };
    // Items of the one who is suspended, of nobody, of Ann, and of somebody
    // who isn't in use yet.
    let admitted = principal(
        person(3),
        PrincipalKind::PERSON,
        PrincipalState::ADMITTED,
        &[],
    );
    realm.tree.put(admitted);
    let owners = [Some(2), None, Some(1), Some(3)];
    let mut all = batch(&owners.map(|_| object(1)), "execute_all");
    for (n, owner) in owners.iter().enumerate() {
        if let Some(owner) = owner {
            let one = owned_by(person(*owner), asked(LOOK));
            all["evaluations"][n]["resource"] = one["resource"].clone();
        }
    }
    // Who may look, and what each may do, at what he owns and at what Ann does.
    let of = [person(2), person(1)];
    let every = realm.actions(&owned_by(person(1), what())).unwrap().0;
    assert!(every.len() > 1);
    let to_all = [true, true, true, false];
    for (state, is_in) in [
        (PrincipalState::ACTIVE, true),
        (PrincipalState::SUSPENDED, false),
        (PrincipalState::ACTIVE, true),
    ] {
        realm.tree.put(bob(state));
        let (found, his, may) = match is_in {
            true => (vec![person(1), person(2)], every.clone(), to_all),
            false => (vec![person(1)], vec![], [false; 4]),
        };
        for owner in of {
            assert_eq!(everybody(&mut realm, &owned_by(owner, who())).0, found);
            let what = owned_by(owner, what());
            assert_eq!(realm.actions(&what).unwrap().0, every);
            assert_eq!(realm.actions(&by(2, what)).unwrap().0, his);
        }
        for (request, want) in [(all.clone(), to_all), (by(2, all.clone()), may)] {
            let answers = realm.batch(&request).unwrap();
            assert!(answers.iter().map(Option::is_some).eq(want), "{request}");
        }
    }
}

#[test]
fn what_somebody_may_do() {
    let mut realm = Realm::new(&[]);
    let all = |realm: &mut Realm| realm.actions(&what()).unwrap();
    assert_eq!(all(&mut realm), (vec![], None));
    let reader = realm.reader();
    realm.grant(Place(1, 1, 0, 0), person(1), reader);
    assert_eq!(all(&mut realm), (vec![LOOK.to_string()], None));
    let shake = realm.template(&[SHAKE], "resource == ?resource", "true", None);
    realm.grant(Place(1, 2, 0, 0), person(1), shake);
    let (found, next) = all(&mut realm);
    assert_eq!(next, None);
    assert!(found.contains(&SHAKE.to_string()) && found.is_sorted());
    // Each that the schema lets the type have, and each like a question.
    let kind = realm.rules.schemas().object_type(ITEM).unwrap();
    let names: Vec<_> = kind.actions.iter().map(ToString::to_string).collect();
    for name in names {
        assert_eq!(realm.permits(&asked(&name)), found.contains(&name));
    }
}

/// A token is good for its own request, and for no other.
#[test]
fn whose_token_it_is() {
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    for n in 3..100 {
        realm.tree.put(active(person(n), &[]));
    }
    let (_, token) = realm.subjects(&who()).unwrap();
    let good = next(&who(), token.clone());
    assert_eq!(realm.subjects(&good).unwrap().0.len(), 99 - PAGE_PLACES);
    // Its members in another place are the same request.
    let page = json!({ "token": token.clone().unwrap() });
    let text = who().to_string();
    let first = format!("{{\"page\":{page},{}", &text[1..]);
    assert!(realm.call(Rules::search_subject, &first).is_ok());

    let mut other = good.clone();
    other["action"]["name"] = SHAKE.into();
    assert_eq!(realm.subjects(&other), Err(SHAPE));
    let mut other = good.clone();
    other["context"]["aspis"]["token"] = common::token(9_000);
    assert_eq!(realm.subjects(&other), Err(SHAPE));
    assert_eq!(realm.actions(&next(&what(), token.clone())), Err(SHAPE));

    let token = token.unwrap();
    let (tag, place) = token.split_at(64);
    assert_eq!(place.len(), 66);
    for wrong in [
        String::from("x"),
        tag.into(),
        token[..token.len() - 1].into(),
        format!("{token}0"),
        // A place in another tree.
        format!("{tag}03{}", &place[2..]),
        format!("{tag}ff{}", &place[2..]),
        format!("{}{place}", tag.to_uppercase().replace('0', "1")),
    ] {
        let made_up = next(&who(), Some(wrong.clone()));
        assert_eq!(realm.subjects(&made_up), Err(SHAPE), "{wrong}");
    }
    // One that somebody made up begins elsewhere, and that is all.
    let elsewhere = format!("{tag}02{}", "f".repeat(64));
    let made_up = next(&who(), Some(elsewhere));
    assert_eq!(realm.subjects(&made_up), Ok((vec![], None)));
}

/// A search about another manager's type finds nothing, and one about a type
/// or an action that isn't there is a mistake.
#[test]
fn what_a_search_may_be_about() {
    let mut realm = Realm::new(&[("a", &text("permit", "true"))]);
    let with = |mut request: Value, kind: &str| {
        request["resource"]["type"] = kind.into();
        request
    };
    assert_eq!(
        realm.subjects(&with(who(), "aspis.directory")),
        Ok((vec![], None))
    );
    assert_eq!(
        realm.actions(&with(what(), "aspis.directory")),
        Ok((vec![], None))
    );
    assert_eq!(
        realm.subjects(&with(who(), "org.example.nothing")),
        Err(SHAPE)
    );
    assert_eq!(
        realm.actions(&with(what(), "org.example.nothing")),
        Err(SHAPE)
    );
    let mut request = who();
    request["action"]["name"] = "org.example.shelf/1/lick".into();
    assert_eq!(realm.subjects(&request), Err(SHAPE));
    // Also where there is nobody to ask about.
    realm.tree.records.clear();
    assert_eq!(realm.subjects(&request), Err(SHAPE));
    assert_eq!(realm.subjects(&who()), Ok((vec![], None)));
}
