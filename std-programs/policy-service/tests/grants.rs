// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Grants to persons and groups, passing on, revoking and starting over: what
//! is written, and whom it reaches. `refusals.rs` has what is refused.

mod common;

use aspis_interfaces::aspis::policy::v1::types::{Excess, GrantsLimit, Part, Row, State, WaitsFor};
use aspis_object_id::ObjectId;
use aspis_policy::{
    People, Records,
    grants::{Asked, counting},
    limits,
};
use aspis_policy_service::{
    Service,
    look::nobody,
    outside::{Change, NoTree, Realm},
    passed::{LOOKED_AT, ROWS},
    refusal::Refusal,
};
use aspis_tree::{
    Key, Path, hash,
    record::{Entry, Grant, ObjectHead, check, encode},
};
use aspis_tree_replica::tree::Held;
use common::*;
use std::time::Duration;

const DAY: i64 = 86_400;

/// The grant at a path, in the authorization service's tree.
fn grant_at<'a>(service: &'a Service<Model>, path: &Path) -> Grant<'a> {
    match check(path, &service.outside().there.records[path]) {
        Ok(Entry::Grant(grant)) => grant,
        other => panic!("{other:?}"),
    }
}

fn head_at(service: &Service<Model>, object: ObjectId) -> ObjectHead<'_> {
    let path = head_path(object);
    match check(&path, &service.outside().there.records[&path]) {
        Ok(Entry::Object(head)) => head,
        other => panic!("{other:?}"),
    }
}

/// The grants that reach somebody on an object, as a decision point finds
/// them.
fn reach(service: &mut Service<Model>, who: ObjectId, object: ObjectId) -> Vec<Path> {
    let epoch = service.outside().epoch;
    assert!(service.outside_mut().reach(epoch));
    let tree = &service.outside().seen;
    let mut people = People::new(tree);
    let asked = Asked {
        object: &object,
        who: people.subject(&who, LOOK).unwrap(),
        names: &[LOOK],
        now: service.outside().date.map(|date| date.latest()),
    };
    let grants = counting(tree, &asked, &mut |_, _| Ok(true)).unwrap();
    grants.iter().map(|grant| grant.path).collect()
}

/// A grant to a group reaches who is in it, and in a group in it, for as long
/// as they are.
#[test]
fn a_grant_reaches_a_person_or_all_in_a_group() {
    let mut s = service();
    let to_dave = give(&mut s, &Give::to(person(DAVE)));
    let to_outer = give(&mut s, &Give::to(group(OUTER)));
    assert_eq!(to_dave, At(1, 1, 0, 0).path(&object(1)));
    assert_eq!(to_outer, At(1, 2, 0, 0).path(&object(1)));
    assert_eq!(reach(&mut s, person(DAVE), object(1)), [to_dave]);
    assert_eq!(reach(&mut s, person(CAROL), object(1)), [to_outer]);
    assert_eq!(reach(&mut s, person(ALICE), object(1)), []);

    let grant = grant_at(&s, &to_outer);
    assert_eq!(grant.issuer, nobody().octets(), "nobody in particular");
    assert_eq!(
        (grant.epoch, grant.may_pass_on, grant.highest_child),
        (3, 0, 0)
    );
    let head = head_at(&s, object(1));
    assert_eq!((head.generation, head.highest_grant), (1, 2));

    // Carol leaves, and comes to the group itself.
    s.outside_mut().put(realm::active(person(CAROL), &[]));
    assert_eq!(reach(&mut s, person(CAROL), object(1)), []);
    s.outside_mut()
        .put(realm::active(person(CAROL), &[group(OUTER)]));
    assert_eq!(reach(&mut s, person(CAROL), object(1)), [to_outer]);
}

/// Three levels, each by who holds the one above, and no fourth. What was
/// passed on stays when the one who did it is revoked, and goes with the
/// grant that it came from.
#[test]
fn a_chain_of_three() {
    let mut s = service();
    let first = give(
        &mut s,
        &Give {
            passes: 2,
            ..Give::to(group(OUTER))
        },
    );
    let by_carol = Give {
        passes: 1,
        template: narrower().2,
        ..Give::to(person(DAVE))
    };
    let second = pass(&mut s, person(CAROL), &first, &by_carol);
    let by_dave = Give {
        template: narrower().2,
        ..Give::to(person(ALICE))
    };
    let third = pass(&mut s, person(DAVE), &second, &by_dave);
    assert_eq!(second, At(1, 1, 1, 0).path(&object(1)));
    assert_eq!(third, At(1, 1, 1, 1).path(&object(1)));
    let grant = grant_at(&s, &third);
    assert_eq!(grant.issuer, person(DAVE).octets());
    assert_eq!(s.outside().stored.last().unwrap().actor, person(DAVE));
    assert_eq!(grant_at(&s, &first).highest_child, 1);
    assert_eq!(grant_at(&s, &second).highest_child, 1);
    assert_eq!(head_at(&s, object(1)).highest_grant, 1);

    // The third may never be passed on, so there is no fourth.
    let fourth = Give::to(person(BOB)).pass_on(Some(person(ALICE)), &third);
    let why = refused(&mut s, &fourth);
    assert!(
        matches!(why, Refusal::Exceeds(how) if how.0 == 2),
        "{why:?}"
    );
    // A second one beside the third gets a number of its own, though the
    // first of them was revoked.
    revoke(&[third]).make(&mut s).unwrap();
    let again = pass(&mut s, person(DAVE), &second, &by_dave);
    assert_eq!(again, At(1, 1, 1, 2).path(&object(1)));

    s.outside_mut().revoke_id(person(DAVE));
    assert_eq!(reach(&mut s, person(ALICE), object(1)), [again]);
    // And with the first, all of it.
    revoke(&[first]).make(&mut s).unwrap();
    assert_eq!(reach(&mut s, person(ALICE), object(1)), []);
}

/// Nobody without a principal passes anything on, and that is asked before all
/// else: even with no tree.
#[test]
fn nobody_in_particular_passes_nothing_on() {
    let mut s = service();
    let above = give(
        &mut s,
        &Give {
            passes: 1,
            ..Give::to(person(DAVE))
        },
    );
    let good = Give::to(person(ALICE));
    let nanos = Give {
        expires: Some((TODAY, 1_000_000_000)),
        ..good
    };
    for change in [
        good.pass_on(None, &above),
        good.pass_on(None, &Path::new(3, [0; 32]).unwrap()),
        nanos.pass_on(None, &above),
    ] {
        assert_eq!(refused(&mut s, &change), Refusal::NoPrincipal);
    }
    s.outside_mut().no_tree = Some(NoTree::NotYet);
    let change = Give::to(person(ALICE)).pass_on(None, &above);
    assert_eq!(change.make(&mut s), Err(stop(Refusal::NoPrincipal)));
}

/// Who was revoked or suspended holds nothing any more, though the grant names
/// them.
#[test]
fn who_may_not_ask_passes_nothing_on() {
    let mut s = service();
    let above = give(
        &mut s,
        &Give {
            passes: 1,
            ..Give::to(person(DAVE))
        },
    );
    let other = give(
        &mut s,
        &Give {
            passes: 1,
            ..Give::to(person(CAROL))
        },
    );
    let to = Give::to(person(ALICE));
    s.outside_mut().revoke_id(person(DAVE));
    let kind = aspis_tree::record::PrincipalKind::PERSON;
    let state = aspis_tree::record::PrincipalState::SUSPENDED;
    s.outside_mut()
        .put(realm::principal(person(CAROL), kind, state, &[]));
    for (who, above) in [(DAVE, above), (CAROL, other), (77, above)] {
        let why = refused(&mut s, &to.pass_on(Some(person(who)), &above));
        assert_eq!(why, Refusal::Exceeds(Excess::NOT_YOURS));
    }
}

/// **A template that narrows another says so in its record, and its text has to
/// be so.** Here one text narrows and doesn't say it, and another says it and
/// doesn't, written past every check.
#[test]
fn both_the_record_and_the_text_have_to_narrow() {
    let mut s = service();
    let above = give(
        &mut s,
        &Give {
            passes: 1,
            ..Give::to(person(DAVE))
        },
    );
    let owned = permits(&[LOOK], " when { resource has owner }");
    let silent = template_record("silent", &[LOOK], &owned, None);
    let wide = permits(&[LOOK, SHAKE], "");
    let liar = template_record("liar", &[LOOK, SHAKE], &wide, Some(looker().2));
    let honest = template_record("honest", &[LOOK], &owned, Some(looker().2));
    for (template, may) in [(silent, false), (liar, false), (honest, true)] {
        let of = template.2;
        s.outside_mut().put(two(template));
        let change = Give {
            template: of,
            ..Give::to(person(ALICE))
        }
        .pass_on(Some(person(DAVE)), &above);
        if may {
            made(&mut s, &change);
        } else {
            assert_eq!(refused(&mut s, &change), Refusal::Exceeds(Excess::TEMPLATE));
        }
    }
}

/// What a call can have wrong in itself.
#[test]
fn a_call_that_says_nothing_sensible() {
    let mut s = service();
    let above = give(
        &mut s,
        &Give {
            passes: 1,
            ..Give::to(person(DAVE))
        },
    );
    let good = Give::to(person(ALICE));
    let nanos = Give {
        expires: Some((TODAY + DAY, 1_000_000_000)),
        ..good
    };
    let odd = [
        Give { passes: 3, ..good }.grant(),
        nanos.grant(),
        nanos.pass_on(Some(person(DAVE)), &above),
        // A head's path isn't a grant's.
        good.pass_on(Some(person(DAVE)), &head_path(object(1))),
        revoke(&[]),
        revoke(&[above, above]),
        revoke(&[head_path(object(1))]),
        // No grant was ever there, and its marker would stay for good.
        revoke(&[above, At(1, 2, 0, 0).path(&object(1))]),
        revoke(&[At(1, 1, 1, 0).path(&object(1))]),
        revoke(&[At(2, 1, 0, 0).path(&object(1))]),
    ];
    for change in odd {
        assert_eq!(refused(&mut s, &change), Refusal::BadChange, "{change:?}");
    }
    made(&mut s, &Give { passes: 2, ..good }.grant());
}

/// One inside another is one branch, and what is revoked already is no change.
#[test]
fn a_revocation_takes_all_beneath_it_once() {
    let mut s = service();
    let first = give(
        &mut s,
        &Give {
            passes: 2,
            ..Give::to(person(DAVE))
        },
    );
    let passes = Give {
        passes: 1,
        ..Give::to(person(DAVE))
    };
    let second = pass(&mut s, person(DAVE), &first, &passes);
    let third = pass(&mut s, person(DAVE), &second, &Give::to(person(CAROL)));
    let other = give(
        &mut s,
        &Give {
            object: object(2),
            ..Give::to(person(DAVE))
        },
    );

    revoke(&[third]).make(&mut s).unwrap();
    made(&mut s, &revoke(&[third, second, other, first]));
    let set = s.outside().stored.last().unwrap();
    assert_eq!(set.changes().len(), 2);
    let branches = [&first, &other].map(|path| {
        let prefix = aspis_tree::Prefix::new(path, 8 * 29).unwrap();
        Change::Revoke { prefix }
    });
    assert!(branches.iter().all(|branch| set.changes().contains(branch)));
    let tree = &s.outside().there;
    for path in [first, second, third, other] {
        assert!(matches!(tree.get(&path), Ok(Held::Revoked { .. })));
    }

    // Again: nothing to do, and no epoch.
    let (epoch, sent) = (s.outside().epoch, s.outside().sent.len());
    let paths = [first, third].iter().map(path_type).collect();
    let done = s.revoke(&idl_rt::view::Seq::Owned(paths)).unwrap();
    assert_eq!((done.epoch, done.changed), (epoch, false));
    assert_eq!(s.outside().sent.len(), sent);
}

/// An object's type stays what its first grant said, so what isn't a type's ID
/// is refused at once.
#[test]
fn an_objects_type_is_a_types_id() {
    let mut s = service();
    let good = Give::to(person(DAVE));
    for object_type in [object(1), person(DAVE), interface(1)] {
        let change = Give {
            object_type,
            ..good
        };
        assert_eq!(refused(&mut s, &change.grant()), Refusal::BadChange);
    }
    give(&mut s, &good);
    let head = head_at(&s, object(1));
    assert_eq!(head.object_type, good.object_type.octets());
}

/// All grants on an object end at once, and no later one can be taken for one
/// of them.
#[test]
fn an_object_starts_over() {
    let mut s = service();
    let old: Vec<_> = (0..3)
        .map(|_| give(&mut s, &Give::to(person(DAVE))))
        .collect();
    made(&mut s, &start_over(object(1)));
    let head = head_at(&s, object(1));
    assert_eq!((head.generation, head.highest_grant), (2, 0));
    assert_eq!(reach(&mut s, person(DAVE), object(1)), []);
    for path in old {
        assert!(matches!(
            s.outside().there.get(&path),
            Ok(Held::Revoked { .. })
        ));
        let change = Give::to(person(ALICE)).pass_on(Some(person(DAVE)), &path);
        let (part, state) = (Part::ABOVE, State::REVOKED);
        assert_eq!(refused(&mut s, &change), Refusal::Unusable { part, state });
    }
    let new = give(&mut s, &Give::to(person(DAVE)));
    assert_eq!(new, At(2, 1, 0, 0).path(&object(1)));
    assert_eq!(reach(&mut s, person(DAVE), object(1)), [new]);
}

/// A grant of an older generation that nobody revoked isn't passed on either.
#[test]
fn an_older_generation_is_over() {
    let mut s = service();
    let old = give(
        &mut s,
        &Give {
            passes: 1,
            ..Give::to(person(DAVE))
        },
    );
    s.outside_mut().put(realm::head(object(1), 2));
    let change = Give::to(person(ALICE)).pass_on(Some(person(DAVE)), &old);
    let (part, state) = (Part::ABOVE, State::NOT_ACTIVE);
    assert_eq!(refused(&mut s, &change), Refusal::Unusable { part, state });
}

/// The last number of a level and the last generation are given, and nothing
/// after them.
#[test]
fn numbers_run_out() {
    let with = |s: &mut Service<Model>, generation, highest_grant| {
        let (path, record) = realm::head(object(1), generation);
        let Ok(Entry::Object(head)) = check(&path, &record) else {
            panic!()
        };
        let head = ObjectHead {
            highest_grant,
            ..head
        };
        let record = encode(&Entry::Object(head)).unwrap();
        s.outside_mut().put((path, record));
    };
    let to = Give::to(person(DAVE));
    let mut s = service();
    give(&mut s, &to);
    with(&mut s, 1, 0xff_ffff);
    assert_eq!(refused(&mut s, &to.grant()), Refusal::UsedUp);
    with(&mut s, 1, 0xff_fffe);
    let last = give(&mut s, &to);
    assert_eq!(last, At(1, 0xff_ffff, 0, 0).path(&object(1)));
    assert_eq!(refused(&mut s, &to.grant()), Refusal::UsedUp);

    with(&mut s, 255, 0);
    assert_eq!(refused(&mut s, &start_over(object(1))), Refusal::UsedUp);
    with(&mut s, 254, 0);
    made(&mut s, &start_over(object(1)));
    assert_eq!(head_at(&s, object(1)).generation, 255);

    // The numbers beneath one grant.
    let mut s = service();
    let above = give(&mut s, &Give { passes: 1, ..to });
    let children = |s: &mut Service<Model>, highest_child| {
        let grant = Grant {
            highest_child,
            ..grant_at(s, &above)
        };
        let record = encode(&Entry::Grant(grant)).unwrap();
        s.outside_mut().put((above, record));
    };
    children(&mut s, u16::MAX);
    let change = to.pass_on(Some(person(DAVE)), &above);
    assert_eq!(refused(&mut s, &change), Refusal::UsedUp);
    children(&mut s, u16::MAX - 1);
    let last = pass(&mut s, person(DAVE), &above, &to);
    assert_eq!(last, At(1, 1, u16::MAX, 0).path(&object(1)));
}

/// **The service counts to the same limits as the readers of the tree.** So
/// what it lets in, a decision point takes: at each limit exactly.
#[test]
fn at_the_limit_a_decision_point_still_takes_the_object() {
    let mut s = service();
    // Straight into the tree: 12 grants with 64 beneath each.
    let model = s.outside_mut();
    model.there.put(realm::head(object(1), 1));
    let mut all = 0;
    for first in 1..=12 {
        for beneath in 0..=64_u16 {
            let at = match beneath {
                0 => At(1, first, 0, 0),
                n if n <= 32 => At(1, first, n, 0),
                n => At(1, first, 1, n - 32),
            };
            let grantee = person(if beneath == 0 { DAVE } else { CAROL });
            let passes = 2 - u8::from(at.2 != 0) - u8::from(at.3 != 0);
            let (template, expires) = (looker().2, None);
            let object = object(1);
            model.there.put(
                realm::GrantAt {
                    object,
                    at,
                    grantee,
                    template,
                    passes,
                    expires,
                }
                .record(),
            );
            all += 1;
        }
    }
    let highest = |s: &mut Service<Model>, highest_grant| {
        let head = ObjectHead {
            highest_grant,
            ..head_at(s, object(1))
        };
        let record = encode(&Entry::Object(head)).unwrap();
        s.outside_mut().put((head_path(object(1)), record));
    };
    highest(&mut s, 12);
    let passed_on = 12 * 64;
    assert_eq!(passed_on, limits::PASSED_ON);
    for _ in all..limits::OBJECT_GRANTS {
        give(&mut s, &Give::to(person(DAVE)));
    }
    assert_eq!(
        refused(&mut s, &Give::to(person(DAVE)).grant()),
        Refusal::TooManyGrants(GrantsLimit::OBJECT)
    );
    assert_eq!(reach(&mut s, person(CAROL), object(1)).len(), passed_on);
}

/// Everything that one principal issued, page by page, with what was revoked
/// left out, and after that principal is revoked too.
#[test]
fn the_pages_of_what_somebody_passed_on() {
    let mut s = service();
    let mut wanted = Vec::new();
    for n in 1..=3 {
        let to = |who| Give {
            object: object(n),
            ..Give::to(who)
        };
        let above = give(
            &mut s,
            &Give {
                passes: 1,
                ..to(person(DAVE))
            },
        );
        for m in 0..50 {
            let expires = (m % 2 == 0).then_some((TODAY + DAY, 7));
            let path = pass(
                &mut s,
                person(DAVE),
                &above,
                &Give {
                    expires,
                    ..to(person(CAROL))
                },
            );
            if m % 10 == 9 {
                revoke(&[path]).make(&mut s).unwrap();
            } else {
                wanted.push(path);
            }
        }
    }
    wanted.sort();
    assert!(wanted.len() > 2 * ROWS);
    s.outside_mut().revoke_id(person(DAVE));
    let newest = s.outside().epoch;
    s.outside_mut().reach(newest);

    let read = |s: &mut Service<Model>, who: ObjectId| {
        let (mut all, mut after, mut pages) = (Vec::<Row<'_>>::new(), None, 0);
        loop {
            let page = s.passed_on(&who, after).unwrap();
            assert_eq!(page.epoch, s.outside().epoch);
            assert!(page.rows.len() <= ROWS && pages < 10);
            all.extend(page.rows);
            pages += 1;
            after = page.next;
            if after.is_none() {
                return (all, pages);
            }
        }
    };
    let (rows, pages) = read(&mut s, person(DAVE));
    assert_eq!(pages, 3);
    let paths: Vec<Vec<u8>> = rows.iter().map(|row| row.grant.iter().collect()).collect();
    assert!(paths.iter().eq(wanted.iter().map(|path| path.as_octets())));
    let by_path = |path: &Path| rows.iter().find(|r| r.grant.iter().eq(path.octets()));
    for path in &wanted {
        let (row, grant) = (by_path(path).unwrap(), grant_at(&s, path));
        assert_eq!((row.object, row.grantee), (grant.object, grant.grantee));
        assert_eq!(
            (row.epoch, row.may_pass_on),
            (grant.epoch, grant.may_pass_on)
        );
        assert!(row.template.iter().eq(grant.template.iter()));
        let end = row.expires.as_ref().map(|end| (end.seconds, end.nanos));
        assert_eq!(end, grant.expires.as_ref().map(|e| (e.seconds, e.nanos)));
    }
    // What nobody in particular granted, by the interface's own ID.
    assert_eq!(read(&mut s, nobody()).0.len(), 3);
    assert_eq!(read(&mut s, person(ALICE)).0.len(), 0);
    // It goes on in tree 1 alone.
    let odd = Key::Principal(person(DAVE)).path();
    let page = s.passed_on(&person(DAVE), Some(odd));
    assert_eq!(page, Err(stop(Refusal::BadChange)));
}

/// A page looks at so many places and no more, and says where to go on though
/// it found nothing.
#[test]
fn a_page_takes_no_longer_than_it_may() {
    let mut s = service();
    let model = s.outside_mut();
    for n in 0..LOOKED_AT as u64 + 10 {
        model.there.put(realm::head(object(n), 1));
    }
    model.seen.clone_from(&model.there);
    let first = s.passed_on(&person(DAVE), None).unwrap();
    assert!(first.rows.is_empty() && first.next.is_some());
    let last = s.passed_on(&person(DAVE), first.next).unwrap();
    assert!(last.rows.is_empty() && last.next.is_none());
}

/// A grant that names a template goes before the template does.
#[test]
fn a_template_in_use_stays() {
    let mut s = service();
    let path = give(&mut s, &Give::to(person(DAVE)));
    let of = looker().2;
    assert_eq!(
        refused(&mut s, &remove_template(&of)),
        Refusal::InUse { grant: path }
    );
    revoke(&[path]).make(&mut s).unwrap();
    made(&mut s, &remove_template(&of));
    let (part, state) = (Part::TEMPLATE, State::MISSING);
    assert_eq!(
        refused(&mut s, &remove_template(&of)),
        Refusal::Unusable { part, state }
    );
}

/// The same template is the same record, so writing it again is no change.
#[test]
fn a_template_is_written_once() {
    let mut s = service();
    let Do::Change(aspis_interfaces::aspis::policy::v1::types::Change::PutTemplate(new)) =
        put_template("looker", &[LOOK], &permits(&[LOOK], ""), None)
    else {
        panic!()
    };
    let done = s.put_template(&new).unwrap();
    assert_eq!(
        (done.epoch, done.changed, done.answer),
        (1, false, looker().2)
    );
    assert!(s.outside().sent.is_empty());

    let new = aspis_interfaces::aspis::policy::v1::types::NewTemplate {
        name: "again".into(),
        ..new
    };
    let done = s.put_template(&new).unwrap();
    assert_eq!((done.epoch, done.changed), (2, true));
    let path = Key::template(&done.answer).path();
    assert_eq!(hash::record(&s.outside().there.records[&path]), done.answer);
}

/// Without a tree that may be decided on, nothing is, and the caller hears
/// when to come again.
#[test]
fn no_tree_no_answer() {
    let mut s = service();
    let change = Give::to(person(DAVE)).grant();
    s.outside_mut().no_tree = Some(NoTree::NotYet);
    let stop = change.make(&mut s).unwrap_err();
    assert_eq!(stop.why, Refusal::NotNow(WaitsFor::START));
    assert!(stop.retry_after.is_some());
    let retry_after = Duration::from_secs(7);
    s.outside_mut().no_tree = Some(NoTree::TooOld { retry_after });
    let stop = change.make(&mut s).unwrap_err();
    assert_eq!(
        (stop.why, stop.retry_after),
        (Refusal::TreeTooStale, Some(retry_after))
    );
    assert!(s.passed_on(&person(DAVE), None).is_err());
    assert!(s.outside().sent.is_empty());
    s.outside_mut().no_tree = None;
    made(&mut s, &change);
}
