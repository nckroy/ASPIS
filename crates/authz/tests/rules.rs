// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the service refuses (ADR 0091, rule 4, Proposed; ADR 0084, rules 4
//! to 7, 9 and 10). **Each set breaks one rule alone:** beside it is the same
//! set without that fault, which is taken.

mod common;

use aspis_authz::{
    Caller, SetError,
    error::{WaitsFor, Why},
    world::SECOND,
};
use aspis_interfaces::aspis::authz::v1::types::Role;
use aspis_object_id::{Class, ObjectId};
use aspis_tree::{Key, Path, record::PrincipalKind};
use common::{model::*, papers::*, records::*, sim::Cheap};

/// The epoch in which [`shop`]'s grants were made. A test's own set makes the
/// next.
const MADE: u64 = 2;
const NEXT: u64 = 3;

fn photos() -> ObjectId {
    object(1)
}

fn head() -> Head {
    Head::new(photos(), 1, 2)
}

fn first() -> GrantAt {
    GrantAt {
        children: 1,
        ..GrantAt::new(photos(), Place(1, 1, 0, 0), MADE, 2)
    }
}

fn second() -> GrantAt {
    GrantAt {
        children: 1,
        ..GrantAt::new(photos(), Place(1, 1, 1, 0), MADE, 1)
    }
}

fn third() -> GrantAt {
    GrantAt::new(photos(), Place(1, 1, 1, 1), MADE, 0)
}

fn other() -> GrantAt {
    GrantAt::new(photos(), Place(1, 2, 0, 0), MADE, 1)
}

/// A realm with an object that has four grants, three of them in a chain.
fn shop() -> Life<Cheap> {
    let mut life = Life::founded(1, cheap(TREE));
    let set = Asks::new([
        head().put(None),
        first().put(None),
        second().put(None),
        third().put(None),
        other().put(None),
    ]);
    life.make(&ALL, &set.next(MADE));
    life
}

/// A new grant of the first level, the third.
fn third_first() -> GrantAt {
    GrantAt::new(photos(), Place(1, 3, 0, 0), NEXT, 0)
}

fn raised(to: u32) -> Ask {
    Head::new(photos(), 1, to).put(Some(&head()))
}

fn refused(life: &mut Life<Cheap>, set: &Asks, want: SetError) {
    life.machine.sim().now += 30 * SECOND;
    assert_eq!(life.send(&ALL, set), Err(want), "{set:?}");
    life.check();
}

/// The first set is refused for this reason, at this path, and the second is
/// taken.
#[track_caller]
fn only(bad: Asks, why: Why, at: Path, good: Asks) {
    let mut life = shop();
    let index = bad.changes.iter().position(|c| match c {
        Ask::Put { path, .. } | Ask::Delete { path, .. } => *path == at.octets(),
        Ask::Revoke(prefix) => at.octets().starts_with(prefix),
    });
    let index = Some(index.unwrap() as u16);
    refused(&mut life, &bad.next(NEXT), SetError::Invalid { why, index });
    life.make(&ALL, &good.next(NEXT));
    life.check();
}

fn set(changes: impl IntoIterator<Item = Ask>) -> Asks {
    Asks::new(changes)
}

// ---- Heads ---------------------------------------------------------------

#[test]
fn a_head_is_never_deleted() {
    let gone = Ask::delete(head().path(), &head().octets());
    let revoked = Ask::Revoke(generation(&photos(), 1));
    only(
        set([gone]),
        Why::HEAD_DELETED,
        head().path(),
        set([revoked]),
    );
}

#[test]
fn an_objects_id_and_type_never_change() {
    let mut twin = photos().octets();
    twin[31] ^= 1;
    let twin = Head {
        object: ObjectId::from_octets(twin),
        ..head()
    };
    let retyped = Head {
        object_type: id(0x40_0001, Class::TYPE),
        ..head()
    };
    let good = || set([head().put(Some(&head()))]);
    for bad in [twin, retyped] {
        let bad = set([bad.put(Some(&head()))]);
        only(bad, Why::FIXED, head().path(), good());
    }
}

#[test]
fn a_new_head_starts_at_generation_1() {
    let at = |generation| Head::new(object(2), generation, 0);
    only(
        set([at(2).put(None)]),
        Why::GENERATION,
        at(1).path(),
        set([at(1).put(None)]),
    );
}

#[test]
fn a_generation_goes_up_by_one_once_the_old_one_is_revoked() {
    let to = |generation| Head::new(photos(), generation, 0).put(Some(&head()));
    let mark = || Ask::Revoke(generation(&photos(), 1));
    let path = head().path();
    // Not without a marker, nor for a part of it, nor by two.
    let part = Ask::Revoke(first().place.branch(&photos()));
    only(set([to(2)]), Why::GENERATION, path, set([to(2), mark()]));
    only(
        set([to(2), part]),
        Why::GENERATION,
        path,
        set([to(2), mark()]),
    );
    only(
        set([to(3), mark()]),
        Why::GENERATION,
        path,
        set([to(2), mark()]),
    );
    // Never down, and a marker from before will do.
    let mut life = shop();
    life.make(&ALL, &set([mark()]));
    life.make(&ALL, &set([to(2)]));
    let new = Head::new(photos(), 2, 0);
    let index = Some(0);
    let down = set([head().put(Some(&new))]);
    let why = Why::GENERATION;
    refused(&mut life, &down, SetError::Invalid { why, index });
}

#[test]
fn the_highest_grant_never_goes_down_within_a_generation() {
    only(
        set([raised(1)]),
        Why::INDEX,
        head().path(),
        set([raised(2)]),
    );
}

#[test]
fn a_new_generation_counts_from_0() {
    let mark = || Ask::Revoke(generation(&photos(), 1));
    let to = |highest| Head::new(photos(), 2, highest).put(Some(&head()));
    let new = |n| GrantAt::new(photos(), Place(2, n, 0, 0), NEXT, 0).put(None);
    only(
        set([mark(), to(3), new(3)]),
        Why::INDEX,
        head().path(),
        set([mark(), to(1), new(1)]),
    );
}

// ---- New grants ----------------------------------------------------------

#[test]
fn no_index_is_skipped() {
    let fourth = GrantAt {
        place: Place(1, 4, 0, 0),
        ..third_first()
    };
    only(
        set([raised(4), fourth.put(None)]),
        Why::INDEX,
        head().path(),
        set([raised(4), third_first().put(None), fourth.put(None)]),
    );
    // Nor is one counted that isn't there.
    only(
        set([raised(4), third_first().put(None)]),
        Why::INDEX,
        head().path(),
        set([raised(3), third_first().put(None)]),
    );
}

#[test]
fn no_index_is_used_twice() {
    let mut life = shop();
    life.make(&ALL, &set([Ask::delete(other().path(), &other().octets())]));
    // Its place is free, but its number was used.
    let again = GrantAt {
        epoch: 4,
        ..other()
    };
    let bad = set([head().put(Some(&head())), again.put(None)]).next(4);
    let (why, index) = (Why::INDEX, Some(1));
    refused(&mut life, &bad, SetError::Invalid { why, index });
}

#[test]
fn the_head_is_raised_in_the_same_set() {
    only(
        set([third_first().put(None)]),
        Why::INDEX,
        third_first().path(),
        set([raised(3), third_first().put(None)]),
    );
}

#[test]
fn the_grant_above_counts_its_children() {
    let new = |n| GrantAt::new(photos(), Place(1, 1, n, 0), NEXT, 0);
    let above = |children| {
        GrantAt {
            children,
            ..first()
        }
        .put(Some(&first()))
    };
    let good = || set([above(2), new(2).put(None)]);
    // Not raised, a gap, and one that isn't there.
    only(set([new(2).put(None)]), Why::INDEX, new(2).path(), good());
    only(
        set([above(3), new(3).put(None)]),
        Why::INDEX,
        first().path(),
        good(),
    );
    only(
        set([above(3), new(2).put(None)]),
        Why::INDEX,
        first().path(),
        good(),
    );
    // The same at the third level.
    let new = GrantAt::new(photos(), Place(1, 1, 1, 2), NEXT, 0);
    let above = GrantAt {
        children: 2,
        ..second()
    };
    only(
        set([new.put(None)]),
        Why::INDEX,
        new.path(),
        set([above.put(Some(&second())), new.put(None)]),
    );
}

#[test]
fn a_grant_needs_its_objects_head() {
    let grant = GrantAt::new(object(2), Place(1, 1, 0, 0), NEXT, 0);
    let head = Head::new(object(2), 1, 1);
    only(
        set([grant.put(None)]),
        Why::HEAD,
        grant.path(),
        set([head.put(None), grant.put(None)]),
    );
}

#[test]
fn a_grant_is_for_the_whole_id_of_the_heads_object() {
    // An ID whose first 24 octets are the same has the same place.
    let mut twin = photos().octets();
    twin[31] ^= 1;
    let twin = GrantAt {
        object: ObjectId::from_octets(twin),
        ..third_first()
    };
    assert_eq!(twin.path(), third_first().path());
    only(
        set([raised(3), twin.put(None)]),
        Why::HEAD,
        twin.path(),
        set([raised(3), third_first().put(None)]),
    );
}

#[test]
fn a_grant_is_of_the_heads_generation() {
    let grant = GrantAt {
        place: Place(2, 3, 0, 0),
        ..third_first()
    };
    // The head counts neither, so its own rule would find it too: this one
    // leaves the head as it is.
    only(
        set([grant.put(None)]),
        Why::GENERATION,
        grant.path(),
        set([raised(3), third_first().put(None)]),
    );
}

#[test]
fn every_grant_above_is_live() {
    let new = GrantAt::new(photos(), Place(1, 3, 1, 0), NEXT, 0);
    let above = GrantAt {
        children: 1,
        ..GrantAt::new(photos(), Place(1, 3, 0, 0), NEXT, 1)
    };
    only(
        set([new.put(None)]),
        Why::ABOVE,
        new.path(),
        set([raised(3), above.put(None), new.put(None)]),
    );
}

#[test]
fn the_grant_above_may_be_passed_on_further() {
    let new = |passes| GrantAt::new(photos(), Place(1, 2, 1, 0), NEXT, passes);
    let above = GrantAt {
        children: 1,
        ..other()
    };
    let above = || above.put(Some(&other()));
    only(
        set([above(), new(1).put(None)]),
        Why::ABOVE,
        new(1).path(),
        set([above(), new(0).put(None)]),
    );
    // Nor if the same set takes that away.
    let less = GrantAt {
        children: 1,
        passes: 0,
        ..other()
    };
    only(
        set([less.put(Some(&other())), new(0).put(None)]),
        Why::ABOVE,
        new(0).path(),
        set([above(), new(0).put(None)]),
    );
}

/// A grant that may be passed on less than it could be when the one beneath
/// it was made stops what comes later further down too.
#[test]
fn every_grant_above_may_be_passed_on_that_far() {
    let below = |children| GrantAt {
        children,
        ..second()
    };
    let new = GrantAt::new(photos(), Place(1, 1, 1, 2), 4, 0);
    let more = || {
        let raised = below(2).put(Some(&below(1)));
        Asks::new([raised, new.put(None)]).next(4)
    };
    for (passes, taken) in [(2, true), (1, false), (0, false)] {
        let mut life = shop();
        // A change of the grant's record in any case.
        let less = GrantAt {
            passes,
            expires: Some(i64::from(u32::MAX)),
            ..first()
        };
        life.make(&ALL, &set([less.put(Some(&first()))]));
        let above = SetError::Invalid {
            why: Why::ABOVE,
            index: Some(1),
        };
        if taken {
            life.make(&ALL, &more());
        } else {
            refused(&mut life, &more(), above);
        }
    }
}

/// A certificate authority revokes only under issuers that are there. Else it
/// could fill the tree with markers of issuers that never were.
#[test]
fn a_revoked_certificates_issuer_exists() {
    let mark = |prefix: Vec<u8>| set([Ask::Revoke(prefix)]);
    let one = |issuer| certificate_path(issuer, 3_000, 1).octets().to_vec();
    for of in [&|issuer| week(issuer, 3_000), &one as &dyn Fn(_) -> Vec<u8>] {
        let mut life = shop();
        let bad = SetError::Invalid {
            why: Why::ISSUER,
            index: Some(0),
        };
        let absent = mark(of(issuer(2)));
        assert_eq!(life.send(&CA, &absent), Err(bad));
        life.make(&CA, &mark(of(issuer(1))));
        // The root may.
        let done = life.new_key(&absent, tree(2, common::papers::NEXT), crl(2));
        assert_eq!(
            done,
            Err(SetError::Invalid {
                why: Why::OTHER_KEY,
                index: None
            })
        );
        life.machine.sim().signer = cheap(common::papers::NEXT);
        let done = life.new_key(&absent, tree(2, common::papers::NEXT), crl(2));
        assert_eq!(done, Ok(4));
        life.check();
    }
}

#[test]
fn the_grantee_exists() {
    let grant = GrantAt {
        grantee: person(5),
        ..third_first()
    };
    let person = Ask::put(person_path(5), person_record(5, true), None);
    only(
        set([raised(3), grant.put(None)]),
        Why::GRANTEE,
        grant.path(),
        set([raised(3), grant.put(None), person]),
    );
    // Nor one that the same set deletes.
    let gone = Ask::delete(person_path(0), &person_record(0, true));
    only(
        set([raised(3), third_first().put(None), gone]),
        Why::GRANTEE,
        third_first().path(),
        set([raised(3), third_first().put(None)]),
    );
}

#[test]
fn the_template_exists() {
    let hash = aspis_tree::hash::record(&template(5)).octets();
    let grant = GrantAt {
        template: hash,
        ..third_first()
    };
    let there = || Ask::put(template_path(5), template(5), None);
    only(
        set([raised(3), grant.put(None)]),
        Why::TEMPLATE,
        grant.path(),
        set([raised(3), grant.put(None), there()]),
    );
    // A change in place needs one as well.
    let changed = GrantAt {
        template: hash,
        ..other()
    };
    only(
        set([changed.put(Some(&other()))]),
        Why::TEMPLATE,
        other().path(),
        set([changed.put(Some(&other())), there()]),
    );
}

#[test]
fn a_new_grant_names_its_epoch() {
    let good = || set([raised(3), third_first().put(None)]);
    for epoch in [NEXT - 1, NEXT + 1] {
        let grant = GrantAt {
            epoch,
            ..third_first()
        };
        only(
            set([raised(3), grant.put(None)]),
            Why::EPOCH,
            grant.path(),
            good(),
        );
    }
    // And the call names it too.
    let mut life = shop();
    let (why, index) = (Why::EPOCH, Some(1));
    refused(&mut life, &good(), SetError::Invalid { why, index });
    // Another set came between.
    let person = Ask::put(person_path(1), person_record(1, true), None);
    life.make(&ALL, &set([person]));
    refused(&mut life, &good().next(NEXT), SetError::Moved(NEXT + 1));
}

// ---- Grants that are there -----------------------------------------------

#[test]
fn some_of_a_grant_never_changes() {
    let person = || Ask::put(person_path(1), person_record(1, true), None);
    let good = || set([other().put(Some(&other())), person()]);
    let changed: [fn(&mut GrantAt); 3] = [
        |g| g.grantee = self::person(1),
        |g| g.issuer = self::person(1),
        |g| g.epoch = NEXT,
    ];
    for change in changed {
        let mut grant = other();
        change(&mut grant);
        let bad = set([grant.put(Some(&other())), person()]);
        only(bad, Why::FIXED, other().path(), good());
    }
}

#[test]
fn a_grants_template_and_expiry_may_change() {
    let mut life = shop();
    let grant = GrantAt {
        template: aspis_tree::hash::record(&template(1)).octets(),
        expires: Some(5),
        ..first()
    };
    let there = Ask::put(template_path(1), template(1), None);
    life.make(&ALL, &set([grant.put(Some(&first())), there]));
    life.check();
}

#[test]
fn may_pass_on_only_goes_down() {
    let to = |passes| GrantAt { passes, ..second() }.put(Some(&second()));
    let down = |passes| GrantAt { passes, ..other() };
    let mut life = shop();
    life.make(&ALL, &set([to(0)]));
    life.make(&ALL, &set([down(0).put(Some(&other()))]));
    let up = set([other().put(Some(&down(0)))]);
    let (why, index) = (Why::PASSES, Some(0));
    refused(&mut life, &up, SetError::Invalid { why, index });
    life.make(&ALL, &set([down(0).put(Some(&down(0)))]));
}

#[test]
fn the_highest_child_never_goes_down() {
    let to = |children| {
        GrantAt {
            children,
            ..first()
        }
        .put(Some(&first()))
    };
    only(set([to(0)]), Why::INDEX, first().path(), set([to(1)]));
}

#[test]
fn a_grant_with_something_beneath_it_isnt_deleted() {
    let gone = |g: GrantAt| Ask::delete(g.path(), &g.octets());
    only(
        set([gone(second())]),
        Why::BENEATH,
        second().path(),
        set([gone(second()), gone(third())]),
    );
    // A marker is something, whether it was there or comes with the set.
    let mark = || Ask::Revoke(third().place.branch(&photos()));
    only(
        set([gone(second()), mark()]),
        Why::BENEATH,
        second().path(),
        set([gone(third())]),
    );
    let mut life = shop();
    life.make(&ALL, &set([mark()]));
    let (why, index) = (Why::BENEATH, Some(0));
    let bad = set([gone(second())]);
    refused(&mut life, &bad, SetError::Invalid { why, index });
    life.make(&ALL, &set([Ask::Revoke(second().place.branch(&photos()))]));
    life.check();
}

// ---- Certificates, and the realm's record --------------------------------

#[test]
fn a_certificate_has_its_issuers_head() {
    let of = |issuer| {
        let record = certificate(issuer, 3_000, 1);
        Ask::put(certificate_path(issuer, 3_000, 1), record, None)
    };
    only(
        set([of(issuer(2))]),
        Why::ISSUER,
        certificate_path(issuer(2), 3_000, 1),
        set([of(issuer(1))]),
    );
}

#[test]
fn the_realms_record_isnt_changed_by_submit() {
    let path = Key::Realm.path();
    let record = realm_record(realm(), 365);
    let shorter = realm_record(realm(), 7);
    let mut life = shop();
    let person = Ask::put(person_path(1), person_record(1, true), None);
    for bad in [
        Ask::put(path, shorter, Some(record.clone())),
        Ask::delete(path, &record),
        Ask::Revoke(path.octets().to_vec()),
    ] {
        let (why, index) = (Why::REALM_RECORD, Some(0));
        let bad = set([bad, person.clone()]);
        refused(&mut life, &bad, SetError::Invalid { why, index });
    }
    life.make(&ALL, &set([person]));
}

#[test]
fn the_first_set_has_the_realms_own_record() {
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    let of = |realm| Ask::put(Key::Realm.path(), realm_record(realm, 365), None);
    let person = || Ask::put(person_path(0), person_record(0, true), None);
    for (bad, why, index) in [
        (set([person()]), Why::REALM_RECORD, None),
        (set([of(id(1, Class::REALM))]), Why::OTHER_REALM, Some(0)),
    ] {
        let done = life.turn(|s| bad.found(s)).well();
        assert_eq!(done, Err(SetError::Invalid { why, index }));
    }
    let good = set([of(realm()), person()]);
    assert_eq!(life.turn(|s| good.found(s)).well(), Ok(1));
    life.stored(&good);
    life.check();
    let again = life.turn(|s| good.found(s)).well();
    assert_eq!(again, Err(SetError::Sealed));
}

// ---- Form ----------------------------------------------------------------

#[test]
fn a_set_is_in_order_and_names_each_place_once() {
    let person = |n| Ask::put(person_path(n), person_record(n, true), None);
    let good = set([person(1), person(2)]);
    let mut life = shop();
    let mut turned = good.clone();
    turned.changes.reverse();
    let twice = Asks {
        changes: vec![person(1), person(1)],
        ..Asks::default()
    };
    let mark = Ask::Revoke(first().place.branch(&photos()));
    let inside = Asks {
        changes: vec![mark, Ask::delete(second().path(), &second().octets())],
        ..Asks::default()
    };
    for bad in [turned, twice, inside] {
        let (why, index) = (Why::ORDER, Some(1));
        refused(&mut life, &bad, SetError::Invalid { why, index });
    }
    life.make(&ALL, &good);
}

#[test]
fn records_use_up_the_octets() {
    use aspis_interfaces::aspis::authz::v1::methods::submit::Request;
    use idl_rt::view::{Bytes, Seq, Unknown};
    let mut life = shop();
    let good = set([Ask::put(person_path(1), person_record(1, true), None)]);
    let changes = good.types();
    let records = good.records();
    let long = [&records[..], &[0]].concat();
    for (records, index) in [(&records[1..], Some(0)), (&long[..], None)] {
        let request = Request {
            changes: Seq::from(&changes[..]),
            records: Bytes::from(records),
            next: None,
            actor: None,
            unknown_: Unknown::default(),
        };
        let done = life.turn(|s| s.submit(&ALL, &request)).well();
        let why = Why::LENGTH;
        assert_eq!(done, Err(SetError::Invalid { why, index }));
    }
    life.make(&ALL, &good);
}

#[test]
fn places_and_records_are_ones_that_mean_something() {
    let mut life = shop();
    // A grant without a level.
    let mut nowhere = first().path().octets();
    nowhere[26..].fill(0);
    let nowhere = Path::from_octets(nowhere).unwrap();
    let nowhere = Ask::put(nowhere, first().octets(), None);
    let misplaced = Ask::put(person_path(2), person_record(1, true), None);
    let nothing = Ask::put(person_path(1), vec![1, 2, 3], None);
    for (bad, why) in [
        (misplaced, Why::RECORD),
        (nothing, Why::RECORD),
        (nowhere, Why::PLACE),
        (Ask::Revoke(vec![2]), Why::PLACE),
        (
            Ask::Revoke(head().path().octets()[..20].to_vec()),
            Why::PLACE,
        ),
        (Ask::Revoke(vec![2; 34]), Why::PLACE),
    ] {
        let index = Some(0);
        let set = Asks {
            changes: vec![bad],
            ..Asks::default()
        };
        refused(&mut life, &set, SetError::Invalid { why, index });
    }
}

// ---- Whose it is ---------------------------------------------------------

#[test]
fn each_writer_has_its_own_trees() {
    let mut life = shop();
    let person = || Ask::put(person_path(1), person_record(1, true), None);
    let policy = || Ask::put(policy_path("a"), common::records::policy("a", 1), None);
    let of = |issuer| {
        let record = certificate(issuer, 3_000, 1);
        Ask::put(certificate_path(issuer, 3_000, 1), record, None)
    };
    let mark = |octets: Vec<u8>| set([Ask::Revoke(octets)]);
    let head = Ask::put(issuer_path(issuer(3)), issuer_head(issuer(3)), None);
    let none = Caller {
        role: Role(0),
        ..ALL
    };
    let catalog = Caller {
        role: Role::CATALOG,
        ..ALL
    };
    for (caller, bad) in [
        (POLICY, set([person()])),
        (POLICY, set([of(issuer(1))])),
        (REGISTRY, set([policy()])),
        (REGISTRY, set([raised(2)])),
        (CA, set([person()])),
        (CA, set([head])),
        // None of the root's, whose head is there.
        (CA, set([of(realm())])),
        (CA, mark(week(realm(), 3_000))),
        // An issuer goes by a certificate's week, or by one certificate.
        (CA, mark(issuer_path(issuer(1)).octets()[..13].to_vec())),
        (CEREMONY, set([person()])),
        (REPLICA, set([person()])),
        (NETWORK, set([person()])),
        (none, set([person()])),
        (catalog, set([person()])),
        // A set of two trees needs both bits.
        (REGISTRY, set([policy(), person()])),
        // Nobody learns whether a set has another fault.
        (REGISTRY, set([Ask::put(policy_path("b"), vec![1], None)])),
        // Not even a set of nothing.
        (REPLICA, set([])),
    ] {
        let done = life.send(&caller, &bad);
        assert_eq!(done, Err(SetError::NotYours), "{} {bad:?}", caller.label);
    }
    life.make(&POLICY, &set([policy()]));
    life.make(&REGISTRY, &set([person()]));
    life.make(&CA, &set([of(issuer(1))]));
    life.make(&CA, &mark(week(issuer(1), 3_000)));
    life.check();
    // The catalog's keys aren't defined yet.
    let bad = set([Ask::put(Path::new(5, [1; 32]).unwrap(), vec![1], None)]);
    let (why, index) = (Why::PLACE, Some(0));
    let done = life.send(&catalog, &bad);
    assert_eq!(done, Err(SetError::Invalid { why, index }));
}

/// What nobody but the provider may write, and of tree 0 no more than that.
#[test]
fn keys_for_tokens_are_the_providers() {
    let mut life = shop();
    let new = |slot, octet| {
        let (path, record) = token_key(slot, octet);
        Ask::put(path, record, None)
    };
    for caller in [POLICY, REGISTRY, CA, CEREMONY, REPLICA, NETWORK, ALL] {
        let done = life.send(&caller, &set([new(1, 1)]));
        assert_eq!(done, Err(SetError::NotYours), "{}", caller.label);
    }
    life.make(&PROVIDER, &set([1, 2, 3, 4].map(|slot| new(slot, slot))));
    // One is replaced, and one deleted, whose slot is used again.
    let (path, old) = token_key(1, 1);
    let next = Ask::put(path, token_key(1, 9).1, Some(old));
    let (path, old) = token_key(2, 2);
    life.make(&PROVIDER, &set([next, Ask::delete(path, &old)]));
    life.make(&PROVIDER, &set([new(2, 8)]));
    life.check();
    let wrong = |why| {
        Err(SetError::Invalid {
            why,
            index: Some(0),
        })
    };
    // Slots 0, 5 and 255, and an octet after the slot.
    let at = |slot: u8, last: u8| {
        let mut octets = path.octets();
        (octets[2], octets[32]) = (slot, last);
        Path::from_octets(octets).unwrap()
    };
    for (slot, last) in [(0, 0), (5, 0), (255, 0), (1, 1)] {
        let bad = set([Ask::put(at(slot, last), token_key(1, 1).1, None)]);
        assert_eq!(
            life.send(&PROVIDER, &bad),
            wrong(Why::PLACE),
            "{slot} {last}"
        );
    }
    // Another slot's record, and a revocation, which would end the slot.
    let bad = set([Ask::put(
        at(3, 0),
        token_key(4, 4).1,
        Some(token_key(3, 3).1),
    )]);
    assert_eq!(life.send(&PROVIDER, &bad), wrong(Why::RECORD));
    for len in [2, 3, 33] {
        let bad = set([Ask::Revoke(at(3, 0).octets()[..len].to_vec())]);
        assert_eq!(life.send(&PROVIDER, &bad), wrong(Why::PLACE), "{len}");
    }
    // The realm's own record is still nobody's, also by a wide prefix.
    let realm_path = Key::Realm.path();
    let (old, new) = (realm_record(realm(), 365), realm_record(realm(), 30));
    for bad in [
        Ask::put(realm_path, new, Some(old.clone())),
        Ask::delete(realm_path, &old),
        Ask::Revoke(realm_path.octets().to_vec()),
        Ask::Revoke(vec![0]),
    ] {
        for caller in [PROVIDER, ALL] {
            let done = life.send(&caller, &set([bad.clone()]));
            assert_eq!(done, wrong(Why::REALM_RECORD), "{} {bad:?}", caller.label);
        }
    }
    life.check();
}

/// What administrators set is written with a bit of its own, which opens
/// nothing else.
#[test]
fn settings_have_a_role_of_their_own() {
    let mut life = shop();
    let rows = |days, windows| [realm_settings(days), node_settings(node(), windows)];
    for (path, record) in rows(365, 100) {
        for caller in [
            POLICY, REGISTRY, CA, CEREMONY, REPLICA, NETWORK, PROVIDER, ALL,
        ] {
            let put = Ask::put(path, record.clone(), None);
            for ask in [put, Ask::delete(path, &record)] {
                let done = life.send(&caller, &set([ask]));
                assert_eq!(done, Err(SetError::NotYours), "{}", caller.label);
            }
        }
    }
    // Both are written, changed, taken away and written again.
    let old = rows(365, 100);
    let new = rows(7, 384);
    life.make(
        &SETTINGS,
        &set(old
            .clone()
            .map(|(path, record)| Ask::put(path, record, None))),
    );
    let pairs = old.into_iter().zip(new.clone());
    let changed = pairs.map(|((path, was), (_, now))| Ask::put(path, now, Some(was)));
    life.make(&SETTINGS, &Asks::new(changed));
    let gone = new.clone().map(|(path, record)| Ask::delete(path, &record));
    life.make(&SETTINGS, &set(gone));
    life.make(
        &SETTINGS,
        &set(new.map(|(path, record)| Ask::put(path, record, None))),
    );
    life.check();

    // Nothing that is somebody else's: in tree 0, and in each other tree.
    let (key_path, key) = token_key(1, 1);
    let (person_path, person) = principal(person(70), PrincipalKind::PERSON);
    for other in [
        Ask::put(key_path, key, None),
        Ask::put(person_path, person, None),
        Ask::put(template_path(9), template(9), None),
        Ask::Revoke(week(issuer(1), 3_000)),
        Ask::Revoke(vec![5]),
    ] {
        let done = life.send(&SETTINGS, &set([other.clone()]));
        assert_eq!(done, Err(SetError::NotYours), "{other:?}");
    }
    let wrong = |why| {
        Err(SetError::Invalid {
            why,
            index: Some(0),
        })
    };
    // The realm's own record is still nobody's.
    let own = Key::Realm.path();
    let (old, new) = (realm_record(realm(), 365), realm_record(realm(), 30));
    for bad in [
        Ask::put(own, new, Some(old.clone())),
        Ask::delete(own, &old),
        Ask::Revoke(own.octets().to_vec()),
        Ask::Revoke(vec![0]),
    ] {
        let done = life.send(&SETTINGS, &set([bad.clone()]));
        assert_eq!(done, wrong(Why::REALM_RECORD), "{bad:?}");
    }
    // A revocation would leave the start values in force for good.
    for (path, _) in rows(7, 384) {
        for len in [2, 18, 33] {
            let bad = set([Ask::Revoke(path.octets()[..len].to_vec())]);
            assert_eq!(life.send(&SETTINGS, &bad), wrong(Why::PLACE), "{len}");
        }
    }
    // A value out of its bounds, and a record at another's place.
    let [(realm_at, realm_was), (node_at, node_was)] = rows(7, 384);
    for (path, record, was) in [
        (realm_at, realm_settings(6).1, &realm_was),
        (realm_at, realm_settings(3_651).1, &realm_was),
        (realm_at, node_was.clone(), &realm_was),
        (node_at, node_settings(node(), 385).1, &node_was),
        (node_at, node_settings(node(), 0).1, &node_was),
        (node_at, realm_was.clone(), &node_was),
    ] {
        let bad = set([Ask::put(path, record, Some(was.clone()))]);
        assert_eq!(life.send(&SETTINGS, &bad), wrong(Why::RECORD));
    }
    life.check();
}

/// The provider has people and groups, and no other kind: neither as the new
/// record, nor as the one that a change replaces or takes away.
#[test]
fn the_provider_has_people_and_groups() {
    let mut life = shop();
    let mut other = |kind: PrincipalKind| {
        let id = if kind == PrincipalKind::NODE {
            node()
        } else {
            person(50 + u64::from(kind.0))
        };
        let (path, record) = principal(id, kind);
        let new = set([Ask::put(path, record.clone(), None)]);
        let done = life.send(&PROVIDER, &new);
        assert_eq!(done, Err(SetError::NotYours), "a new {kind:?}");
        // The registry has them all, and people too.
        life.make(&REGISTRY, &new);
        (path, record, id)
    };
    let others = [
        PrincipalKind::NODE,
        PrincipalKind::SERVICE,
        PrincipalKind::EXTERNAL,
        PrincipalKind(77),
    ]
    .map(&mut other);
    let not_yours = |life: &mut Life<Cheap>, bad: Ask| {
        let done = life.send(&PROVIDER, &set([bad.clone()]));
        assert_eq!(done, Err(SetError::NotYours), "{bad:?}");
    };
    for (path, record, id) in others {
        not_yours(&mut life, Ask::delete(path, &record));
        not_yours(&mut life, Ask::Revoke(path.octets().to_vec()));
        // Nor does a service become a person. A node's ID can't.
        if id != node() {
            let (_, person) = principal(id, PrincipalKind::PERSON);
            not_yours(&mut life, Ask::put(path, person, Some(record)));
        }
    }
    // All of a node's principals at once, and an ID that nobody has.
    not_yours(
        &mut life,
        Ask::Revoke(person_path(0).octets()[..17].to_vec()),
    );
    not_yours(&mut life, Ask::Revoke(person_path(9).octets().to_vec()));
    // Nor another tree.
    not_yours(
        &mut life,
        Ask::put(policy_path("a"), common::records::policy("a", 1), None),
    );
    not_yours(&mut life, raised(3));
    let of = certificate(issuer(1), 3_000, 1);
    not_yours(
        &mut life,
        Ask::put(certificate_path(issuer(1), 3_000, 1), of, None),
    );

    // People and groups: made, changed, deleted and revoked.
    let (staff, old) = group(1, "staff");
    life.make(
        &PROVIDER,
        &set([
            Ask::put(person_path(1), person_record(1, true), None),
            Ask::put(person_path(2), person_record(2, true), None),
            Ask::put(staff, old.clone(), None),
        ]),
    );
    let (_, new) = group(1, "crew");
    life.make(
        &PROVIDER,
        &set([
            Ask::put(
                person_path(1),
                person_record(1, false),
                Some(person_record(1, true)),
            ),
            Ask::put(staff, new.clone(), Some(old)),
            Ask::Revoke(person_path(2).octets().to_vec()),
        ]),
    );
    life.make(
        &PROVIDER,
        &set([
            Ask::delete(person_path(1), &person_record(1, false)),
            Ask::Revoke(staff.octets().to_vec()),
        ]),
    );
    // Who made a person doesn't matter.
    life.make(
        &PROVIDER,
        &set([Ask::Revoke(person_path(0).octets().to_vec())]),
    );
    // What is revoked already changes nothing, as for everybody.
    let again = set([Ask::Revoke(person_path(0).octets().to_vec())]);
    assert_eq!(life.send(&PROVIDER, &again), Ok((life.epoch, false)));
    life.check();

    // With the registry's bit too, all of tree 2.
    let both = Caller {
        role: Role(Role::PROVIDER.0 | Role::REGISTRY.0),
        ..PROVIDER
    };
    let (path, record) = principal(person(52), PrincipalKind::SERVICE);
    life.make(&both, &set([Ask::delete(path, &record)]));
    life.make(&both, &set([Ask::Revoke(person_path(9).octets().to_vec())]));
    life.check();
}

// ---- Was -----------------------------------------------------------------

#[test]
fn a_change_says_what_was_there() {
    let mut life = shop();
    let person = |was| Ask::put(person_path(0), person_record(0, false), was);
    let conflict = SetError::Conflict(0);
    refused(&mut life, &set([person(None)]), conflict);
    refused(&mut life, &set([person(Some(vec![1]))]), conflict);
    let none = Ask::put(person_path(1), person_record(1, true), Some(vec![1]));
    refused(&mut life, &set([none]), conflict);
    let gone = Ask::delete(person_path(1), &[1]);
    refused(&mut life, &set([gone]), conflict);
    life.make(&ALL, &set([person(Some(person_record(0, true)))]));
    // Nothing comes back into a revoked branch.
    life.make(&ALL, &set([Ask::Revoke(first().place.branch(&photos()))]));
    let back = set([second().put(None)]);
    refused(&mut life, &back, SetError::Covered(0));
    let gone = Ask::delete(second().path(), &second().octets());
    refused(&mut life, &set([gone]), SetError::Covered(0));
}

#[test]
fn what_is_revoked_already_changes_nothing() {
    let mut life = shop();
    let wide = || Ask::Revoke(first().place.branch(&photos()));
    let inner = || Ask::Revoke(second().place.branch(&photos()));
    life.make(&ALL, &set([inner()]));
    life.make(&ALL, &set([wide()]));
    let links = life.service.log_info().unwrap();
    for again in [set([wide()]), set([inner()]), set([])] {
        let done = life.send(&ALL, &again);
        assert_eq!(done, Ok((life.epoch, false)));
    }
    assert_eq!(life.service.log_info(), Ok(links));
    // Beside something else, it does no harm.
    let person = Ask::put(person_path(1), person_record(1, true), None);
    life.make(&ALL, &set([inner(), person]));
    life.check();
}

// ---- How often -----------------------------------------------------------

#[test]
fn a_writer_has_64_sets_and_then_one_every_30_seconds() {
    let mut life = Life::<Cheap>::founded(1, cheap(TREE));
    let person = |n| set([Ask::put(person_path(n), person_record(n, true), None)]);
    let rate = Err(SetError::NotNow(WaitsFor::RATE));
    for n in 1..=64 {
        assert!(life.send(&REGISTRY, &person(n)).is_ok());
    }
    assert_eq!(life.send(&REGISTRY, &person(65)), rate);
    // Another client has its own count, and so do deletions.
    assert!(life.send(&ALL, &person(65)).is_ok());
    let gone = set([Ask::delete(person_path(65), &person_record(65, true))]);
    assert!(life.send(&REGISTRY, &gone).is_ok());
    life.machine.sim().now += 30 * SECOND;
    assert!(life.send(&REGISTRY, &person(65)).is_ok());
    assert_eq!(life.send(&REGISTRY, &person(66)), rate);
    // 256 of them, and then one every 5 seconds.
    let again = set([]);
    for _ in 1..256 {
        assert!(life.send(&REGISTRY, &again).is_ok());
    }
    // The clock went on by less than 30 seconds in all this, which gave some
    // back.
    let given = (0..20).find(|_| life.send(&REGISTRY, &again) == rate);
    assert!(given.is_some());
    life.machine.sim().now += 5 * SECOND;
    assert!(life.send(&REGISTRY, &again).is_ok());
    life.check();
}
