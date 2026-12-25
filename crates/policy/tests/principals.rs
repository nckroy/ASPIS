// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who may ask, and the groups of a principal: each state and kind, the one
//! exception, circles, and each bound at its limit and one past it.

mod common;

use std::collections::BTreeSet;

use aspis_object_id::{Class, ObjectId};
use aspis_policy::{
    Denial, Depends, No, People, limits, may_ask, may_be_an_owner, may_be_named,
    principals::{ENROLL, Named, Principal},
};
use aspis_tree::{
    Key,
    record::{PrincipalKind as Kind, PrincipalState as State},
};
use common::*;

const LOOK: &str = "org.example.shelf/1/look";

/// Every state and kind there is, and some that no version knows yet.
const STATES: [State; 5] = [
    State(0),
    State::ADMITTED,
    State::ACTIVE,
    State::SUSPENDED,
    State(4),
];
const KINDS: [Kind; 6] = [
    Kind(0),
    Kind::PERSON,
    Kind::SERVICE,
    Kind::NODE,
    Kind::EXTERNAL,
    Kind(5),
];

/// The table of C36's plan, section 6, for every state, every kind and a list
/// of actions.
#[test]
fn one_exception_and_no_other() {
    assert_eq!(ENROLL, "aspis.ca/1/enroll");
    let actions = [
        "aspis.ca/1/enroll",
        "aspis.ca/1/renew",
        "aspis.ca/1/@enroll",
        "aspis.ca/1/@renew",
        "aspis.ca/1/*",
        "aspis.ca/2/enroll",
        "aspis.ca/1/enroll2",
        "aspis.ca/1/enrol",
        "aspis.ca/1/Enroll",
        "aspis.ca/1/enroll ",
        "aspis.cab/1/enroll",
        "org.example.ca/1/enroll",
        "enroll",
        "",
        "aspis.catalog/1/discover",
        "aspis.pdp/1/evaluate",
        "aspis.policy/1/put_policy",
        LOOK,
    ];
    let mut excepted = 0;
    for state in STATES {
        for kind in KINDS {
            let is_known = (1..=4).contains(&kind.0);
            let counts = state.0 == 2 && is_known;
            assert_eq!(may_be_named(state, kind), counts, "{state:?} {kind:?}");
            // An owner may be suspended too, and nothing else.
            let owns = counts || state.0 == 3 && is_known;
            assert_eq!(may_be_an_owner(state, kind), owns, "{state:?} {kind:?}");
            for (n, action) in actions.iter().enumerate() {
                let exception = state.0 == 1 && kind.0 == 3 && n == 0;
                assert_eq!(
                    may_ask(state, kind, action),
                    counts || exception,
                    "{state:?} {kind:?} {action}"
                );
                excepted += usize::from(exception);
            }
        }
    }
    assert_eq!(excepted, 1);
}

fn denied(why: Denial) -> No {
    No::Denied(why)
}

/// The exception holds for who asks. The same node, named by an attribute or
/// as the node that a question comes from, denies, also in the same question.
#[test]
fn a_node_that_isnt_active_may_be_the_subject_alone() {
    let mut tree = Flat::default();
    tree.put(principal(node(1), Kind::NODE, State::ADMITTED, &[]))
        .put(principal(node(2), Kind::NODE, State::ACTIVE, &[]))
        .put(principal(person(1), Kind::PERSON, State::ADMITTED, &[]));
    let no = Err(denied(Denial::NotActive));

    let mut people = People::new(&tree);
    assert!(people.subject(&node(1), ENROLL).is_ok());
    assert_eq!(people.named(&node(1)).map(|_| ()), no);
    assert_eq!(people.node(&node(1)).map(|_| ()), no);
    // Nor for another action in the same batch.
    let renew = "aspis.ca/1/renew";
    assert_eq!(people.subject(&node(1), renew).map(|_| ()), no);
    // The other order.
    let mut people = People::new(&tree);
    assert_eq!(people.named(&node(1)).map(|_| ()), no);
    assert!(people.subject(&node(1), ENROLL).is_ok());

    assert_eq!(people.subject(&person(1), ENROLL).map(|_| ()), no);
    assert!(people.subject(&node(2), renew).is_ok());
    assert!(people.node(&node(2)).is_ok());
}

/// Whoever a question is about may be in any state, and is still nobody who
/// may ask. An attribute may name one that is active or suspended, and no
/// other.
#[test]
fn a_question_may_be_about_somebody_in_any_state() {
    let mut tree = Flat::default();
    tree.put(group_record(group(1), &[group(2)]))
        .put(group_record(group(2), &[]));
    for state in STATES {
        for kind in KINDS {
            // A node's ID is its key's.
            let id = if kind == Kind::NODE {
                node(1)
            } else {
                person(1)
            };
            let mut tree = tree.clone();
            tree.put(principal(id, kind, state, &[group(1)]));
            let mut people = People::new(&tree);
            let about = people.about(&id).cloned();
            let about = about.unwrap_or_else(|why| panic!("{state:?} {kind:?}: {why:?}"));
            assert_eq!(about.all, BTreeSet::from([group(1), group(2)]));
            assert_eq!((about.kind, about.state), (kind, state));
            assert_eq!(people.depends.len(), 3);
            let counts = may_be_named(state, kind);
            let owns = (2..=3).contains(&state.0) && (1..=4).contains(&kind.0);
            assert_eq!(people.named(&id).is_ok(), owns);
            assert_eq!(people.subject(&id, LOOK).is_ok(), counts);
        }
    }
    // What nobody knows the groups of.
    tree.revoke_id(&person(2));
    tree.put((Key::Principal(person(3)).path(), vec![1; 40]))
        .put(active(person(4), &[group(9)]));
    for (id, why) in [
        (person(1), Denial::Missing),
        (person(2), Denial::Revoked),
        (person(3), Denial::Unreadable),
        (person(4), Denial::Missing),
        (group(1), Denial::NotThat),
    ] {
        let got = People::new(&tree).about(&id).map(|_| ());
        assert_eq!(got, Err(denied(why)), "{why:?}");
    }
}

/// Who is missing, only admitted or unknown denies, as the subject and as
/// somebody named. So does a group that is missing or revoked, wherever it is
/// above. **Somebody who was revoked denies in each place but one:** where an
/// attribute names them. So does somebody suspended, in the tests after this.
#[test]
fn whoever_isnt_known_denies() {
    let mut tree = Flat::default();
    tree.put(active(person(1), &[]))
        .put(principal(person(2), Kind::PERSON, State::ADMITTED, &[]))
        .put(principal(person(3), Kind(9), State::ACTIVE, &[]))
        .put(principal(person(4), Kind::PERSON, State(9), &[]))
        .put(active(person(5), &[]))
        .put(active(person(6), &[group(1)]))
        .put(active(person(7), &[group(2)]))
        .put(active(person(8), &[group(3)]))
        .put(group_record(group(2), &[]))
        .put(group_record(group(3), &[group(2)]))
        .revoke_id(&person(5))
        .revoke_id(&group(2));
    // One whose record isn't at its place.
    let (_, misplaced) = active(person(1), &[]);
    tree.put((Key::Principal(person(9)).path(), misplaced));
    let cases = [
        (person(1), None),
        (person(2), Some(Denial::NotActive)),
        (person(3), Some(Denial::NotActive)),
        (person(4), Some(Denial::NotActive)),
        (person(5), Some(Denial::Revoked)),
        (person(6), Some(Denial::Missing)),
        (person(7), Some(Denial::Revoked)),
        (person(8), Some(Denial::Revoked)),
        (person(9), Some(Denial::Unreadable)),
        (person(10), Some(Denial::Missing)),
        // A group asks for nothing and owns nothing as a principal.
        (group(3), Some(Denial::NotThat)),
    ];
    for (id, why) in cases {
        let want = why.map(denied);
        let mut people = People::new(&tree);
        assert_eq!(people.subject(&id, LOOK).err(), want, "{id}");
        let if_named = want.filter(|_| id != person(5));
        assert_eq!(People::new(&tree).named(&id).err(), if_named, "{id}");
        // A node is as strict, and none of these is one.
        let of_a_node = want.or(Some(denied(Denial::NotThat)));
        assert_eq!(People::new(&tree).node(&id).err(), of_a_node, "{id}");
        // Nor does asking twice change it.
        assert_eq!(people.named(&id).err(), if_named, "{id}");
        assert_eq!(people.subject(&id, LOOK).err(), want, "{id}");
    }
    for (id, why) in [
        (group(1), Denial::Missing),
        (group(2), Denial::Revoked),
        (group(3), Denial::Revoked),
        (person(1), Denial::NotThat),
    ] {
        let mut people = People::new(&tree);
        assert_eq!(people.group(&id).map(|_| ()), Err(denied(why)), "{id}");
    }
    // A whole authority that was revoked.
    let authority = aspis_tree::Prefix::new(&Key::Principal(person(1)).path(), 17 * 8).unwrap();
    tree.revoke(authority);
    let mut people = People::new(&tree);
    let revoked = Some(denied(Denial::Revoked));
    assert_eq!(people.subject(&person(1), LOOK).err(), revoked);
    assert_eq!(people.named(&person(1)).err(), revoked);
    // Nobody can tell there who was ever in the tree: neither somebody who
    // was revoked alone before, nor somebody who never was.
    for n in [5, 10, 99] {
        assert_eq!(people.named(&person(n)).err(), revoked, "{n}");
    }
    assert_eq!(people.revoked().len(), 0);
}

/// **Whom an attribute names and who was revoked closes nothing, and gains
/// nothing.** Whatever else is asked of them denies, before and after.
#[test]
fn an_owner_that_was_revoked_is_an_owner_and_nothing_else() {
    let mut tree = Flat::default();
    tree.put(active(person(1), &[group(1)]))
        .put(active(person(2), &[group(1)]))
        .put(principal(node(1), Kind::NODE, State::ACTIVE, &[]))
        .put(principal(person(3), Kind::SERVICE, State::ACTIVE, &[]))
        .put(group_record(group(1), &[]))
        .put(group_record(group(2), &[]));
    let mut people = People::new(&tree);
    assert!(matches!(people.named(&person(1)), Ok(Named::Known(p)) if p.id == person(1)));
    assert_eq!((people.principals().len(), people.revoked().len()), (1, 0));

    // A marker doesn't say what was there: a person, a service or a node.
    for id in [person(1), person(3), node(1)] {
        tree.revoke_id(&id);
    }
    let others: [Ask; 4] = [
        |people, id| people.subject(id, LOOK).map(|_| ()),
        |people, id| people.subject(id, ENROLL).map(|_| ()),
        |people, id| people.node(id).map(|_| ()),
        |people, id| people.about(id).map(|_| ()),
    ];
    let no = Err(denied(Denial::Revoked));
    for id in [person(1), person(3), node(1)] {
        for ask in others {
            let mut people = People::new(&tree);
            assert_eq!(people.named(&id), Ok(Named::Revoked));
            assert_eq!(ask(&mut people, &id), no, "after");
            assert_eq!(people.named(&id), Ok(Named::Revoked));
            assert_eq!(ask(&mut people, &id), no, "again");
            assert_eq!(people.principals().len(), 0);

            let mut people = People::new(&tree);
            assert_eq!(ask(&mut people, &id), no, "before");
            assert_eq!(people.named(&id), Ok(Named::Revoked));
            assert_eq!(people.principals().len(), 0);
        }
    }

    // The answer rests on the marker, which is one record however often it is
    // named. Its old groups aren't read.
    let mut people = People::new(&tree);
    people.subject(&person(2), LOOK).unwrap();
    for id in [person(1), person(1), node(1), person(1)] {
        assert_eq!(people.named(&id), Ok(Named::Revoked));
    }
    let mut want = [person(1), person(2), node(1), group(1)].map(|id| Key::Principal(id).path());
    want.sort();
    assert!(people.depends.iter().eq(&want));
    let mut revoked = [person(1), node(1)];
    revoked.sort();
    assert!(people.revoked().eq(&revoked));
    let known: Vec<_> = people.principals().map(|p| p.id).collect();
    assert_eq!(known, [person(2)]);

    // A group is in the same tree. One that was revoked is no revoked owner,
    // and still denies as a group.
    tree.revoke_id(&group(2));
    let not_that = Err(denied(Denial::NotThat));
    for id in [group(1), group(2), group(99)] {
        let mut people = People::new(&tree);
        assert_eq!(people.named(&id).map(|_| ()), not_that, "{id}");
        assert_eq!(people.revoked().len(), 0);
    }
    assert_eq!(People::new(&tree).group(&group(2)).map(|_| ()), no);
    // Nor does somebody in it count who wasn't revoked.
    tree.put(active(person(4), &[group(2)]));
    assert_eq!(People::new(&tree).named(&person(4)).map(|_| ()), no);
}

type Ask = fn(&mut People<'_>, &ObjectId) -> Result<(), No>;

/// **Whom an attribute names and who is suspended closes nothing, and gains
/// nothing.** It is named like one that is active, with its kind and all its
/// groups. As who asks and as the node it denies, before and after.
#[test]
fn an_owner_that_is_suspended_is_an_owner_and_nothing_else() {
    let not_a_node = Err(denied(Denial::NotThat));
    let no = Err(denied(Denial::NotActive));
    let others: [Ask; 3] = [
        |people, id| people.subject(id, LOOK).map(|_| ()),
        |people, id| people.subject(id, ENROLL).map(|_| ()),
        |people, id| people.node(id).map(|_| ()),
    ];
    for (id, kind) in [
        (person(1), Kind::PERSON),
        (person(1), Kind::SERVICE),
        (person(1), Kind::EXTERNAL),
        (node(1), Kind::NODE),
    ] {
        let mut tree = Flat::default();
        tree.put(group_record(group(1), &[group(2)]))
            .put(group_record(group(2), &[]))
            .put(group_record(group(3), &[]));
        let mut before = tree.clone();
        before.put(principal(id, kind, State::ACTIVE, &[group(1), group(3)]));
        tree.put(principal(id, kind, State::SUSPENDED, &[group(1), group(3)]));
        let read = |tree: &Flat| match People::new(tree).named(&id) {
            Ok(Named::Known(p)) => p.clone(),
            other => panic!("{other:?}"),
        };
        // All that a policy gets of it is what it was.
        let (was, is) = (read(&before), read(&tree));
        assert_eq!(is.state, State::SUSPENDED);
        assert_eq!((was.id, was.kind), (is.id, is.kind));
        assert_eq!((&was.groups, &was.all), (&is.groups, &is.all));
        assert_eq!(is.all, (1..=3).map(group).collect());

        for ask in others {
            let mut people = People::new(&tree);
            assert_eq!(people.named(&id), Ok(Named::Known(&is)));
            assert_eq!(ask(&mut people, &id), no, "{kind:?}, after");
            assert_eq!(people.named(&id), Ok(Named::Known(&is)));
            assert_eq!(ask(&mut people, &id), no, "{kind:?}, again");
            let mut people = People::new(&tree);
            assert_eq!(ask(&mut people, &id), no, "{kind:?}, before");
            assert_eq!(people.named(&id), Ok(Named::Known(&is)));
            // While it was active it was somebody who asks, or a node.
            let as_a_node = kind == Kind::NODE;
            let got = ask(&mut People::new(&before), &id);
            assert!(got == Ok(()) || !as_a_node && got == not_a_node, "{kind:?}");
        }
        // A question may be about it in either order, and it is the same one.
        for first in [true, false] {
            let mut people = People::new(&tree);
            if first {
                assert_eq!(people.about(&id), Ok(&is));
            }
            assert_eq!(people.named(&id), Ok(Named::Known(&is)));
            assert_eq!(people.about(&id), Ok(&is));
            assert_eq!((people.principals().len(), people.revoked().len()), (1, 0));
            // The answer rests on its record and all its groups', each once.
            let mut want = [id, group(1), group(2), group(3)].map(|id| Key::Principal(id).path());
            want.sort();
            assert!(people.depends.iter().eq(&want));
        }

        // It is active again, and then removed for good.
        assert_eq!(read(&before), was);
        tree.revoke_id(&id);
        let mut people = People::new(&tree);
        assert_eq!(people.named(&id), Ok(Named::Revoked));
        assert_eq!(people.principals().len(), 0);
    }
}

/// **A suspension opens nothing that was closed for another reason.**
#[test]
fn whoever_is_more_than_suspended_still_closes() {
    let mut tree = Flat::default();
    let suspended =
        |n, groups: &[ObjectId]| principal(person(n), Kind::PERSON, State::SUSPENDED, groups);
    tree.put(suspended(1, &[]))
        .put(principal(person(2), Kind(5), State::SUSPENDED, &[]))
        .put(principal(person(3), Kind(0), State::SUSPENDED, &[]))
        .put(principal(person(4), Kind::PERSON, State::ADMITTED, &[]))
        .put(principal(person(5), Kind::PERSON, State(4), &[]))
        .put(principal(person(6), Kind::PERSON, State(0), &[]))
        .put(suspended(7, &[group(9)]))
        .put(suspended(8, &[group(2)]))
        .put(suspended(9, &[group(1)]))
        .put(group_record(group(1), &[group(2)]))
        .put(group_record(group(2), &[]))
        .revoke_id(&group(2));
    for (n, why) in [
        (1, None),
        (2, Some(Denial::NotActive)),
        (3, Some(Denial::NotActive)),
        (4, Some(Denial::NotActive)),
        (5, Some(Denial::NotActive)),
        (6, Some(Denial::NotActive)),
        (7, Some(Denial::Missing)),
        (8, Some(Denial::Revoked)),
        (9, Some(Denial::Revoked)),
        (10, Some(Denial::Missing)),
    ] {
        let got = People::new(&tree).named(&person(n)).err();
        assert_eq!(got, why.map(denied), "{n}");
    }
    // The whole authority is revoked: the suspended one closes like all others.
    let authority = aspis_tree::Prefix::new(&Key::Principal(person(1)).path(), 17 * 8).unwrap();
    tree.revoke(authority);
    let mut people = People::new(&tree);
    let revoked = Some(denied(Denial::Revoked));
    assert_eq!(people.named(&person(1)).err(), revoked);
    assert_eq!((people.principals().len(), people.revoked().len()), (0, 0));
}

/// A marker counts toward the bound like any record.
#[test]
fn revoked_owners_have_a_bound() {
    let mut tree = Flat::default();
    let most = limits::DEPENDS as u64;
    for n in 0..=most {
        tree.revoke_id(&person(n));
    }
    let mut people = People::new(&tree);
    for n in 0..most {
        assert_eq!(people.named(&person(n)), Ok(Named::Revoked));
    }
    assert_eq!(people.named(&person(most)), Err(No::Limit));
    assert_eq!(people.named(&person(0)), Ok(Named::Revoked));
    assert_eq!(people.revoked().len(), limits::DEPENDS);
}

fn groups_of(tree: &Flat, id: ObjectId) -> Result<Principal, No> {
    People::new(tree).subject(&id, LOOK).cloned()
}

/// A chain of `levels` groups above person 1, from group `from` on.
fn chain(tree: &mut Flat, from: u64, levels: u64) {
    for n in from..from + levels {
        let above = (n + 1 < from + levels).then_some(group(n + 1));
        tree.put(group_record(group(n), above.as_slice()));
    }
}

#[test]
fn groups_go_up_eight_levels() {
    let levels = limits::GROUP_LEVELS as u64;
    assert_eq!(levels, 8);
    for (n, passes) in [(0, true), (1, true), (levels, true), (levels + 1, false)] {
        let mut tree = Flat::default();
        chain(&mut tree, 1, n);
        let direct = [group(1)];
        tree.put(active(person(1), if n == 0 { &[] } else { &direct }));
        let got = groups_of(&tree, person(1));
        if passes {
            let got = got.unwrap();
            assert_eq!(got.all, (1..=n).map(group).collect());
            assert_eq!(got.groups.len(), usize::from(n > 0));
        } else {
            assert_eq!(got, Err(No::Limit));
        }
        // A group that an attribute names has as many above it.
        if n > 0 {
            tree.put(group_record(group(100), &direct));
            let want = if passes { Ok(()) } else { Err(No::Limit) };
            assert_eq!(People::new(&tree).group(&group(100)).map(|_| ()), want);
        }
    }
}

/// A group's level is that of the shortest way to it, whichever of the ways
/// is walked first. So a long way beside a short one does no harm, and what
/// is above it counts from the short one.
#[test]
fn a_level_is_the_shortest_way() {
    // One way of eight levels to group 8, and a short cut to it, by a group
    // whose ID is before all others or after them.
    for shortcut in [0, 50] {
        let mut tree = Flat::default();
        chain(&mut tree, 1, 7);
        tree.put(group_record(group(7), &[group(8)]))
            .put(group_record(group(shortcut), &[group(8)]))
            .put(group_record(group(8), &[group(9)]))
            .put(group_record(group(9), &[]));
        // Without the short cut, group 9 is at the ninth level.
        tree.put(active(person(1), &[group(1)]));
        assert_eq!(groups_of(&tree, person(1)), Err(No::Limit));
        tree.put(active(person(1), &[group(1), group(shortcut)]));
        assert_eq!(groups_of(&tree, person(1)).unwrap().all.len(), 10);
        // Six more above it fill the eight levels, and a seventh is too many.
        tree.put(group_record(group(9), &[group(10)]));
        chain(&mut tree, 10, 5);
        assert_eq!(groups_of(&tree, person(1)).unwrap().all.len(), 15);
        chain(&mut tree, 10, 6);
        assert_eq!(groups_of(&tree, person(1)), Err(No::Limit));
    }
}

#[test]
fn a_circle_ends() {
    let mut tree = Flat::default();
    tree.put(group_record(group(1), &[group(2)]))
        .put(group_record(group(2), &[group(3), group(4)]))
        .put(group_record(group(3), &[group(1)]))
        .put(group_record(group(4), &[group(2), group(3)]))
        .put(active(person(1), &[group(1)]));
    let got = groups_of(&tree, person(1)).unwrap();
    assert_eq!(got.all, (1..=4).map(group).collect());
    assert!(got.is_or_is_in(&group(4)) && got.is_or_is_in(&person(1)));
    assert!(!got.is_or_is_in(&group(5)) && !got.is_or_is_in(&person(2)));
    let mut people = People::new(&tree);
    people.group(&group(3)).unwrap();
    people.group(&group(3)).unwrap();
    assert_eq!(people.groups().len(), 4);
    // Only the one that was named, with all above it, itself among them here.
    let named: Vec<_> = people.named_groups().collect();
    let all: BTreeSet<_> = (1..=4).map(group).collect();
    assert_eq!(named, [(&group(3), &all)]);
}

/// Each record is named once, however often it is met, and one past the bound
/// is `limit`.
#[test]
fn an_answer_rests_on_at_most_512_records() {
    assert_eq!(limits::DEPENDS, 512);
    let mut tree = Flat::default();
    // 1 person, 255 groups, and 256 above the first of these.
    let direct: Vec<_> = (0..255).map(group).collect();
    let above: Vec<_> = (1_000..1_256).map(group).collect();
    tree.put(active(person(1), &direct))
        .put(active(person(2), &direct));
    for id in direct.iter().chain(&above) {
        tree.put(group_record(*id, &[]));
    }
    tree.put(group_record(group(0), &above));
    let mut people = People::new(&tree);
    assert_eq!(people.subject(&person(1), LOOK).unwrap().all.len(), 511);
    assert_eq!(people.depends.len(), 512);
    // What is there already takes no more room.
    people.named(&person(1)).unwrap();
    people.group(&group(5)).unwrap();
    assert_eq!(people.depends.len(), 512);
    assert!(
        people
            .depends
            .contains(&Key::Principal(group(1_001)).path())
    );
    // One more person is one record too many.
    assert_eq!(people.named(&person(2)).err(), Some(No::Limit));
    // So is one more group.
    tree.put(group_record(group(1), &[group(2_000)]))
        .put(group_record(group(2_000), &[]));
    assert_eq!(groups_of(&tree, person(1)), Err(No::Limit));

    let mut depends = Depends::new();
    assert!(depends.is_empty());
    for n in 0..512 {
        depends.add(Key::Principal(person(n)).path()).unwrap();
    }
    depends.add(Key::Principal(person(3)).path()).unwrap();
    let more = Key::Principal(person(512)).path();
    assert_eq!(depends.add(more), Err(No::Limit));
    assert_eq!(depends.iter().len(), 512);
    assert!(depends.iter().is_sorted());
}

/// What the policy engine needs of everybody who was read.
#[test]
fn everybody_who_was_read_is_listed() {
    let mut tree = Flat::default();
    tree.put(active(person(1), &[group(1)]))
        .put(active(person(2), &[group(2)]))
        .put(principal(node(1), Kind::NODE, State::ACTIVE, &[]))
        .put(group_record(group(1), &[group(2)]))
        .put(group_record(group(2), &[]));
    let mut people = People::new(&tree);
    people.subject(&person(1), LOOK).unwrap();
    people.named(&person(2)).unwrap();
    people.node(&node(1)).unwrap();
    let mut kinds: Vec<_> = people.principals().map(|p| (p.id, p.kind.0)).collect();
    kinds.sort_unstable();
    let mut want = vec![(person(1), 1), (person(2), 1), (node(1), 3)];
    want.sort_unstable();
    assert_eq!(kinds, want);
    let groups: Vec<_> = people.groups().map(|(id, up)| (*id, up.to_vec())).collect();
    assert_eq!(groups, [(group(1), vec![group(2)]), (group(2), vec![])]);
    assert_eq!(people.depends.len(), 5);
    assert_eq!(node(1).class(), Class::NODE);
}
