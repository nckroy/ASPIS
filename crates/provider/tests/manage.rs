// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Accounts, groups and codes: what nobody may do, whatever policy says, and
//! what happens when somebody else changes the tree at the same time.

mod world;

use aspis_object_id::ObjectId;
use aspis_policy::{People, limits::GROUP_LEVELS};
use aspis_provider::{
    login::Refused,
    manage::NotDone,
    numbers::PEOPLE,
    numbers::SECOND,
    outside::{NotMade, Note},
    rows::{FIRST_PERSON, SLOT},
};
use aspis_tree::{
    Key,
    record::{self, Entry, PrincipalKind, PrincipalRecord, PrincipalState},
};
use world::{
    ADAS, BENS, Call, DAY, MINUTE, NEW, PAD, Stand, World, ada, administrators, helpers, tree,
};

fn join(stand: &mut Stand, who: &ObjectId, group: &ObjectId) -> Result<(), NotDone> {
    stand.call(|p| p.join(&ada(), who, group))
}

fn group(stand: &mut Stand, name: &str) -> ObjectId {
    stand.call(|p| p.create_group(&ada(), name)).unwrap()
}

/// Ben, who may manage people by policy, and is no administrator.
fn helper(stand: &mut Stand) -> ObjectId {
    let ben = stand.person("ben", BENS);
    join(stand, &ben, &helpers()).unwrap();
    ben
}

fn is_in(stand: &Stand, who: &ObjectId, group: &ObjectId) -> bool {
    let flat = stand.world.borrow().flat.clone();
    let mut people = People::new(&*flat);
    people.about(who).unwrap().all.contains(group)
}

#[test]
fn a_person_is_made_with_a_code() {
    let mut stand = Stand::founded(1);
    let made = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
    assert_eq!(stand.last_note(), Note::Made(made.person));
    let world = stand.world.borrow();
    let (id, state, groups) = world.named("ben").unwrap();
    assert_eq!(id, made.person);
    // Active at once, and in no group.
    assert_eq!((state, groups), (PrincipalState::ACTIVE, vec![]));
    let row = world.person(&id).unwrap();
    assert!(!row.pending && row.credential.is_none());
    let code = row.code.unwrap();
    assert_eq!(code.by, Some(ada().octets()));
    assert_eq!(code.ends.unwrap().seconds, made.ends);
    let hash: [u8; 32] = world::octets(&code.hash);
    assert_eq!(hash, made.code.hash(&id));
}

#[test]
fn a_name_is_ones_own_and_has_a_form() {
    let mut stand = Stand::founded(1);
    let mut make = |name: &str| stand.call(|p| p.create_person(&ada(), name)).map(|_| ());
    for bad in [
        "",
        "Ada",
        "a b",
        "-ada",
        "a horse on the third floor",
        &"x".repeat(64),
    ] {
        assert_eq!(make(bad), Err(NotDone::BadName), "{bad}");
    }
    assert_eq!(make("ada"), Err(NotDone::NameTaken));
    assert_eq!(make("ben"), Ok(()));
    assert_eq!(make("ben"), Err(NotDone::NameTaken));
    // A suspended person keeps the name, and a removed one doesn't.
    let ben = stand.world.borrow().named("ben").unwrap().0;
    stand.call(|p| p.suspend(&ada(), &ben)).unwrap();
    let done = stand.call(|p| p.create_person(&ada(), "ben"));
    assert_eq!(done.unwrap_err(), NotDone::NameTaken);
    stand.call(|p| p.remove_person(&ada(), &ben)).unwrap();
    let other = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
    assert_ne!(other.person, ben, "no ID comes twice");
    // His row is gone.
    assert!(stand.world.borrow().person(&ben).is_none());
}

#[test]
fn nothing_is_done_for_whom_policy_denies() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let eve = stand.person("eve", BENS);
    let some = group(&mut stand, "some");
    let world = &stand.world.clone();
    let before = (world.borrow().epoch, world.borrow().commits);
    let mut each = |why| {
        let done = [
            stand.call(|p| p.create_person(&ben, "new").map(|_| ())),
            stand.call(|p| p.make_code(&ben, &eve).map(|_| ())),
            stand.call(|p| p.suspend(&ben, &eve)),
            stand.call(|p| p.resume(&ben, &eve)),
            stand.call(|p| p.remove_person(&ben, &eve)),
            stand.call(|p| p.create_group(&ben, "new").map(|_| ())),
            stand.call(|p| p.remove_group(&ben, &some)),
            stand.call(|p| p.join(&ben, &eve, &some)),
            stand.call(|p| p.leave(&ben, &eve, &some)),
        ];
        assert_eq!(done, [Err(why); 9]);
    };
    each(NotDone::Denied);
    world.borrow_mut().tree_is_fresh = false;
    each(NotDone::Tree);
    world.borrow_mut().tree_is_fresh = true;
    world.borrow_mut().faults = 0;
    assert_eq!((world.borrow().epoch, world.borrow().commits), before);
}

/// Whoever may manage people by policy still can't touch an administrator,
/// their group, or a group in it, at any level.
#[test]
fn only_an_administrator_touches_one() {
    let mut stand = Stand::founded(1);
    let ben = helper(&mut stand);
    let eve = stand.person("eve", BENS);
    let (inner, outer) = (group(&mut stand, "inner"), group(&mut stand, "outer"));
    join(&mut stand, &outer, &administrators()).unwrap();
    join(&mut stand, &inner, &outer).unwrap();
    let carl = stand.person("carl", BENS);
    join(&mut stand, &carl, &inner).unwrap();
    let plain = group(&mut stand, "plain");
    let epoch = stand.world.borrow().epoch;
    let row = |stand: &Stand, who| format!("{:?}", stand.world.borrow().slot(who));
    let rows: Vec<_> = (0..4).map(|n| row(&stand, FIRST_PERSON + n)).collect();
    let refused = NotDone::NotAdministrator;
    for who in [ada(), carl] {
        assert_eq!(
            stand.call(|p| p.make_code(&ben, &who)).unwrap_err(),
            refused
        );
        assert_eq!(stand.call(|p| p.suspend(&ben, &who)), Err(refused));
        assert_eq!(stand.call(|p| p.resume(&ben, &who)), Err(refused));
        assert_eq!(stand.call(|p| p.remove_person(&ben, &who)), Err(refused));
        assert_eq!(stand.call(|p| p.join(&ben, &who, &plain)), Err(refused));
        assert_eq!(stand.call(|p| p.leave(&ben, &who, &inner)), Err(refused));
    }
    for which in [administrators(), outer, inner] {
        // Nobody makes themselves one either.
        for who in [eve, ben, plain] {
            assert_eq!(stand.call(|p| p.join(&ben, &who, &which)), Err(refused));
        }
        assert_eq!(stand.call(|p| p.remove_group(&ben, &which)), Err(refused));
        assert_eq!(stand.call(|p| p.leave(&ben, &inner, &which)), Err(refused));
    }
    assert_eq!(stand.world.borrow().epoch, epoch);
    let after: Vec<_> = (0..4).map(|n| row(&stand, FIRST_PERSON + n)).collect();
    assert_eq!(after, rows);
    // Everybody else is his to manage.
    assert_eq!(stand.call(|p| p.suspend(&ben, &eve)), Ok(()));
    assert_eq!(stand.call(|p| p.join(&ben, &eve, &plain)), Ok(()));
    // A suspended administrator is none any more, and still not his to touch.
    stand.call(|p| p.suspend(&ada(), &carl)).unwrap();
    assert_eq!(stand.call(|p| p.resume(&ben, &carl)), Err(refused));
    assert_eq!(
        stand.call(|p| p.make_code(&ben, &carl)).unwrap_err(),
        refused
    );
}

fn text(made: &aspis_provider::manage::Made) -> String {
    made.code.text().as_str().to_owned()
}

/// **Whoever made somebody's code can log in as them, so nobody becomes an
/// administrator with a helper's.** Ben manages people and is no
/// administrator. He keeps a code, or uses it himself, and waits until Ada
/// makes that person an administrator.
#[test]
fn a_helpers_code_makes_no_administrator() {
    // Whether Ben made the account or only a code for it, whether he used the
    // code, and whether the person comes with a group, whose own group it is.
    for case in 0..12 {
        let (makes_account, uses_it, how) = (case % 2 == 0, case / 2 % 2 == 0, case / 4);
        let mut stand = Stand::founded(1);
        let ben = helper(&mut stand);
        let (inner, outer) = (group(&mut stand, "inner"), group(&mut stand, "outer"));
        join(&mut stand, &inner, &outer).unwrap();
        let made = if makes_account {
            stand.call(|p| p.create_person(&ben, "carl")).unwrap()
        } else {
            let carl = stand.person("carl", BENS);
            stand.call(|p| p.make_code(&ben, &carl)).unwrap()
        };
        let (carl, kept) = (made.person, text(&made));
        let use_it = |stand: &mut Stand, code: &str| {
            let done = stand.call(|p| p.first_passphrase(&PAD, "carl", code, NEW));
            done.map(|_| ())
        };
        if uses_it {
            use_it(&mut stand, &kept).unwrap();
        }
        let (who, to) = match how {
            0 => (carl, administrators()),
            1 => {
                // Ben may do this: the group isn't the administrators' yet.
                stand.call(|p| p.join(&ben, &carl, &inner)).unwrap();
                (outer, administrators())
            }
            _ => {
                let eve = stand.person("eve", BENS);
                join(&mut stand, &eve, &inner).unwrap();
                join(&mut stand, &outer, &administrators()).unwrap();
                (carl, inner)
            }
        };
        // Suspended or not: they could be resumed.
        if case % 3 == 0 {
            stand.call(|p| p.suspend(&ada(), &carl)).unwrap();
        }
        let refused = Err(NotDone::NeedsNewCode(carl));
        assert_eq!(join(&mut stand, &who, &to), refused, "case {case}");
        assert!(!stand.world.borrow().is_administrator(&carl));
        // Another of Ben's is no better.
        let again = stand.call(|p| p.make_code(&ben, &carl)).unwrap();
        assert_eq!(join(&mut stand, &who, &to), refused, "case {case}");
        // Ada makes one, and then it goes. Ben's codes and passphrase are over.
        let adas = stand.call(|p| p.make_code(&ada(), &carl)).unwrap();
        assert_eq!(join(&mut stand, &who, &to), Ok(()), "case {case}");
        stand.call(|p| p.resume(&ada(), &carl)).unwrap();
        for old in [&kept, &text(&again)] {
            assert_eq!(use_it(&mut stand, old), Err(Refused::Wrong(0)));
        }
        assert!(stand.call(|p| p.log_in(&PAD, "carl", NEW)).is_err());
        assert_eq!(use_it(&mut stand, &text(&adas)), Ok(()));
        assert!(stand.world.borrow().is_administrator(&carl));
    }
}

/// The code of somebody who was an administrator when they made it, and isn't
/// any more, is no better than a helper's. Nor is no row at all.
#[test]
fn a_former_administrators_code_makes_none_either() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    join(&mut stand, &ben, &administrators()).unwrap();
    let made = stand.call(|p| p.create_person(&ben, "carl")).unwrap();
    stand.call(|p| p.suspend(&ada(), &ben)).unwrap();
    let carl = made.person;
    let refused = Err(NotDone::NeedsNewCode(carl));
    assert_eq!(join(&mut stand, &carl, &administrators()), refused);
    stand.call(|p| p.resume(&ada(), &ben)).unwrap();
    assert_eq!(join(&mut stand, &carl, &administrators()), Ok(()));
    let lost = tree::person(60);
    let record = world::person_record(lost, Some("lost"), PrincipalKind::PERSON, &[]);
    stand.tree(|tree| {
        tree.put(record);
    });
    let refused = Err(NotDone::NeedsNewCode(lost));
    assert_eq!(join(&mut stand, &lost, &administrators()), refused);
    stand.call(|p| p.make_code(&ada(), &lost)).unwrap();
    assert_eq!(join(&mut stand, &lost, &administrators()), Ok(()));
}

/// Ada makes Carl an administrator, and nobody hears whether it was done. If
/// Ben made a code for Carl now, the set would come after it.
#[test]
fn a_helper_makes_no_code_while_a_set_may_come_late() {
    let mut stand = Stand::founded(1);
    let ben = helper(&mut stand);
    let carl = stand.person("carl", BENS);
    stand.world.borrow_mut().loses = vec![None, None, Some(MINUTE / 2)];
    let done = join(&mut stand, &carl, &administrators());
    assert_eq!(done, Err(NotDone::Unfinished));
    let done = stand.call(|p| p.make_code(&ben, &carl));
    assert_eq!(done.unwrap_err(), NotDone::NotYet);
    stand.wait(2 * MINUTE);
    stand.settle();
    assert!(stand.world.borrow().is_administrator(&carl));
    let done = stand.call(|p| p.make_code(&ben, &carl));
    assert_eq!(done.unwrap_err(), NotDone::NotAdministrator);
}

/// The last administrator stays, by each of the ways in which they could go.
#[test]
fn the_last_administrator_stays() {
    let mut stand = Stand::founded(1);
    let last = Err(NotDone::LastAdministrator);
    let all = |stand: &mut Stand| {
        assert_eq!(stand.call(|p| p.suspend(&ada(), &ada())), last);
        assert_eq!(stand.call(|p| p.remove_person(&ada(), &ada())), last);
        assert_eq!(
            stand.call(|p| p.leave(&ada(), &ada(), &administrators())),
            last
        );
    };
    all(&mut stand);
    // **A second one who never logged in doesn't help:** the code ends, and
    // then nobody could log in.
    let ben = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
    join(&mut stand, &ben.person, &administrators()).unwrap();
    assert!(stand.world.borrow().is_administrator(&ben.person));
    all(&mut stand);
    // Once he has a passphrase she may go, and then he is the last.
    let code = ben.code.text().as_str().to_owned();
    stand
        .call(|p| p.first_passphrase(&PAD, "ben", &code, BENS))
        .unwrap();
    // Nobody takes Ben's passphrase away while Ada is suspended.
    assert_eq!(stand.call(|p| p.suspend(&ben.person, &ada())), Ok(()));
    let ben = ben.person;
    assert_eq!(stand.call(|p| p.suspend(&ben, &ben)), last);
    assert_eq!(stand.call(|p| p.remove_person(&ben, &ben)), last);
    assert_eq!(stand.call(|p| p.leave(&ben, &ben, &administrators())), last);
    assert_eq!(stand.call(|p| p.resume(&ben, &ada())), Ok(()));
    // Both are there. Ada makes a new code for Ben, which leaves her alone.
    assert!(stand.call(|p| p.make_code(&ada(), &ben)).is_ok());
    all(&mut stand);
}

/// A new code takes the passphrase of the one administrator who has one, if
/// somebody makes it who can't log in again themselves.
#[test]
fn a_new_code_leaves_somebody_who_can_log_in() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    join(&mut stand, &ben, &administrators()).unwrap();
    assert!(stand.call(|p| p.make_code(&ada(), &ben)).is_ok());
    // Ben is still an administrator, by a session from before. He makes one
    // for Ada.
    let done = stand.call(|p| p.make_code(&ben, &ada()));
    assert_eq!(done.unwrap_err(), NotDone::LastAdministrator);
    assert!(stand.call(|p| p.log_in(&PAD, "ada", ADAS)).is_ok());
    // Nobody makes one for themselves.
    let done = stand.call(|p| p.make_code(&ada(), &ada()));
    assert_eq!(done.unwrap_err(), NotDone::Yourself);
}

/// If nobody can log in any more, since the store lost what they do it with,
/// whoever still has a session may not take the last administrator away.
#[test]
fn the_last_administrator_stays_without_a_passphrase_too() {
    let mut stand = Stand::founded(1);
    stand.world.borrow_mut().store[FIRST_PERSON * SLOT..][..SLOT].fill(0xff);
    stand.restart();
    stand.settle();
    assert!(!stand.world.borrow().somebody_can_log_in());
    let last = Err(NotDone::LastAdministrator);
    assert_eq!(stand.call(|p| p.suspend(&ada(), &ada())), last);
    assert_eq!(stand.call(|p| p.remove_person(&ada(), &ada())), last);
    let done = stand.call(|p| p.leave(&ada(), &ada(), &administrators()));
    assert_eq!(done, last);
}

/// Ben suspends Ada, and nobody hears whether it was done. If Ada made a code
/// for Ben now and the set came afterwards, nobody could log in.
#[test]
fn no_code_for_an_administrator_while_a_set_may_come_late() {
    for restarts in [false, true] {
        let mut stand = Stand::founded(1);
        let ben = stand.person("ben", BENS);
        join(&mut stand, &ben, &administrators()).unwrap();
        let eve = stand.person("eve", BENS);
        // It comes after half a minute.
        stand.world.borrow_mut().loses = vec![None, None, Some(MINUTE / 2)];
        let done = stand.call(|p| p.suspend(&ben, &ada()));
        assert_eq!(done, Err(NotDone::Unfinished));
        if restarts {
            stand.restart();
            stand.settle();
        }
        let done = stand.call(|p| p.make_code(&ada(), &ben));
        assert_eq!(done.unwrap_err(), NotDone::NotYet);
        // For others it makes no difference.
        assert!(stand.call(|p| p.make_code(&ada(), &eve)).is_ok());
        stand.wait(2 * MINUTE);
        stand.settle();
        assert!(!stand.world.borrow().is_administrator(&ada()));
        assert!(stand.world.borrow().somebody_can_log_in());
        // Now it can be done, and Ben is the last.
        assert!(stand.call(|p| p.make_code(&ben, &ada())).is_ok());
        let done = stand.call(|p| p.suspend(&ben, &ben));
        assert_eq!(done, Err(NotDone::LastAdministrator));
    }
}

/// The same if the node goes on with an old tree, as it may for ten minutes.
/// Ben suspends Ada, the set is stored, and no answer comes, nor any newer
/// tree. **A minute later nothing is known yet,** and Ada looks like an
/// administrator who can log in.
#[test]
fn an_old_tree_does_not_tell_what_became_of_a_set() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    join(&mut stand, &ben, &administrators()).unwrap();
    stand.call(|p| p.join(&ada(), &ben, &helpers())).unwrap();
    {
        let mut world = stand.world.borrow_mut();
        world.falls_behind();
        // It is stored after a second, and nobody hears it.
        world.loses = vec![Some(SECOND), None, None];
    }
    let done = stand.call(|p| p.suspend(&ben, &ada()));
    assert_eq!(done, Err(NotDone::Unfinished));
    assert!(!stand.world.borrow().is_administrator(&ada()));
    let begin = stand.world.borrow().now;
    let mut asked = 0;
    while stand.world.borrow().now.since(begin) < 15 * MINUTE {
        let done = stand.call(|p| p.make_code(&ada(), &ben));
        let why = done.unwrap_err();
        assert!([NotDone::NotYet, NotDone::Tree].contains(&why), "{why:?}");
        asked += u32::from(why == NotDone::NotYet);
        assert!(stand.world.borrow().somebody_can_log_in());
        stand.wait(20 * SECOND);
        stand.settle();
    }
    assert!(asked > 20, "{asked}");
    // The service answers again. Now it is known, and Ada is no administrator
    // any more, whatever policy lets her do.
    stand.world.borrow_mut().behind = None;
    stand.settle();
    let done = stand.call(|p| p.make_code(&ada(), &ben));
    assert_eq!(done.unwrap_err(), NotDone::Denied);
    assert!(stand.call(|p| p.make_code(&ben, &ada())).is_ok());
}

/// Nor does it tell that somebody was never made: their row stays until it is
/// known, or they would be there without one.
#[test]
fn an_old_tree_erases_nobody() {
    let mut stand = Stand::founded(1);
    {
        let mut world = stand.world.borrow_mut();
        world.falls_behind();
        world.loses = vec![Some(SECOND), None, None];
    }
    let done = stand.call(|p| p.create_person(&ada(), "ben"));
    assert_eq!(done.unwrap_err(), NotDone::Unfinished);
    assert!(stand.world.borrow().named("ben").is_some());
    for _ in 0..30 {
        stand.wait(20 * SECOND);
        stand.settle();
        assert_eq!(stand.world.borrow().people().len(), 2);
    }
    stand.calm();
    stand.is_sound();
}

/// The same through groups: a group that leaves the administrators takes all
/// its people with it.
#[test]
fn a_group_does_not_take_the_last_administrator_along() {
    let mut stand = Stand::founded(1);
    let inner = group(&mut stand, "inner");
    join(&mut stand, &inner, &administrators()).unwrap();
    join(&mut stand, &ada(), &inner).unwrap();
    let leave = |stand: &mut Stand, who, from| stand.call(|p| p.leave(&ada(), &who, &from));
    assert_eq!(leave(&mut stand, ada(), administrators()), Ok(()));
    let last = Err(NotDone::LastAdministrator);
    assert_eq!(leave(&mut stand, inner, administrators()), last);
    assert_eq!(leave(&mut stand, ada(), inner), last);
    let done = stand.call(|p| p.remove_group(&ada(), &administrators()));
    assert_eq!(done, Err(NotDone::Needed));
}

#[test]
fn a_group_is_never_in_itself() {
    let mut stand = Stand::founded(1);
    let groups: Vec<_> = (0..5)
        .map(|n| group(&mut stand, &format!("g{n}")))
        .collect();
    for two in groups.windows(2) {
        join(&mut stand, &two[0], &two[1]).unwrap();
    }
    // The first is in the last, over four steps.
    for (n, below) in groups.iter().enumerate() {
        for above in &groups[..=n] {
            let done = join(&mut stand, below, above);
            assert_eq!(done, Err(NotDone::Circle), "{n}");
        }
    }
    // Two sets make a circle if the second doesn't see the first. This one
    // comes in between, so what was checked is checked again.
    let (a, b) = (group(&mut stand, "a"), group(&mut stand, "b"));
    stand.world.borrow_mut().before_submit = Some(Box::new(move |world| {
        world.tree_now().put(world::group_record(b, "b", &[a]));
    }));
    assert_eq!(join(&mut stand, &a, &b), Err(NotDone::Circle));
}

#[test]
fn nobody_has_more_levels_above_them_than_count() {
    let mut stand = Stand::founded(1);
    let groups: Vec<_> = (0..=GROUP_LEVELS)
        .map(|n| group(&mut stand, &format!("g{n}")))
        .collect();
    let ben = stand.person("ben", BENS);
    join(&mut stand, &ben, &groups[0]).unwrap();
    // Eight levels are above Ben then.
    for two in groups[..GROUP_LEVELS].windows(2) {
        join(&mut stand, &two[0], &two[1]).unwrap();
    }
    assert!(is_in(&stand, &ben, &groups[GROUP_LEVELS - 1]));
    // One more on top is too much for him, though not for that group.
    let done = join(&mut stand, &groups[GROUP_LEVELS - 1], &groups[GROUP_LEVELS]);
    assert_eq!(done, Err(NotDone::TooDeep));
    // Without him it is right, and then he can't come back.
    stand.call(|p| p.leave(&ada(), &ben, &groups[0])).unwrap();
    join(&mut stand, &groups[GROUP_LEVELS - 1], &groups[GROUP_LEVELS]).unwrap();
    assert_eq!(join(&mut stand, &ben, &groups[0]), Err(NotDone::TooDeep));
    join(&mut stand, &ben, &groups[1]).unwrap();
}

#[test]
fn only_an_empty_group_is_removed() {
    let mut stand = Stand::founded(1);
    let (outer, inner) = (group(&mut stand, "outer"), group(&mut stand, "inner"));
    let ben = stand.person("ben", BENS);
    let remove = |stand: &mut Stand, id| stand.call(|p| p.remove_group(&ada(), &id));
    join(&mut stand, &inner, &outer).unwrap();
    join(&mut stand, &ben, &inner).unwrap();
    assert_eq!(remove(&mut stand, outer), Err(NotDone::HasMembers));
    assert_eq!(remove(&mut stand, inner), Err(NotDone::HasMembers));
    // A suspended member is one too.
    stand.call(|p| p.suspend(&ada(), &ben)).unwrap();
    assert_eq!(remove(&mut stand, inner), Err(NotDone::HasMembers));
    stand.call(|p| p.leave(&ada(), &ben, &inner)).unwrap();
    // Somebody joins between the look and the set.
    stand.world.borrow_mut().before_submit = Some(Box::new(move |world| {
        let record = world::person_record(ben, Some("ben"), PrincipalKind::PERSON, &[inner]);
        world.tree_now().put(record);
    }));
    assert_eq!(remove(&mut stand, inner), Err(NotDone::HasMembers));
    stand.call(|p| p.leave(&ada(), &ben, &inner)).unwrap();
    assert_eq!(remove(&mut stand, inner), Ok(()));
    assert_eq!(remove(&mut stand, inner), Ok(()), "asked again");
    assert_eq!(remove(&mut stand, outer), Ok(()));
    assert_eq!(join(&mut stand, &ben, &inner), Err(NotDone::NotAGroup));
}

#[test]
fn a_group_name_is_its_own() {
    let mut stand = Stand::founded(1);
    group(&mut stand, "Third floor, left");
    let mut make = |name: &str| stand.call(|p| p.create_group(&ada(), name)).map(|_| ());
    assert_eq!(make("Third floor, left"), Err(NotDone::NameTaken));
    assert_eq!(make("administrators"), Err(NotDone::NameTaken));
    for bad in ["", "a\nb", &"x".repeat(256)] {
        assert_eq!(make(bad), Err(NotDone::BadName));
    }
    // A person's name is no group's.
    assert_eq!(make("ada"), Ok(()));
}

#[test]
fn asking_again_changes_nothing() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let some = group(&mut stand, "some");
    join(&mut stand, &ben, &some).unwrap();
    stand.call(|p| p.suspend(&ada(), &ben)).unwrap();
    let epoch = stand.world.borrow().epoch;
    assert_eq!(join(&mut stand, &ben, &some), Ok(()));
    assert_eq!(stand.call(|p| p.suspend(&ada(), &ben)), Ok(()));
    let other = group(&mut stand, "other");
    assert_eq!(stand.call(|p| p.leave(&ada(), &ben, &other)), Ok(()));
    assert_eq!(stand.world.borrow().epoch, epoch + 1);
    stand.call(|p| p.remove_person(&ada(), &ben)).unwrap();
    assert_eq!(stand.call(|p| p.remove_person(&ada(), &ben)), Ok(()));
    assert_eq!(stand.world.borrow().epoch, epoch + 2);
}

/// A person's own time until the lock outlasts each change of their record:
/// only they set it, and nobody's order may take it away. It is a shorter
/// time than the realm's, so losing it would leave a screen open for longer.
#[test]
fn a_persons_own_lock_is_kept() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let some = group(&mut stand, "some");
    let path = Key::Principal(ben).path();
    let lock = |stand: &Stand| {
        let flat = stand.world.borrow().flat.clone();
        match record::check(&path, &flat.records[&path]) {
            Ok(Entry::Principal(found)) => found.lock_s,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(lock(&stand), None, "a new person has none");
    stand.tree(|tree| {
        let was = tree.records[&path].clone();
        let Ok(Entry::Principal(person)) = record::decode(&was) else {
            panic!("no person")
        };
        tree.put(world::entry(&Entry::Principal(PrincipalRecord {
            lock_s: Some(300),
            ..person
        })));
    });
    let epoch = stand.world.borrow().epoch;
    join(&mut stand, &ben, &some).unwrap();
    assert_eq!(lock(&stand), Some(300), "joined");
    stand.call(|p| p.suspend(&ada(), &ben)).unwrap();
    assert_eq!(lock(&stand), Some(300), "suspended");
    stand.call(|p| p.resume(&ada(), &ben)).unwrap();
    assert_eq!(lock(&stand), Some(300), "resumed");
    stand.call(|p| p.leave(&ada(), &ben, &some)).unwrap();
    assert_eq!(lock(&stand), Some(300), "left");
    assert_eq!(stand.world.borrow().epoch, epoch + 4, "each was a change");
    stand.call(|p| p.make_code(&ada(), &ben)).unwrap();
    assert_eq!(lock(&stand), Some(300), "a new code");
}

#[test]
fn what_is_not_there_is_named() {
    let mut stand = Stand::founded(1);
    let (nobody, no_group) = (tree::person(99), tree::group(99));
    let service = world::program();
    for who in [nobody, service, helpers()] {
        let not = NotDone::NotAPerson;
        assert_eq!(stand.call(|p| p.make_code(&ada(), &who)).unwrap_err(), not);
        assert_eq!(stand.call(|p| p.suspend(&ada(), &who)), Err(not));
        assert_eq!(stand.call(|p| p.remove_person(&ada(), &who)), Err(not));
    }
    assert_eq!(
        join(&mut stand, &nobody, &helpers()),
        Err(NotDone::NotAPerson)
    );
    assert_eq!(
        join(&mut stand, &service, &helpers()),
        Err(NotDone::NotAPerson)
    );
    assert_eq!(
        join(&mut stand, &no_group, &helpers()),
        Err(NotDone::NotAGroup)
    );
    for which in [no_group, ada(), service] {
        assert_eq!(join(&mut stand, &ada(), &which), Err(NotDone::NotAGroup));
        let done = stand.call(|p| p.remove_group(&ada(), &which));
        assert_eq!(done, Err(NotDone::NotAGroup));
    }
}

/// Another set may always come first, and then the provider gives up, without
/// anything half done.
#[test]
fn others_who_always_come_first_end_it() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.world.borrow_mut().others_always = true;
    let done = stand.call(|p| p.suspend(&ada(), &ben));
    assert_eq!(done, Err(NotDone::Authorization));
    let done = stand.call(|p| p.create_person(&ada(), "eve"));
    assert_eq!(done.unwrap_err(), NotDone::Authorization);
    let world = stand.world.borrow();
    assert!(world.named("eve").is_none());
    assert_eq!(world.people().len(), 2);
}

/// One other set is no reason to refuse.
#[test]
fn a_set_that_comes_first_is_no_reason_to_refuse() {
    let mut stand = Stand::founded(1);
    stand.world.borrow_mut().before_submit = Some(Box::new(World::somebody_else));
    let made = stand.call(|p| p.create_person(&ada(), "ben"));
    assert!(made.is_ok());
    // But two people never get one name.
    stand.world.borrow_mut().before_submit = Some(Box::new(|world| {
        let id = tree::person(70);
        let record = world::person_record(id, Some("eve"), PrincipalKind::PERSON, &[]);
        world.tree_now().put(record);
    }));
    let done = stand.call(|p| p.create_person(&ada(), "eve"));
    assert_eq!(done.unwrap_err(), NotDone::NameTaken);
    assert_eq!(stand.world.borrow().people().len(), 2);
}

/// If nobody knows whether the tree has the person, the row stays until that
/// is known: the set may come late.
#[test]
fn a_person_who_comes_late_has_a_row() {
    for comes in [false, true] {
        let mut stand = Stand::founded(1);
        // The set is sent three times, and all answers are lost.
        stand.world.borrow_mut().loses = if comes {
            [None, None, Some(MINUTE / 2)].to_vec()
        } else {
            [None; 3].to_vec()
        };
        let done = stand.call(|p| p.create_person(&ada(), "ben"));
        assert_eq!(done.unwrap_err(), NotDone::Unfinished);
        assert_eq!(stand.world.borrow().people().len(), 2);
        stand.settle();
        assert_eq!(stand.world.borrow().people().len(), 2, "not yet");
        stand.wait(MINUTE / 2);
        stand.settle();
        stand.wait(MINUTE);
        stand.settle();
        let world = stand.world.borrow();
        assert_eq!(world.named("ben").is_some(), comes);
        assert_eq!(world.people().len(), 1 + usize::from(comes));
        assert!(world.people().iter().all(|(_, row)| !row.pending));
    }
}

#[test]
fn there_is_room_for_so_many_people() {
    let mut world = World::new(1);
    // All slots but one are damaged, and so not free.
    for n in FIRST_PERSON + 1..FIRST_PERSON + PEOPLE - 1 {
        let at = n * aspis_provider::rows::SLOT;
        world.store[at] = 0xff;
    }
    let mut stand = Stand::over(world, aspis_seal::SealCost::weak_for_tests());
    assert!(stand.call(|p| p.create_person(&ada(), "ben")).is_ok());
    let epoch = stand.world.borrow().epoch;
    let done = stand.call(|p| p.create_person(&ada(), "eve"));
    assert_eq!(done.unwrap_err(), NotDone::TooManyPeople);
    assert_eq!(stand.world.borrow().epoch, epoch);
}

/// Somebody whose row was lost gets a new one with a new code.
#[test]
fn somebody_without_a_row_gets_a_code() {
    let mut stand = Stand::founded(1);
    let lost = tree::person(60);
    let record = world::person_record(lost, Some("lost"), PrincipalKind::PERSON, &[]);
    stand.tree(|tree| {
        tree.put(record);
    });
    let made = stand.call(|p| p.make_code(&ada(), &lost)).unwrap();
    let code = made.code.text().as_str().to_owned();
    let opened = stand.call(|p| p.first_passphrase(&PAD, "lost", &code, NEW));
    assert_eq!(opened.unwrap().person, lost);
}

/// Zeros aren't random, and make no code.
#[test]
fn a_code_needs_random_octets() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let store = stand.world.borrow().store.clone();
    for (fails, is_empty) in [(true, false), (false, true)] {
        let mut world = stand.world.borrow_mut();
        (world.random_fails, world.random_is_empty) = (fails, is_empty);
        drop(world);
        let done = stand.call(|p| p.make_code(&ada(), &ben));
        assert_eq!(done.unwrap_err(), NotDone::Entropy);
        let done = stand.call(|p| p.create_person(&ada(), "eve"));
        assert_eq!(done.unwrap_err(), NotDone::Entropy);
    }
    assert!(stand.world.borrow().store == store);
}

#[test]
fn a_code_needs_a_date() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.world.borrow_mut().date = None;
    let done = stand.call(|p| p.make_code(&ada(), &ben));
    assert_eq!(done.unwrap_err(), NotDone::NoDate);
    let done = stand.call(|p| p.create_person(&ada(), "eve"));
    assert_eq!(done.unwrap_err(), NotDone::NoDate);
    assert!(stand.call(|p| p.log_in(&PAD, "ben", BENS)).is_ok());
}

/// Somebody else removes a person. Their row goes too.
#[test]
fn the_row_of_somebody_who_was_removed_elsewhere_goes() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.tree(|tree| {
        tree.revoke_id(&ben);
    });
    stand.wait(DAY);
    stand.settle();
    assert!(stand.world.borrow().person(&ben).is_none());
}

/// A refusal by the authorization service of what was checked here is a fault
/// of one of the two, and is said so.
#[test]
fn what_the_service_refuses_is_named() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.world.borrow_mut().refuses = Some(NotMade::Fault);
    let done = stand.call(|p| p.suspend(&ada(), &ben));
    assert_eq!(done, Err(NotDone::Internal));
    stand.world.borrow_mut().refuses = Some(NotMade::NoSpace);
    let done = stand.call(|p| p.suspend(&ada(), &ben));
    assert_eq!(done, Err(NotDone::NoSpace));
    stand.world.borrow_mut().refuses = None;
    let (done, calls) = stand.watch(|p| p.suspend(&ada(), &ben));
    assert_eq!(done, Ok(()));
    assert_eq!(calls.iter().filter(|c| **c == Call::Submit).count(), 1);
}
