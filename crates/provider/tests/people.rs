// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `logins`, `accounts` and `me`: who sees what, and in which pages.
//!
//! **The decision point here is a stand-in,** which answers as the policies of
//! `aspis.people` will. Step L6b of the login's plan writes and tests the real
//! texts.

mod world;

use aspis_interfaces::aspis::people::v1::types::AccountState;
use aspis_object_id::ObjectId;
use aspis_provider::{
    actions,
    numbers::{OWN_LOGINS, PAGE},
    people::{Me, NotShown},
};
use aspis_tree::record::PrincipalKind;
use world::{ADAS, BENS, Call, DAY, Fault, NOW, PAD, Stand, ada, administrators, helpers, tree};

fn me(stand: &mut Stand, who: &ObjectId) -> Result<Me, NotShown> {
    stand.call(|p| p.me(who, None))
}

#[test]
fn somebody_who_is_no_administrator_sees_only_themselves() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap();
    assert_eq!(
        stand.call(|p| p.logins(&ben, 0)).unwrap_err(),
        NotShown::Denied
    );
    let accounts = stand.call(|p| p.accounts(&ben, None));
    assert_eq!(accounts.unwrap_err(), NotShown::Denied);
    let seen = me(&mut stand, &ben).unwrap();
    assert_eq!((seen.person, seen.name.as_deref()), (ben, Some("ben")));
    assert_eq!((seen.logins.len(), seen.groups.len()), (1, 0));
    let shown = format!("{seen:?}");
    assert!(!shown.contains("ada") && !shown.contains(&ada().to_string()));

    // Ada sees both, and in `me` herself alone.
    let (accounts, more) = stand.call(|p| p.accounts(&ada(), None)).unwrap();
    let names: Vec<_> = accounts.iter().map(|a| a.name.as_deref()).collect();
    assert_eq!((names, more), (vec![Some("ada"), Some("ben")], false));
    let (logins, more) = stand.call(|p| p.logins(&ada(), 0)).unwrap();
    assert_eq!((logins.len(), more), (2, None));
    let seen = me(&mut stand, &ada()).unwrap();
    assert_eq!((seen.person, seen.logins.len()), (ada(), 1));
    assert_eq!(seen.groups.len(), 1);
    assert_eq!(seen.groups[0].group, administrators());
    assert_eq!(seen.groups[0].name, "administrators");
}

/// Each asks the decision point for its own action, and an answer that
/// doesn't come is no yes.
#[test]
fn each_asks_for_its_own_action() {
    let mut stand = Stand::founded(1);
    let who = ada();
    let (_, calls) = stand.watch(|p| p.logins(&who, 0));
    assert_eq!(calls, [Call::May("aspis.people/1/logins")]);
    let (_, calls) = stand.watch(|p| p.accounts(&who, None));
    assert_eq!(calls, [Call::May("aspis.people/1/accounts")]);
    let (_, calls) = stand.watch(|p| p.me(&who, None));
    assert_eq!(calls, [Call::May("aspis.people/1/me")]);
    assert_eq!(actions::MANAGE, "aspis.people/1/manage");
    for n in 0..3 {
        stand.world.borrow_mut().fault_in = Some((0, Fault::Refused));
        let done = stand.call(|p| match n {
            0 => p.logins(&who, 0).map(|_| ()),
            1 => p.accounts(&who, None).map(|_| ()),
            _ => p.me(&who, None).map(|_| ()),
        });
        assert_eq!(done, Err(NotShown::NoDecision));
    }
    stand.world.borrow_mut().tree_is_fresh = false;
    assert_eq!(me(&mut stand, &who).unwrap_err(), NotShown::Tree);
    stand.restart();
    assert_eq!(me(&mut stand, &who).unwrap_err(), NotShown::Start);
}

#[test]
fn an_account_waits_until_its_code_is_used() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let made = stand.call(|p| p.create_person(&ada(), "eve")).unwrap();
    let state = |stand: &mut Stand, who| {
        let (accounts, _) = stand.call(|p| p.accounts(&ada(), None)).unwrap();
        accounts.iter().find(|a| a.person == who).unwrap().state
    };
    assert_eq!(state(&mut stand, ben), AccountState::ACTIVE);
    assert_eq!(state(&mut stand, made.person), AccountState::WAITING);
    stand.call(|p| p.make_code(&ada(), &ben)).unwrap();
    assert_eq!(state(&mut stand, ben), AccountState::WAITING);
    stand.call(|p| p.suspend(&ada(), &ben)).unwrap();
    assert_eq!(state(&mut stand, ben), AccountState::SUSPENDED);
    // Who was removed is in no list.
    stand.call(|p| p.remove_person(&ada(), &ben)).unwrap();
    let (accounts, _) = stand.call(|p| p.accounts(&ada(), None)).unwrap();
    assert!(accounts.iter().all(|a| a.person != ben));
    // Somebody without a row waits as well.
    let lost = tree::person(60);
    let record = world::person_record(lost, Some("lost"), PrincipalKind::PERSON, &[]);
    stand.tree(|tree| {
        tree.put(record);
    });
    assert_eq!(state(&mut stand, lost), AccountState::WAITING);
}

#[test]
fn accounts_come_in_pages() {
    let mut stand = Stand::founded(1);
    stand.tree(|tree| {
        for n in 0..150 {
            let kind = match n % 3 {
                0 => PrincipalKind::SERVICE,
                _ => PrincipalKind::PERSON,
            };
            let name = format!("p{n}");
            let id = tree::person(100 + n);
            tree.put(world::person_record(id, Some(&name), kind, &[]));
        }
    });
    let (mut all, mut after, mut pages) = (Vec::new(), None, 0);
    while pages < 10 {
        pages += 1;
        let (page, more) = stand.call(|p| p.accounts(&ada(), after.as_ref())).unwrap();
        assert!(page.len() <= PAGE && (page.len() == PAGE || !more));
        all.extend(page.iter().map(|a| a.person));
        after = all.last().copied();
        if !more {
            break;
        }
    }
    assert_eq!((all.len(), pages), (101, 2));
    assert!(all.is_sorted() && all.windows(2).all(|w| w[0] != w[1]));
}

#[test]
fn logins_come_in_pages_and_without_their_numbers() {
    let mut stand = Stand::founded(1);
    stand.call(|p| p.gone(PAD.client));
    let mut numbers = Vec::new();
    for n in 0..5 {
        let name = format!("user{n}");
        stand.person(&name, BENS);
        for _ in 0..OWN_LOGINS {
            let opened = stand.call(|p| p.log_in(&PAD, &name, BENS)).unwrap();
            numbers.push(opened.login);
        }
        stand.settle();
    }
    let (first, more) = stand.call(|p| p.logins(&ada(), 0)).unwrap();
    assert_eq!(first.len(), PAGE);
    let after = more.unwrap();
    // One that is logged out in between moves nobody to another page.
    stand.call(|p| p.log_out(&PAD, numbers[3]));
    let (second, more) = stand.call(|p| p.logins(&ada(), after)).unwrap();
    assert_eq!((second.len(), more), (5 * OWN_LOGINS - PAGE, None));
    assert_eq!(second.last().unwrap().name.as_deref(), Some("user4"));
    assert!(first[0].since.unwrap() >= NOW);
    // What `more` says isn't what a program has for a login.
    assert!(!numbers.contains(&after));
    // Those that are over aren't shown.
    stand.wait(DAY);
    assert_eq!(stand.call(|p| p.logins(&ada(), 0)).unwrap().0, []);
    stand.world.borrow_mut().date = None;
    stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap();
    let (logins, _) = stand.call(|p| p.logins(&ada(), 0)).unwrap();
    assert_eq!((logins.len(), logins[0].since), (1, None));
}

#[test]
fn nobody_is_shown_as_logged_in_who_is_not_active() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap();
    stand.tree(|tree| {
        tree.revoke_id(&ben);
    });
    let (logins, _) = stand.call(|p| p.logins(&ada(), 0)).unwrap();
    assert!(logins.iter().all(|login| login.person != ben));
}

#[test]
fn ones_own_groups_come_in_pages() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let groups: Vec<_> = (100..170).map(tree::group).collect();
    stand.tree(|tree| {
        for group in &groups {
            tree.put(world::group_record(
                *group,
                &format!("g{group}"),
                &[helpers()],
            ));
        }
        tree.put(world::person_record(
            ben,
            Some("ben"),
            PrincipalKind::PERSON,
            &groups,
        ));
    });
    let (mut all, mut after) = (Vec::new(), None);
    for page in 0..3 {
        let seen = stand.call(|p| p.me(&ben, after.as_ref())).unwrap();
        all.extend(seen.groups.iter().map(|g| g.group));
        after = all.last().copied();
        assert_eq!(seen.more, page < 2);
    }
    // Only those that he is directly in.
    assert_eq!(all, groups);
}

#[test]
fn a_service_is_nobody() {
    let mut stand = Stand::founded(1);
    let program = world::program();
    assert_eq!(me(&mut stand, &program), Err(NotShown::NotAPerson));
}
