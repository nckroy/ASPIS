// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **Both sides in one model:** nodes with the real state machine and key
//! service, and the realm's real registry, CA, authorization service and key
//! service. What a node hears here is what the registry decided, never a
//! test's word.

#[path = "../../ceremony/tests/common/mod.rs"]
mod common;
mod life;

use aspis_node_identity::{Problem, State, Stored, outside::Refusal};
use aspis_object_id::{Uuid, well_known::node_object};
use aspis_registry::{
    admin::Error,
    history::{Suspension, Warning},
};
use aspis_tree::record::PrincipalState;
use life::{
    machine::{Machine, Off},
    model::Bound,
    realm::{DAY, MADE},
    world::{FATES, World},
};

/// The hash of the key that the node signs with.
fn key(m: &Machine) -> [u8; 32] {
    let stored = Stored::decode(m.at().record.as_ref().unwrap()).unwrap();
    stored.current.unwrap().key_hash
}

/// An administrator's call, at the machine's date.
fn at_the_registry<T>(m: &mut Machine, act: impl FnOnce(&mut World) -> T) -> T {
    let date = m.date();
    m.at().realm.with(date, act)
}

fn state(m: &mut Machine, node: Uuid) -> Option<PrincipalState> {
    at_the_registry(m, |world| world.node_state(node))
}

/// The other machine meets the realm as this one left it.
fn hand_over(from: &Machine, to: &Machine) {
    std::mem::swap(&mut from.at().realm, &mut to.at().realm);
}

/// Two machines at one realm, each at its own time, until `done`. The realm is
/// with the first one before and after.
fn both(
    what: &str,
    first: &mut Machine,
    second: &mut Machine,
    mut done: impl FnMut(&mut Machine, &mut Machine) -> bool,
) {
    let mut bound = Bound::new(20_000, 60);
    while !done(first, second) {
        bound.step();
        if first.now() <= second.now() {
            first.turn();
        } else {
            hand_over(first, second);
            second.turn();
            hand_over(first, second);
        }
        assert_eq!(first.crashes + second.crashes, 0, "{what}");
    }
}

/// Another machine from a copy of this one's disk. Its searches find other
/// keys.
fn copy_of(m: &Machine) -> Machine {
    let mut off = m.off();
    off.found += 8;
    Machine::start_from(off, 99)
}

/// **Two running machines have one identity, and the registry stops both.**
/// The administrator chooses one of them, and the other one stays out.
#[test]
fn two_machines_until_an_administrator_decides() {
    let mut one = Machine::member(31);
    one.until("settled", Machine::is_settled);
    let node = one.uuid();
    let mut two = copy_of(&one);
    let suspended = Some(Problem::Ca(Refusal::Suspended));
    both("one is stopped", &mut one, &mut two, |a, b| {
        a.problem() == suspended || b.problem() == suspended
    });
    // Its peers read the same tree, and refuse the other one's certificate.
    for m in [&mut one, &mut two] {
        for _ in 0..3 {
            m.node.refused();
        }
    }
    both("both are stopped", &mut one, &mut two, |a, b| {
        a.problem() == suspended && b.problem() == suspended
    });
    assert_eq!(state(&mut one, node), Some(PrincipalState::SUSPENDED));
    // It took one renewal of each, and another one of the first.
    let had = one.certificates();
    assert!((3..=5).contains(&had), "{had} certificates");

    // Nobody gets anything while nobody decides.
    let end = one.date() + 3 * 3_600;
    both("three hours", &mut one, &mut two, |a, b| {
        a.date() > end && b.date() > end
    });
    assert_eq!(one.certificates(), had);
    assert_eq!(
        (one.state(), two.state()),
        (State::Returning, State::Returning)
    );

    let admin = MADE.ids.administrator;
    let (_, shown) = at_the_registry(&mut one, |world| {
        world.with(|r| r.node(node)).unwrap().unwrap()
    });
    assert_eq!(shown.why, Some(Suspension::TWO_MACHINES));
    // The screen of the second one shows its key, and the registry knows it.
    let chosen = key(&two);
    assert_ne!(chosen, key(&one));
    assert!(shown.keys.iter().any(|known| known.key.iter().eq(chosen)));
    at_the_registry(&mut one, |world| {
        world
            .with(|r| r.resume(admin, node, &chosen))
            .unwrap()
            .unwrap()
    });
    hand_over(&one, &two);
    two.until("the chosen one is back", Machine::is_settled);
    hand_over(&one, &two);
    let refused = Some(Problem::Ca(Refusal::Refused));
    both("the other one is refused", &mut one, &mut two, |a, _| {
        a.problem() == refused
    });
    // The chosen one renews.
    let had = one.certificates();
    hand_over(&one, &two);
    two.until("a renewal", |m| {
        assert_eq!(m.state(), State::Member);
        m.certificates() == had + 1 && m.is_settled()
    });
    hand_over(&one, &two);
    let (_, shown) = at_the_registry(&mut one, |world| {
        world.with(|r| r.node(node)).unwrap().unwrap()
    });
    assert_ne!(shown.row.warning.0 & Warning::REFUSED.0, 0);
}

/// A disk that was restored from a copy, whose machine is gone. It goes on by
/// itself, and the registry says that something is odd.
#[test]
fn a_restored_disk() {
    let mut m = Machine::member(32);
    m.until("settled", Machine::is_settled);
    let node = m.uuid();
    let old = copy_of(&m);
    m.until("a renewal", |m| m.certificates() == 2 && m.is_settled());
    let mut back = old;
    hand_over(&m, &back);
    let gone = m.now();
    drop(m);
    back.at().world.sim().now = gone;
    back.until("settled again", |m| m.certificates() == 3 && m.is_settled());
    assert_eq!(state(&mut back, node), Some(PrincipalState::ACTIVE));
    let (_, shown) = at_the_registry(&mut back, |world| {
        world.with(|r| r.node(node)).unwrap().unwrap()
    });
    assert_ne!(shown.row.warning.0 & Warning::OTHER_KEY.0, 0);
}

/// An administrator removes the node. A person at it takes a new identity, and
/// the registry knows which node it was.
#[test]
fn a_removed_node_and_its_new_identity() {
    let mut m = Machine::member(33);
    m.until("settled", Machine::is_settled);
    let (old, admin) = (m.uuid(), MADE.ids.administrator);
    let id = node_object(old).unwrap();
    at_the_registry(&mut m, |world| {
        world.with(|r| r.revoke(admin, id)).unwrap().unwrap()
    });
    m.until("the word", |m| {
        m.problem() == Some(Problem::Ca(Refusal::Removed))
    });
    let again = at_the_registry(&mut m, |world| {
        world.with(|r| r.admit(admin, old, "again", 7)).unwrap()
    });
    assert_eq!(again, Err(Error::Removed));

    assert_eq!(m.node.start_over(&old), Ok(()));
    m.restart(60);
    let new = m.uuid();
    assert_ne!(new, old);
    m.join();
    m.until("asking", |m| {
        m.problem() == Some(Problem::Ca(Refusal::NotApproved))
    });
    m.approve();
    m.until("settled", Machine::is_settled);
    let (_, shown) = at_the_registry(&mut m, |world| {
        world.with(|r| r.node(new)).unwrap().unwrap()
    });
    let former = shown.former.unwrap();
    assert_eq!((former.node, former.proved), (old.octets(), true));
    assert!(at_the_registry(&mut m, |world| world.is_removed(&id)));
}

/// An approval that nobody used in time.
#[test]
fn an_approval_that_ended() {
    let mut m = Machine::new(34);
    m.approve();
    let node = m.uuid();
    // The realm hears of the approval now.
    let date = m.date();
    let admin = MADE.ids.administrator;
    at_the_registry(&mut m, |world| {
        world.is_date(date);
        world
            .with(|r| r.admit(admin, node, "late", 1))
            .unwrap()
            .unwrap()
    });
    m.at().realm.word.clear();
    m.restart(2 * DAY as u64);
    m.join();
    m.until("too late", |m| m.problem().is_some());
    assert_eq!(m.problem(), Some(Problem::Ca(Refusal::ApprovalEnded)));
    m.approve();
    m.until("settled", Machine::is_settled);
}

/// Runs a part of a node's life until it is settled with `count` certificates,
/// while something goes wrong at each call that the registry makes for it.
fn trouble_at_the_registry(
    what: &str,
    off: &Off,
    begin: fn(&mut Machine),
    is_done: fn(&mut Machine) -> bool,
) {
    let calls = {
        let mut m = Machine::start_from(off.clone(), 35);
        // This one never comes. It counts the calls.
        m.at().realm.trouble = Some((usize::MAX, FATES[0]));
        begin(&mut m);
        m.until(what, is_done);
        at_the_registry(&mut m, |world| world.at().calls.len())
    };
    println!("{what}: {calls} calls");
    assert!((15..200).contains(&calls));
    let mut crashes = 0;
    for at in 0..calls {
        // `crates/registry/tests/calls.rs` has all seven of each call.
        for fate in FATES.into_iter().skip(at % 2).step_by(2) {
            let mut m = Machine::start_from(off.clone(), 35);
            m.at().realm.trouble = Some((at, fate));
            let label = format!("{what}: {fate:?} at call {at}");
            begin(&mut m);
            m.until(&label, is_done);
            assert!(m.at().realm.trouble.is_none(), "{label}: it never came");
            let node = m.uuid();
            let (state, pending, made) = at_the_registry(&mut m, |world| {
                world.pass(70);
                let rows = world.registry.rows().all();
                let pending = rows.filter(|(_, row)| row.pending.is_some()).count();
                (world.node_state(node), pending, world.crashes)
            });
            assert_eq!(state, Some(PrincipalState::ACTIVE), "{label}");
            assert_eq!(pending, 0, "{label}");
            crashes += made;
        }
    }
    println!("{what}: {crashes} crashes");
    assert!(crashes >= calls, "{crashes} crashes");
}

#[test]
fn trouble_at_the_registry_while_joining() {
    let mut m = Machine::new(35);
    m.approve();
    let off = m.off();
    trouble_at_the_registry("joining", &off, Machine::join, |m| {
        // **Never a second certificate for the same request.**
        assert!(m.certificates() <= 1);
        m.is_settled()
    });
}

#[test]
fn trouble_at_the_registry_while_renewing() {
    let mut m = Machine::member(35);
    m.until("settled", Machine::is_settled);
    let stored = Stored::decode(m.at().record.as_ref().unwrap()).unwrap();
    let renew_at = stored.current.unwrap().renew_at;
    m.until("the time", |m| m.date() >= renew_at);
    let off = m.off();
    trouble_at_the_registry(
        "renewing",
        &off,
        |_| {},
        |m| {
            assert_ne!(m.state(), State::Returning);
            assert!(m.certificates() <= 2);
            m.certificates() == 2 && m.is_settled()
        },
    );
}
