// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commit: what must still hold just before it, and what a run says of
//! the realm when nobody has answered for it.

mod common;
mod node;

use aspis_ceremony::{
    questions::{KeyState, Purpose},
    run::{End, Known, Step, Stop},
    world::SECOND,
};
use aspis_interfaces::aspis::authz::v1::types::Phase;
use aspis_object_id::{ObjectId, Uuid};
use node::{
    Call, Fate, Node, Service,
    person::Person,
    rows, sim, to_purpose,
    watch::{is_whole, realm, says_the_truth},
};

/// A new node whose person has answered everything.
fn ready() -> (Node, Person) {
    let mut node = Node::new(51);
    node.search = 5 * SECOND;
    let mut person = Person::new();
    person.prepare(&mut node);
    node.idle(node.now() + 60 * SECOND, |_| false);
    (node, person)
}

/// The run stopped in step 9.
#[track_caller]
fn stopped(node: &mut Node) -> (Stop, Known) {
    match node.run().end() {
        End::Stopped {
            step: Step::Commit,
            why,
            realm,
        } => (why, realm),
        end => panic!("{end}\n{}", node.told()),
    }
}

/// The answer to the first `found` is lost, though it was done.
fn lose_the_answer(node: &mut Node) {
    let mut is_lost = false;
    node.fates = Box::new(move |_, call| {
        if call == Call::Found && !is_lost {
            is_lost = true;
            return Fate::Lost { done: true };
        }
        Fate::Well
    });
}

// ---- After it ------------------------------------------------------------

/// The realm is stored, nobody says so, and then its state can't be read. The
/// run doesn't say that there is none: a person might erase its root key.
#[test]
fn a_damaged_state_after_a_lost_answer() {
    let (mut node, _) = ready();
    lose_the_answer(&mut node);
    let mut whole: Option<sim::Files> = None;
    let mut is_damaged = false;
    node.before = Box::new(move |node, _, call| {
        if call == Call::AuthzStatus && node.calls.contains(&Call::Found) && !is_damaged {
            is_damaged = true;
            let mut files = node.files.sim();
            whole = Some(files.durable.clone());
            let id = files.state_id();
            for page in 0..files.durable[&id].size() / 4_096 {
                files.damage(&id, page * 4_096 + 9);
            }
            drop(files);
            node.restart(Service::Authz);
        }
        // The service has seen it. The checks after the run read the state.
        if node.authz.phase() == aspis_authz::service::Phase::Damaged
            && let Some(whole) = whole.take()
        {
            let mut files = node.files.sim();
            files.files = whole.clone();
            files.durable = whole;
        }
    });
    let outcome = node.run();
    let there = realm(&node).expect("the realm was stored");
    says_the_truth(&node, &outcome);
    let End::Stopped { why, realm, .. } = outcome.end() else {
        panic!("{}", node.told());
    };
    assert_eq!((why, realm), (Stop::Damaged, Known::InDoubt(there)));
    assert!(!node.logged("made no realm"));
    assert!(node.logged("Nobody knows yet whether the realm"));
}

/// Every phase that the service can be in once the answer was lost. Only a
/// service that has another realm says that this one isn't there.
#[test]
fn what_a_phase_says_after_a_lost_answer() {
    let other = common::ids().realm;
    type Says = fn(ObjectId, ObjectId) -> (Phase, Option<ObjectId>);
    type Want = fn(ObjectId, ObjectId) -> (Stop, Known);
    let cases: [(Says, Want); 8] = [
        (
            |_, _| (Phase::DAMAGED, None),
            |own, _| (Stop::Damaged, Known::InDoubt(own)),
        ),
        (
            |own, _| (Phase::DAMAGED, Some(own)),
            |own, _| (Stop::Damaged, Known::InDoubt(own)),
        ),
        (
            |_, _| (Phase::UNKNOWN, None),
            |own, _| (Stop::Phase(Phase::UNKNOWN.0), Known::InDoubt(own)),
        ),
        (
            |own, _| (Phase::RESTORED, Some(own)),
            |own, _| (Stop::Restored(Some(own)), Known::There(own)),
        ),
        (
            |_, other| (Phase::RESTORED, Some(other)),
            |own, other| (Stop::Restored(Some(other)), Known::InDoubt(own)),
        ),
        (
            |_, _| (Phase::SERVING, None),
            |own, _| (Stop::Phase(Phase::SERVING.0), Known::InDoubt(own)),
        ),
        (
            |own, _| (Phase(99), Some(own)),
            |own, _| (Stop::Phase(99), Known::InDoubt(own)),
        ),
        (
            |_, other| (Phase::SERVING, Some(other)),
            |_, other| (Stop::OtherRealm(Some(other)), Known::NotMade),
        ),
    ];
    for (says, want) in cases {
        let (mut node, _) = ready();
        lose_the_answer(&mut node);
        node.before = Box::new(move |node, _, call| {
            if call == Call::AuthzStatus && node.calls.contains(&Call::Found) {
                node.says = Some(says(realm(node).unwrap(), other));
            }
        });
        let found = stopped(&mut node);
        let own = realm(&node).unwrap();
        assert_eq!(found, want(own, other));
    }
}

/// The run's own 3 hours end while the commit goes on, or right after it. The
/// run still finds out what became of it, and writes the results.
#[test]
fn the_runs_limit_ends_with_the_commit() {
    let took = |lost: bool| {
        let (mut node, _) = ready();
        if lost {
            lose_the_answer(&mut node);
        }
        let limits = node.settings.limits;
        let began = node.now();
        let at = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = at.clone();
        node.before = Box::new(move |node, _, call| {
            if call == Call::Found {
                seen.set(node.now() - began);
            }
        });
        node.run();
        (at.get(), limits)
    };
    for lost in [false, true] {
        let (took, mut limits) = took(lost);
        assert!(took > 0);
        for more in [1, SECOND / 1000, 2 * SECOND] {
            let (mut node, _) = ready();
            if lost {
                lose_the_answer(&mut node);
            }
            limits.run = took + more;
            node.settings.limits = limits;
            let end = node.run().end();
            let End::Founded { realm, .. } = end else {
                panic!("{lost}, {more}: {end}\n{}", node.told());
            };
            is_whole(&mut node, &realm);
        }
    }
}

// ---- Before it -----------------------------------------------------------

/// Somebody destroys one of the realm's keys while the node is certified, or
/// destroys it and makes another. A realm with it could never sign.
#[test]
fn a_key_that_was_changed_stops_the_commit() {
    for purpose in [Purpose::RPC_CA, Purpose::HTTPS_CA, Purpose::TREE] {
        for is_replaced in [false, true] {
            let (mut node, mut person) = ready();
            node.before = Box::new(move |node, _, call| {
                if call != Call::Certify {
                    return;
                }
                let row = rows(node)
                    .into_iter()
                    .find(|row| row.purpose == Some(purpose) && row.state == KeyState::LIVE);
                let key = row.unwrap().key.unwrap();
                node.keys.borrow_mut().destroy(&key).unwrap();
                if is_replaced {
                    node.idle(node.now() + 20 * SECOND, |_| false);
                    let made = node.keys.borrow_mut().create(to_purpose(purpose));
                    made.unwrap();
                }
            });
            let (why, known) = stopped(&mut node);
            let Stop::Table(row) = why else {
                panic!("{why}");
            };
            assert_eq!(
                row.and_then(|row| row.purpose),
                is_replaced.then_some(purpose)
            );
            assert_eq!(known, Known::NotMade);
            assert!(!node.calls.contains(&Call::Found));
            node.boot();
            let end = person.attend(&mut node);
            let End::Founded { realm, .. } = end else {
                panic!("{end}");
            };
            is_whole(&mut node, &realm);
        }
    }
}

/// The node isn't the one that the answers were for any more, or its key
/// service has stopped.
#[test]
fn another_node_stops_the_commit() {
    let (mut node, _) = ready();
    node.before = Box::new(|node, _, _| {
        if node.calls.contains(&Call::Certify) {
            node.says_node = Some(Uuid::v8_from_hash(&[77; 16]));
        }
    });
    assert_eq!(stopped(&mut node), (Stop::OtherNode, Known::NotMade));
    assert!(!node.calls.contains(&Call::Found));

    drop(node);
    let (mut node, _) = ready();
    // After the last look at the clock.
    let mut is_copied = false;
    node.before = Box::new(move |node, _, call| {
        if call == Call::KeyStatus && node.calls.contains(&Call::Certify) && !is_copied {
            is_copied = true;
            node.machine.sim().become_a_copy();
            node.idle(node.now() + 2 * SECOND, |_| false);
        }
    });
    let (why, known) = stopped(&mut node);
    assert!(matches!(why, Stop::KeysStopped(_)), "{why}");
    assert_eq!(known, Known::NotMade);
    assert!(!node.calls.contains(&Call::Found));
}

/// The key service starts again between the end of the root key's session and
/// `certify_node`, and has lost the emergency key. The run stops before the
/// node is bound to anything, and the next one makes both keys again.
#[test]
fn an_emergency_key_that_is_lost_stops_the_run() {
    let (mut node, mut person) = ready();
    let mut is_new = false;
    node.fates = Box::new(move |_, call| {
        if call == Call::Certify && !std::mem::replace(&mut is_new, true) {
            return Fate::Restart(Service::Keys);
        }
        Fate::Well
    });
    let end = node.run().end();
    let End::Stopped {
        step: Step::Node,
        why: Stop::NoEmergency,
        realm: Known::NotMade,
    } = end
    else {
        panic!("{end}\n{}", node.told());
    };
    assert!(node.logged("has lost the emergency key"));
    assert!(node.logged("This run made no realm"));
    assert!(!node.calls.contains(&Call::Found));
    let slot = node.machine.see().disk.slot().unwrap();
    assert_eq!((slot.realm, slot.emergency), (None, None));
    let end = person.attend(&mut node);
    let End::Founded { realm, .. } = end else {
        panic!("{end}\n{}", node.told());
    };
    is_whole(&mut node, &realm);
}

/// The key service gives another emergency public key than the one whose digest
/// it gave with the root key, or one that is too short. No key is
/// made for the realm, and nothing is handed in.
#[test]
fn another_emergency_public_key_stops_the_run() {
    let good = common::realm::emergency_key();
    let short = good[1..].to_vec();
    for says in [good, short] {
        let (mut node, mut person) = ready();
        node.says_public = Some(says);
        let end = node.run().end();
        let want = End::Stopped {
            step: Step::Keys,
            why: Stop::EmergencyKey,
            realm: Known::NotMade,
        };
        assert_eq!(end, want);
        assert!(node.logged("another emergency key"));
        assert!(!node.calls.iter().any(|call| matches!(
            call,
            Call::Create(_) | Call::Seal | Call::Certify | Call::Found
        )));
        assert_eq!(realm(&node), None);
        node.boot();
        let end = person.attend(&mut node);
        let End::Founded { realm, .. } = end else {
            panic!("{end}\n{}", node.told());
        };
        is_whole(&mut node, &realm);
    }
}

/// The node says just before the commit that it has another emergency key than
/// the one whose secret was saved, or none. There is no realm then: nobody
/// could open the copies that its node makes.
#[test]
fn another_emergency_key_stops_the_commit() {
    for says in [None, Some([7; 32])] {
        let (mut node, mut person) = ready();
        node.before = Box::new(move |node, _, _| {
            if node.calls.contains(&Call::Certify) {
                node.says_emergency = Some(says);
            }
        });
        assert_eq!(stopped(&mut node), (Stop::OtherEmergency, Known::NotMade));
        assert!(node.logged("isn't the one whose secret was saved"));
        assert!(!node.calls.contains(&Call::Found));
        assert_eq!(realm(&node), None);
        node.boot();
        let end = person.attend(&mut node);
        let End::Founded { realm, .. } = end else {
            panic!("{end}\n{}", node.told());
        };
        is_whole(&mut node, &realm);
    }
}
