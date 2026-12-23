// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What goes wrong at each call that a ceremony makes: a crash, a resume of
//! the machine, an answer that is lost, an error, a service that starts
//! again. **Each run is followed by others, until there is a realm.** What
//! must hold after every run is in `node/watch.rs`.

mod common;
mod node;

use aspis_ceremony::run::{End, Known};
use node::{
    Bound, Call, Fate, Node, Outcome, Service,
    person::Person,
    watch::{is_whole, realm},
};

/// A search for a key takes 5 s here, so that a run asks about it once.
const SEARCH: u64 = 5 * aspis_ceremony::world::SECOND;

/// A new node whose person has answered everything.
fn ready() -> (Node, Person) {
    let mut node = Node::new(7);
    node.search = SEARCH;
    let mut person = Person::new();
    person.prepare(&mut node);
    // The second search for a spare key is over.
    let until = node.now() + 60 * aspis_ceremony::world::SECOND;
    node.idle(until, |_| false);
    (node, person)
}

/// The calls of a run without a fault.
fn calls() -> Vec<Call> {
    let (mut node, _) = ready();
    let end = node.run().end();
    assert!(matches!(end, End::Founded { .. }), "{end}");
    node.calls.clone()
}

/// The realm that is there in the end, after as many runs as it takes.
#[track_caller]
fn finish(node: &mut Node, person: &mut Person) {
    let first = realm(node);
    let end = person.attend(node);
    let found = match end {
        End::Founded { realm, .. } => {
            assert_eq!(first, None, "a second realm is founded");
            realm
        }
        End::Stands { realm, .. } => realm,
        end => panic!("{end}\n{}", node.told()),
    };
    if first.is_some() {
        assert_eq!(first, Some(found), "another realm");
    }
    is_whole(node, &found);
}

/// What a run said of the realm is what the disk has.
#[track_caller]
fn says_the_truth(node: &Node, outcome: &Outcome) {
    let there = realm(node);
    match outcome {
        Outcome::Crashed => {}
        Outcome::Over(End::Open(_)) => assert_eq!(there, None),
        Outcome::Over(
            End::Founded { realm, .. }
            | End::Stands { realm, .. }
            | End::Renewed { realm, .. }
            | End::Unsigned { realm },
        ) => assert_eq!(there, Some(*realm)),
        Outcome::Over(End::Stopped { realm, why, .. }) => match realm {
            Known::NotMade => assert_eq!(there, None, "{why}"),
            Known::There(realm) => assert_eq!(there, Some(*realm), "{why}"),
            Known::InDoubt(realm) => assert!(there.is_none_or(|there| there == *realm)),
        },
    }
}

/// One fault at each call, one after another, and what comes after it.
fn at_every_call(fate: impl Fn(Call) -> Option<Fate>) {
    let calls = calls();
    let mut bound = Bound::new(1_000, 120);
    for (n, call) in calls.iter().enumerate() {
        let Some(fate) = fate(*call) else {
            continue;
        };
        bound.step();
        let (mut node, mut person) = ready();
        let outcome = node.run_with(n, fate);
        assert_eq!(node.calls[n], *call, "the runs are alike");
        says_the_truth(&node, &outcome);
        finish(&mut node, &mut person);
    }
}

#[test]
fn a_crash_before_every_call() {
    at_every_call(|_| {
        Some(Fate::Crash {
            done: false,
            power: true,
        })
    });
}

#[test]
fn a_crash_after_every_call() {
    at_every_call(|_| {
        Some(Fate::Crash {
            done: true,
            power: true,
        })
    });
}

/// The ceremony alone ends, and the services go on.
#[test]
fn the_ceremony_ends_at_every_call() {
    at_every_call(|_| {
        Some(Fate::Crash {
            done: true,
            power: false,
        })
    });
}

#[test]
fn a_lost_answer_at_every_call() {
    for done in [false, true] {
        at_every_call(|_| Some(Fate::Lost { done }));
    }
}

/// The root key is erased then, and there are no random octets for a while.
#[test]
fn a_resume_at_every_call() {
    at_every_call(|_| Some(Fate::Resumed));
}

#[test]
fn a_service_starts_again_at_every_call() {
    for service in [Service::Keys, Service::Authz] {
        at_every_call(|_| Some(Fate::Restart(service)));
    }
}

/// Each error of each call, once at each place where the call is made.
#[test]
fn every_error_at_every_call() {
    let calls = calls();
    let mut bound = Bound::new(3_000, 150);
    let mut ends = std::collections::BTreeMap::new();
    for (n, call) in calls.iter().enumerate() {
        for error in 0.. {
            bound.step();
            let (mut node, mut person) = ready();
            let outcome = node.run_with(n, Fate::Fails(error));
            assert_eq!(node.calls[n], *call, "the runs are alike");
            if !node.had_error {
                break;
            }
            says_the_truth(&node, &outcome);
            let end = match outcome.end() {
                End::Stopped { why, .. } => format!("{why}"),
                end => format!("{end:?}")
                    .split([' ', '('])
                    .next()
                    .unwrap()
                    .to_owned(),
            };
            *ends.entry(end).or_insert(0) += 1;
            finish(&mut node, &mut person);
        }
    }
    println!("{ends:#?}");
}
