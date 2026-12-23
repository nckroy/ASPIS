// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long a ceremony waits: each wait at its longest, and what a run says
//! when a wait is over. And its wait for public time servers.

mod common;
mod node;

use aspis_ceremony::{
    run::{Awaited, End, Known, Service, Step, Stop},
    world::SECOND,
};
use node::{Call, Fate, MINUTE, Node, Outcome, person::Person, sim, watch::is_whole};

/// A new node whose person has answered everything, and which has no key
/// ready yet.
fn ready() -> (Node, Person) {
    let mut node = Node::new(11);
    node.search = 5 * SECOND;
    let mut person = Person::new();
    person.prepare(&mut node);
    (node, person)
}

#[track_caller]
fn founds(node: &mut Node, person: &mut Person) {
    let end = person.attend(node);
    let End::Founded { realm, .. } = end else {
        panic!("{end}\n{}", node.told());
    };
    is_whole(node, &realm);
}

/// The reason of a run that stopped before there was a realm.
#[track_caller]
fn stopped(node: &mut Node) -> (Step, Stop) {
    match node.run().end() {
        End::Stopped {
            step,
            why,
            realm: Known::NotMade,
        } => (step, why),
        end => panic!("{end}\n{}", node.told()),
    }
}

/// Every key takes almost 20 minutes, the clock almost 3, and the signature
/// too. The run still ends in its 3 hours.
#[test]
fn every_wait_at_its_longest() {
    let mut node = Node::new(12);
    node.search = 20 * MINUTE - 10 * SECOND;
    // It looks every 5 s.
    node.most_calls = 5_000;
    let mut person = Person::new();
    person.window = (300, 3_000);
    // Until there is an identity, which takes a key.
    let began = node.now();
    assert!(matches!(node.run().end(), End::Open(_)), "{}", node.told());
    assert!(node.now() - began > 19 * MINUTE);
    person.answer(&mut node);
    assert!(matches!(node.run().end(), End::Open(_)));
    person.answer(&mut node);
    // The disk is slow, at the clock's record and at the commit.
    node.time.borrow_mut().stores(false);
    let now = node.now();
    node.at(now + 2 * MINUTE, |node| node.time.borrow_mut().stores(true));
    node.files.sim().reset(|_, op| match op {
        sim::Op::Commit => sim::Fate::Well(40 * SECOND),
        _ => sim::Fate::Well(SECOND / 1000),
    });
    let mut handed_in = false;
    let deaf_until = node.deaf_until.clone();
    deaf_until.set(u64::MAX);
    node.fates = Box::new(move |_, call| {
        // It signs late, but in time.
        if handed_in {
            deaf_until.set(deaf_until.get().min(1));
        }
        handed_in |= call == Call::Found;
        Fate::Well
    });
    let began = node.now();
    let end = node.run().end();
    let End::Founded { realm, .. } = end else {
        panic!("{end}\n{}", node.told());
    };
    let took = (node.now() - began) / MINUTE;
    println!("a run of {took} minutes, with {} calls", node.calls.len());
    assert!(took > 90);
    is_whole(&mut node, &realm);
}

/// The service tries again to sign, at longer and longer intervals. If it
/// can't within 3 minutes, the realm is there without its signature.
#[test]
fn the_signature_comes_late_or_not_at_all() {
    for (late, is_founded) in [(110, true), (190, false), (100_000, false)] {
        let (mut node, mut person) = ready();
        let deaf_until = node.deaf_until.clone();
        deaf_until.set(u64::MAX);
        let clock = node.machine.clone();
        node.fates = Box::new(move |_, call| {
            if call == Call::Found {
                deaf_until.set(clock.see().now + late * SECOND);
            }
            Fate::Well
        });
        let end = node.run().end();
        match (end, is_founded) {
            (End::Founded { .. }, true) => {}
            (End::Unsigned { realm }, false) => {
                // The next start waits as well, and then writes the results.
                // It never founds a second one.
                if late > 10_000 {
                    assert_eq!(node.run().end(), End::Unsigned { realm });
                    node.deaf_until.set(0);
                }
                let end = person.attend(&mut node);
                let End::Stands { realm: there, .. } = end else {
                    panic!("{end}");
                };
                assert_eq!(there, realm);
                is_whole(&mut node, &realm);
            }
            (end, _) => panic!("{late}: {end}"),
        }
    }
}

/// Each wait that is over has its own words, no realm was made, and another
/// start founds one.
#[test]
fn a_wait_that_is_over_says_what_for() {
    let always = |what: Call| {
        move |_: usize, call: Call| match call == what {
            true => Fate::Fails(0),
            false => Fate::Well,
        }
    };
    type Prepare = Box<dyn Fn(&mut Node)>;
    let slow = |node: &mut Node| node.search = 21 * MINUTE;
    let cases: Vec<(&str, Prepare, Step, Vec<Stop>)> = vec![
        (
            "an operational key",
            Box::new(slow),
            Step::Keys,
            vec![Stop::Late(Awaited::Operational), Stop::Late(Awaited::Spare)],
        ),
        (
            "the clock's record",
            Box::new(|node| node.time.borrow_mut().stores(false)),
            Step::Clock,
            vec![Stop::Late(Awaited::Stored)],
        ),
        (
            "a date",
            Box::new(move |node| node.fates = Box::new(always(Call::Date))),
            Step::Clock,
            vec![Stop::Late(Awaited::Date)],
        ),
        (
            "random octets",
            Box::new(move |node| node.fates = Box::new(always(Call::Generate))),
            Step::Keys,
            vec![Stop::Late(Awaited::Entropy)],
        ),
        (
            "the run",
            Box::new(|node| {
                node.search = 19 * MINUTE;
                node.settings.limits.run = 30 * MINUTE;
            }),
            Step::Keys,
            vec![Stop::Deadline],
        ),
    ];
    for (what, prepare, step, whys) in cases {
        let (mut node, mut person) = ready();
        prepare(&mut node);
        let (at, why) = stopped(&mut node);
        println!("{what}: {why}");
        assert!(at == step && whys.contains(&why), "{what}: {why:?}");
        node.search = 5 * SECOND;
        node.settings.limits.run = 180 * MINUTE;
        node.time.borrow_mut().stores(true);
        node.boot();
        founds(&mut node, &mut person);
    }
}

/// The first two waits have one limit together.
#[test]
fn a_node_without_an_identity_or_a_tree_is_waited_for() {
    let mut node = Node::new(13);
    node.search = 21 * MINUTE;
    let (step, why) = stopped(&mut node);
    assert_eq!((step, why), (Step::Look, Stop::Late(Awaited::Node)));

    let mut node = {
        drop(node);
        Node::new(13)
    };
    node.search = SECOND;
    node.files.sim().reset(|_, _| sim::Fate::Refused);
    let (step, why) = stopped(&mut node);
    assert_eq!((step, why), (Step::Look, Stop::Late(Awaited::Authz)));
    // It comes back within the 20 minutes.
    let now = node.now();
    node.at(now + 19 * MINUTE, |node| node.files.sim().all_well());
    let end = node.run().end();
    assert!(matches!(end, End::Open(_)), "{end}");
}

/// Nobody answers one kind of call any more: the run says who.
#[test]
fn a_silent_service_is_named() {
    use Call::*;
    let cases = [
        (KeyStatus, Service::Keys, Step::Look),
        (List, Service::Keys, Step::Look),
        (AuthzStatus, Service::Authz, Step::Look),
        (Clock, Service::Time, Step::Look),
        (Read(0), Service::Disk, Step::Look),
        (Read(128), Service::Disk, Step::Look),
        (Reserve, Service::Sequence, Step::Keys),
        (Seal, Service::Keys, Step::Save),
        (Certify, Service::Keys, Step::Node),
    ];
    for (silent, service, step) in cases {
        for done in [false, true] {
            let (mut node, mut person) = ready();
            node.fates = Box::new(move |_, call| match call == silent {
                true => Fate::Lost { done },
                false => Fate::Well,
            });
            let (at, why) = stopped(&mut node);
            assert_eq!((at, why), (step, Stop::Silent(service)), "{silent:?}");
            node.boot();
            founds(&mut node, &mut person);
        }
    }
}

/// A clock that was never read. A person can't help with that.
#[test]
fn a_node_without_a_clock_founds_nothing() {
    let (mut node, _) = ready();
    node.boot();
    node.time.borrow_mut().ahead = None;
    let (step, why) = stopped(&mut node);
    assert_eq!((step, why), (Step::Clock, Stop::NoClock));
}

/// The power fails as soon as the clock's step is over. The node trusts its
/// clock at the next start, since the run has waited until that was stored.
#[test]
fn the_clocks_trust_is_stored_before_the_next_step() {
    let mut node = Node::new(7);
    let mut person = Person::new();
    person.prepare(&mut node);
    assert!(!node.time.borrow().is_shown(node.now()));
    let mut is_confirmed = false;
    node.fates = Box::new(move |_, call| {
        is_confirmed |= call == Call::Confirm;
        // The next step begins with the key table.
        if is_confirmed && call == Call::List {
            return Fate::Crash {
                done: false,
                power: true,
            };
        }
        Fate::Well
    });
    assert_eq!(node.run(), Outcome::Crashed);
    assert!(!node.calls.iter().any(|call| matches!(call, Call::Make)));
    node.idle(node.now() + 60 * SECOND, |_| false);
    assert!(node.time.borrow().is_shown(node.now()));
}
