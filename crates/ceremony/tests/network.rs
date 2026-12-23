// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The wait for public time servers, which spares a person question 3. It is
//! off unless the ceremony's program turns it on.

mod common;
mod node;

use aspis_ceremony::{
    run::{Awaited, End, Known, Step, Stop},
    world::{Network, SECOND},
};
use node::{Call, Fate, Node, Outcome, person::Person, watch::is_whole};

fn new() -> Node {
    let mut node = Node::new(31);
    node.search = 5 * SECOND;
    node.settings.network_time = true;
    // There is an identity, and a spare key.
    node.idle(20 * SECOND, |_| false);
    node
}

/// What happens after so many seconds.
fn after(node: &mut Node, seconds: u64, what: fn(&mut Node, u64)) {
    let at = node.now() + seconds * SECOND;
    node.at(at, move |node| what(node, node.now()));
}

fn agree(node: &mut Node, now: u64) {
    node.time.borrow_mut().agree(now);
}

/// The questions that a run asks, and how long it took, in seconds.
#[track_caller]
fn asks(node: &mut Node) -> (Vec<u8>, u64) {
    let began = node.now();
    let End::Open(open) = node.run().end() else {
        panic!("{}", node.told());
    };
    let numbers = open.iter().map(|question| question.number as u8);
    (numbers.collect(), (node.now() - began) / SECOND)
}

#[track_caller]
fn founds(node: &mut Node, person: &mut Person) {
    let end = person.attend(node);
    let End::Founded { realm, .. } = end else {
        panic!("{end}\n{}", node.told());
    };
    is_whole(node, &realm);
}

/// Without the setting nobody waits, and what the servers say counts for
/// nothing.
#[test]
fn it_is_off_by_default() {
    let mut node = new();
    node.settings = aspis_ceremony::run::Settings::new(node.settings.number);
    assert!(!node.settings.network_time);
    let now = node.now();
    agree(&mut node, now);
    let (asked, took) = asks(&mut node);
    assert_eq!(asked, [1, 2, 3]);
    assert!(took < 5);
    assert!(!node.logged("Public time servers"));
}

/// A node with no such program waits its 5 minutes, and then asks.
#[test]
fn nobody_asks_the_servers() {
    let mut node = new();
    let (asked, took) = asks(&mut node);
    assert_eq!(asked, [1, 2, 3]);
    assert!((300..310).contains(&took), "{took}");
    assert!(node.logged("Public time servers: nobody has asked them"));
}

/// Their time counts once it is stored with the clock's correction, which
/// takes another reading of the hardware clock. So one after 289 s is in time,
/// one after 299 s was agreed on, and one after 301 s is too late.
#[test]
fn the_servers_agree_in_time_or_not() {
    let (agreed, trying) = ("they agreed on a time", "the node is still asking");
    for (seconds, said) in [
        (1, None),
        (120, None),
        (289, None),
        (299, Some(agreed)),
        (301, Some(trying)),
    ] {
        let mut node = new();
        node.time.borrow_mut().network = Network::Trying;
        after(&mut node, seconds, agree);
        let (asked, took) = asks(&mut node);
        if said.is_none() {
            assert_eq!(asked, [1, 2]);
            assert!((seconds..seconds + 12).contains(&took), "{seconds}: {took}");
            assert!(node.logged("public time servers vouched for the clock, which says"));
        }
        if let Some(said) = said {
            assert_eq!(asked, [1, 2, 3]);
            assert!(node.logged(&format!("Public time servers: {said}")));
        }
        let mut person = Person::new();
        person.answer(&mut node);
        founds(&mut node, &mut person);
        // After 301 s they had agreed by the second run.
        assert_eq!(person.asked.contains(&3), said.is_some());
        let confirmed = |call: &Call| *call == Call::Confirm;
        assert!(!node.calls.iter().any(confirmed), "their time is enough");
    }
}

/// These states may still end in a time.
#[test]
fn a_node_without_an_address_gets_one() {
    for state in [
        Network::NoAddress,
        Network::NoNameServer,
        Network::NoAnswer,
        Network::Trying,
        Network::Absent,
    ] {
        let mut node = new();
        node.time.borrow_mut().network = state;
        after(&mut node, 100, |node, now| {
            node.time.borrow_mut().says(Network::Trying, now);
        });
        after(&mut node, 200, agree);
        let (asked, took) = asks(&mut node);
        assert_eq!(asked, [1, 2], "{state:?}");
        assert!((200..212).contains(&took));
    }
}

/// These end the wait at once, and so does a person's own time.
#[test]
fn some_states_end_the_wait() {
    for state in [Network::Off, Network::Disagree, Network::Refused] {
        for seconds in [0, 100] {
            let mut node = new();
            node.time.borrow_mut().network = Network::Trying;
            let at = node.now() + seconds * SECOND;
            node.at(at, move |node| {
                let now = node.now();
                node.time.borrow_mut().says(state, now);
            });
            let (asked, took) = asks(&mut node);
            assert_eq!(asked, [1, 2, 3]);
            assert!((seconds..seconds + 6).contains(&took), "{state:?}: {took}");
            assert!(node.logged("Public time servers: "));
        }
    }
    let mut node = new();
    after(&mut node, 50, |node, now| {
        let truth = node.time.borrow().truth(now);
        node.time
            .borrow_mut()
            .confirm(truth, now, false, now)
            .unwrap();
    });
    let (asked, took) = asks(&mut node);
    assert_eq!(asked, [1, 2, 3], "a person's word isn't the servers'");
    assert!((50..56).contains(&took), "{took}");
}

/// The servers agree when question 3 is answered already. Then the answer
/// isn't used, however wrong it is.
#[test]
fn an_answer_isnt_used_beside_the_servers_time() {
    let mut node = new();
    node.time.borrow_mut().network = Network::Off;
    let mut person = Person::new();
    assert_eq!(asks(&mut node).0, [1, 2, 3]);
    person.answer(&mut node);
    person.offset = 5_000;
    assert_eq!(asks(&mut node).0, [4, 5]);
    person.answer(&mut node);
    let now = node.now();
    agree(&mut node, now);
    founds(&mut node, &mut person);
    assert_eq!(node.time.borrow().confirmed, 0);
}

/// They agree while the run confirms the person's time: before it, the
/// answer was for a clock that nobody vouched for, so the run stops. After
/// it, the person's word still stands.
#[test]
fn the_servers_agree_beside_a_person() {
    for before in [true, false] {
        let mut node = new();
        node.time.borrow_mut().network = Network::Off;
        let mut person = Person::new();
        person.prepare(&mut node);
        let (time, clock) = (node.time.clone(), node.machine.clone());
        let mut clocks = 0;
        let mut sent = false;
        node.fates = Box::new(move |_, call| {
            clocks += u32::from(call == Call::Clock);
            let now = clock.see().now;
            // The first two looks are steps 1 and 1b.
            if before && call == Call::Clock && clocks == 3 {
                time.borrow_mut().agree(now);
            }
            if !before && sent && call == Call::Clock {
                sent = false;
                time.borrow_mut().agree(now);
            }
            sent |= call == Call::Confirm;
            Fate::Well
        });
        let end = node.run().end();
        if before {
            let End::Stopped { step, why, realm } = end else {
                panic!("{end}");
            };
            assert_eq!((step, why), (Step::Clock, Stop::SomebodyElse));
            assert_eq!(realm, Known::NotMade);
            founds(&mut node, &mut person);
        } else {
            assert!(matches!(end, End::Founded { .. }), "{end}");
        }
    }
}

/// A second person confirms a time while the run makes its keys. The dates
/// in the certificates are from the first, so the run stops before there is
/// a realm.
#[test]
fn a_second_person_stops_the_run() {
    for network_time in [false, true] {
        let mut node = new();
        node.settings.network_time = network_time;
        node.time.borrow_mut().network = Network::Off;
        let mut person = Person::new();
        person.prepare(&mut node);
        let (time, clock) = (node.time.clone(), node.machine.clone());
        node.fates = Box::new(move |_, call| {
            if call == Call::Seal {
                let now = clock.see().now;
                let truth = time.borrow().truth(now);
                time.borrow_mut().confirm(truth, now, false, now).unwrap();
            }
            Fate::Well
        });
        let end = node.run().end();
        let End::Stopped { step, why, realm } = end else {
            panic!("{end}");
        };
        assert_eq!((step, why), (Step::Commit, Stop::SomebodyElse));
        assert_eq!(realm, Known::NotMade);
        node.boot();
        node.time.borrow_mut().network = Network::Off;
        founds(&mut node, &mut person);
    }
}

/// **The servers agree on another time than the node's.** The run stops
/// before any key is made, with the setting or without it, and at the latest
/// before the commit.
#[test]
fn servers_that_differ_stop_the_run() {
    for network_time in [false, true] {
        // From the start.
        let node = &mut new();
        node.settings.network_time = network_time;
        let mut person = Person::new();
        person.prepare(node);
        let now = node.now();
        node.time.borrow_mut().set_differs(now);
        let end = node.run().end();
        assert!(
            matches!(
                end,
                End::Stopped {
                    step: Step::Look,
                    why: Stop::NetworkDiffers,
                    realm: Known::NotMade
                }
            ),
            "{end}"
        );
        assert!(!node.calls.iter().any(|call| call.changes()));
    }
    for network_time in [false, true] {
        // Before the first key, and while the keys are made.
        for (at, step) in [(Call::Confirm, Step::Clock), (Call::Seal, Step::Node)] {
            let mut node = new();
            node.settings.network_time = network_time;
            node.time.borrow_mut().network = Network::Off;
            let mut person = Person::new();
            person.prepare(&mut node);
            let (time, clock) = (node.time.clone(), node.machine.clone());
            node.fates = Box::new(move |_, call| {
                if call == at {
                    let now = clock.see().now;
                    time.borrow_mut().set_differs(now);
                }
                Fate::Well
            });
            let end = node.run().end();
            let End::Stopped {
                step: there, why, ..
            } = end
            else {
                panic!("{end}");
            };
            assert_eq!((there, why), (step, Stop::NetworkDiffers));
            let made = node.calls.contains(&Call::Make);
            assert_eq!(made, step == Step::Node);
            assert!(!node.calls.contains(&Call::Found));
        }
    }
}

/// **They agree again,** as they do every few hours, while the run makes its
/// realm. That is nobody else's time, whoever gave the first one, and the run
/// goes on once it is stored.
#[test]
fn servers_that_agree_again_stop_nothing() {
    for by_person in [false, true] {
        for at in [Call::Make, Call::Seal, Call::Certify, Call::List] {
            let mut node = new();
            let mut person = Person::new();
            if by_person {
                node.time.borrow_mut().network = Network::Off;
            } else {
                let now = node.now();
                agree(&mut node, now);
            }
            person.prepare(&mut node);
            assert_eq!(person.asked.contains(&3), by_person);
            node.before = Box::new(move |node, _, call| {
                let is_late = at != Call::List || node.calls.contains(&Call::Certify);
                if call == at && is_late {
                    let now = node.now();
                    agree(node, now);
                }
            });
            founds_at_once(&mut node);
        }
    }
}

/// The record of their second agreement is never stored. The run waits its 3
/// minutes, and says what for.
#[test]
fn a_second_agreement_that_isnt_stored() {
    let mut node = new();
    let now = node.now();
    agree(&mut node, now);
    Person::new().prepare(&mut node);
    node.before = Box::new(|node, _, call| {
        if call == Call::Certify {
            let now = node.now();
            node.time.borrow_mut().stores(false);
            agree(node, now);
        }
    });
    let End::Stopped { step, why, realm } = node.run().end() else {
        panic!("{}", node.told());
    };
    assert_eq!((step, why), (Step::Commit, Stop::Late(Awaited::Stored)));
    assert_eq!(realm, Known::NotMade);
}

#[track_caller]
fn founds_at_once(node: &mut Node) {
    let end = node.run().end();
    let End::Founded { realm, .. } = end else {
        panic!("{end}\n{}", node.told());
    };
    is_whole(node, &realm);
}

/// The servers' word is looked at again before the commit.
#[test]
fn a_person_after_the_servers_stops_the_run() {
    let mut node = new();
    let now = node.now();
    agree(&mut node, now);
    let mut person = Person::new();
    person.prepare(&mut node);
    assert_eq!(person.asked, [1, 2, 4, 5]);
    let (time, clock) = (node.time.clone(), node.machine.clone());
    node.fates = Box::new(move |_, call| {
        if call == Call::Seal {
            let now = clock.see().now;
            let truth = time.borrow().truth(now);
            time.borrow_mut().confirm(truth, now, false, now).unwrap();
        }
        Fate::Well
    });
    let Outcome::Over(End::Stopped { step, why, .. }) = node.run() else {
        panic!("{}", node.told());
    };
    assert_eq!((step, why), (Step::Commit, Stop::SomebodyElse));
}
