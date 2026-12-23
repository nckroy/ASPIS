// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A realm that is there already: its results are written again if they are
//! gone, and a session with the saved root key makes a new revocation list.

mod common;
mod node;

use aspis_ceremony::{
    disk::{Area, Body, Disk, SECTOR, read, write},
    run::{End, Known, Step, Stop},
    types,
    world::{RootError, SECOND},
};
use aspis_object_id::ObjectId;
use node::{Bound, Call, Fate, Node, Outcome, Service, person::Person, watch::is_whole};

/// A node with a realm.
fn founded() -> (Node, Person, ObjectId) {
    let mut node = Node::new(41);
    node.search = 5 * SECOND;
    let mut person = Person::new();
    let End::Founded { realm, .. } = person.attend(&mut node) else {
        panic!("{}", node.told());
    };
    (node, person, realm)
}

/// The same, a day later, with a person who wants a new list and has answered
/// everything.
fn ready() -> (Node, Person, ObjectId) {
    let (mut node, _, realm) = founded();
    for _ in 0..3 {
        node.boot();
    }
    let mut person = Person::new().for_a_crl();
    person.prepare(&mut node);
    assert_eq!(person.asked, [1, 3]);
    (node, person, realm)
}

/// The kind, the CRL's number and the epoch of the results on the disk.
fn results(node: &mut Node) -> (types::SessionKind, u64, u64) {
    let body = read(&mut node.usb, Area::Results).unwrap().unwrap();
    let results = body.as_results().unwrap();
    (results.kind, results.crl_number, results.epoch)
}

#[track_caller]
fn stands(node: &mut Node, realm: ObjectId) -> bool {
    match node.run().end() {
        End::Stands { realm: there, .. } => assert_eq!(there, realm),
        end => panic!("{end}\n{}", node.told()),
    }
    node.logged("the results are written")
}

// ---- The results ---------------------------------------------------------

#[test]
fn good_results_stay() {
    let (mut node, _, realm) = founded();
    let before = node.usb.durable.clone();
    for _ in 0..2 {
        assert!(!stands(&mut node, realm));
        node.boot();
    }
    assert!(node.usb.durable == before);
    assert!(!node.calls.iter().any(|call| matches!(call, Call::Write(_))));
}

/// Missing, damaged in each of their parts, or another realm's: they are
/// written again, with the octets that they had.
#[test]
fn results_are_written_again() {
    let (mut node, _, realm) = founded();
    let first = Area::Results.first();
    let at = first as usize * SECTOR;
    let whole = node.usb.durable.clone();
    let empty = [0; SECTOR];
    node.usb.write(first, &empty).unwrap();
    for n in 1..Area::Results.sectors() {
        node.usb.write(first + n, &empty).unwrap();
    }
    assert!(stands(&mut node, realm));
    assert!(node.usb.durable == whole);

    for octet in [at, at + 8, at + 50, at + 100, at + 5_000] {
        let mut damaged = whole.clone();
        damaged[octet] ^= 1;
        node.usb.durable = damaged.clone();
        node.usb.written = damaged;
        assert!(stands(&mut node, realm), "octet {octet}");
        assert!(node.usb.durable == whole, "octet {octet}");
    }

    let body = read(&mut node.usb, Area::Results).unwrap().unwrap();
    let mut other = body.as_results().unwrap();
    other.realm = common::ids().realm.octets();
    let other = Body::of_results(&other).unwrap();
    write(&mut node.usb, Area::Results, &other).unwrap();
    assert!(stands(&mut node, realm));
    assert!(node.usb.durable == whole);
    is_whole(&mut node, &realm);
}

/// The realm has grown. While its first objects are clear, the results are
/// written. Once they aren't, the run says so and writes nothing.
#[test]
fn a_realm_that_has_grown() {
    let (mut node, _, realm) = founded();
    let body = read(&mut node.usb, Area::Results).unwrap().unwrap();
    let group = ObjectId::from_octets(body.as_results().unwrap().administrators);
    let first = Area::Results.first();
    let zeros = [0; SECTOR];

    // People who aren't administrators.
    for _ in 0..5 {
        node.grow(None);
    }
    node.usb.write(first, &zeros).unwrap();
    assert!(stands(&mut node, realm), "{}", node.told());
    assert_eq!(results(&mut node), (types::SessionKind::Found, 1, 6));
    is_whole(&mut node, &realm);

    // A second administrator.
    node.grow(Some(group));
    node.usb.write(first, &zeros).unwrap();
    let before = node.usb.durable.clone();
    assert!(!stands(&mut node, realm));
    assert!(node.logged("has grown"));
    assert!(node.usb.durable == before);
}

/// It reads 64 principals and groups at most.
#[test]
fn a_large_realm_is_read_up_to_a_bound() {
    let (mut node, _, realm) = founded();
    // Its first four are the node, the administrator, the service and the
    // group.
    for (more, is_written) in [(60, true), (1, false)] {
        for _ in 0..more {
            node.grow(None);
        }
        node.usb.write(Area::Results.first(), &[0; SECTOR]).unwrap();
        assert_eq!(stands(&mut node, realm), is_written);
        let items = |call: &&Call| **call == Call::Items;
        assert!(node.calls.iter().filter(items).count() <= 8);
    }
}

// ---- A new revocation list -----------------------------------------------

#[test]
fn a_new_list() {
    let (mut node, mut person, realm) = ready();
    let end = person.attend(&mut node);
    assert_eq!(end, End::Renewed { realm, number: 2 }, "{}", node.told());
    is_whole(&mut node, &realm);
    assert_eq!(results(&mut node), (types::SessionKind::Crl, 2, 2));
    assert!(node.logged("ceremony: step 5: ") && node.logged("ceremony: step 9: "));

    // The answers still count, so a second start within the hour makes
    // another list. That does no harm.
    let end = person.attend(&mut node);
    assert_eq!(end, End::Renewed { realm, number: 3 });
    is_whole(&mut node, &realm);
}

/// The number is above the epoch too, once the realm has changed.
#[test]
fn a_list_after_other_changes() {
    let (mut node, mut person, realm) = ready();
    for _ in 0..3 {
        node.grow(None);
    }
    let end = person.attend(&mut node);
    assert_eq!(end, End::Renewed { realm, number: 5 });
    is_whole(&mut node, &realm);
    assert_eq!(results(&mut node), (types::SessionKind::Crl, 5, 5));
}

/// The saved root key is gone, was mixed up with another realm's, or its
/// recovery key is wrong. The realm goes on without a new list.
#[test]
fn a_root_key_that_cant_be_used() {
    let (mut node, ..) = {
        // The same boot of another node gives another realm.
        let mut node = Node::new(42);
        node.search = 5 * SECOND;
        // Its root key is another one of the test keys.
        node.idle(20 * SECOND, |_| false);
        node.become_a_copy();
        Person::new().attend(&mut node);
        (node, ())
    };
    let area = |node: &mut Node, area| read(&mut node.usb, area).unwrap().unwrap();
    let (other_file, other_key) = (
        area(&mut node, Area::RootFile),
        area(&mut node, Area::RecoveryKey),
    );
    drop(node);

    type Change = Box<dyn Fn(&mut Node)>;
    let key = other_key.as_recovery_key().unwrap();
    let key = Body::of_recovery_key(&key).unwrap();
    let file = Body::of_file(other_file.octets());
    let wrong: Change = Box::new(move |node| {
        write(&mut node.usb, Area::RecoveryKey, &key).unwrap();
    });
    let other: Change = Box::new(move |node| {
        write(&mut node.usb, Area::RootFile, &file).unwrap();
        write(&mut node.usb, Area::RecoveryKey, &other_key).unwrap();
    });
    let gone: Change = Box::new(|node| {
        let zeros = [0; SECTOR];
        node.usb.write(Area::RecoveryKey.first(), &zeros).unwrap();
    });
    for (change, want) in [
        (wrong, Stop::Root(RootError::BadFile)),
        (other, Stop::OtherRootKey),
        (gone, Stop::NoSavedKey),
    ] {
        let (mut node, mut person, realm) = ready();
        let good = node.usb.clone();
        change(&mut node);
        node.watch.is_root_elsewhere = true;
        let end = node.run().end();
        let End::Stopped {
            step,
            why,
            realm: known,
        } = end
        else {
            panic!("{end}");
        };
        assert_eq!((step, why), (Step::Keys, want));
        assert_eq!(known, Known::There(realm));
        assert_eq!(node.authz.status().crl_number, 1);
        // The person finds the right disk.
        node.usb = good;
        node.watch.is_root_elsewhere = false;
        let end = person.attend(&mut node);
        assert_eq!(end, End::Renewed { realm, number: 2 });
        is_whole(&mut node, &realm);
    }
}

/// A restored realm takes no list before it has a new key.
#[test]
fn a_restored_realm_gets_no_list() {
    let (mut node, _, realm) = ready();
    node.become_a_copy();
    let end = node.run().end();
    let End::Stopped { step, why, .. } = end else {
        panic!("{end}");
    };
    assert_eq!((step, why), (Step::Look, Stop::Restored(Some(realm))));
    assert!(!node.calls.iter().any(|call| call.changes()));
}

// ---- What goes wrong at each call ----------------------------------------

/// The faults of a call come one after another, until `fate` gives none, or
/// the call has no such error.
fn at_every_call(fate: impl Fn(usize) -> Option<Fate>) {
    let calls = {
        let (mut node, ..) = ready();
        let end = node.run().end();
        assert!(matches!(end, End::Renewed { .. }), "{end}");
        node.calls.clone()
    };
    let mut bound = Bound::new(2_000, 120);
    for (n, call) in calls.iter().enumerate() {
        for fate in (0..).map_while(&fate) {
            bound.step();
            let (mut node, mut person, realm) = ready();
            let outcome = node.run_with(n, fate);
            assert_eq!(node.calls[n], *call, "the runs are alike");
            if matches!(fate, Fate::Fails(_)) && !node.had_error {
                break;
            }
            match outcome {
                Outcome::Crashed => {}
                // It says so only if it is so.
                Outcome::Over(End::Renewed {
                    realm: there,
                    number,
                }) => {
                    assert_eq!((there, number), (realm, 2), "{call:?}, {fate:?}");
                    is_whole(&mut node, &realm);
                }
                Outcome::Over(End::Stopped {
                    step,
                    why,
                    realm: known,
                }) => {
                    // The first step looks for it.
                    let is_early = step == Step::Look && known == Known::NotMade;
                    assert!(is_early || known == Known::There(realm), "{call:?}: {why}");
                }
                Outcome::Over(end) => panic!("{call:?}, {fate:?}: {end}"),
            }
            let end = person.attend(&mut node);
            let End::Renewed { number, .. } = end else {
                panic!("{end}");
            };
            // A list whose commit nobody answered for is there, and the next
            // one has the next number.
            assert!((2..=3).contains(&number), "{number}");
            is_whole(&mut node, &realm);
        }
    }
}

/// One of these after another.
fn each(fates: &[Fate]) -> impl Fn(usize) -> Option<Fate> + '_ {
    |n| fates.get(n).copied()
}

#[test]
fn a_crash_at_every_call() {
    let crash = |(done, power)| Fate::Crash { done, power };
    at_every_call(each(
        &[(false, true), (true, true), (true, false)].map(crash),
    ));
}

#[test]
fn a_lost_answer_at_every_call() {
    at_every_call(each(&[false, true].map(|done| Fate::Lost { done })));
}

/// A resume erases the root key.
#[test]
fn a_resume_at_every_call() {
    at_every_call(each(&[Fate::Resumed]));
}

/// The run opens the root key once more after a resume, and no more often.
#[test]
fn the_root_key_is_opened_once_more() {
    for times in [1, 2] {
        let (mut node, _, realm) = ready();
        let mut left = times;
        node.fates = Box::new(move |_, call| {
            if call == Call::RootSign && left > 0 {
                left -= 1;
                return Fate::Resumed;
            }
            Fate::Well
        });
        let end = node.run().end();
        assert!(node.logged("the root key is gone, and is opened once more"));
        match end {
            End::Renewed { number: 2, .. } => assert_eq!(times, 1),
            End::Stopped {
                step: Step::Sign,
                why: Stop::Root(RootError::NoRoot),
                realm: known,
            } => assert_eq!((times, known), (2, Known::There(realm))),
            end => panic!("{end}"),
        }
    }
}

#[test]
fn a_service_starts_again_at_every_call() {
    at_every_call(each(&[Service::Keys, Service::Authz].map(Fate::Restart)));
}

#[test]
fn every_error_at_every_call() {
    at_every_call(|n| Some(Fate::Fails(n)));
}

/// The answer to `set_crl` is lost, and the list is stored: one more is never
/// made for that.
#[test]
fn a_lost_answer_of_the_commit() {
    let (mut node, _, realm) = ready();
    let mut is_lost = false;
    node.fates = Box::new(move |_, call| {
        if call == Call::SetCrl && !is_lost {
            is_lost = true;
            return Fate::Lost { done: true };
        }
        Fate::Well
    });
    let end = node.run();
    assert_eq!(end, Outcome::Over(End::Renewed { realm, number: 2 }));
    let sets = |call: &&Call| **call == Call::SetCrl;
    assert_eq!(node.calls.iter().filter(sets).count(), 1);
    is_whole(&mut node, &realm);
}
