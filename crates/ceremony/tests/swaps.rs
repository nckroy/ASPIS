// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Another disk is in the place of the ceremony's, from any call of a run on.
//! **What the other one has stays as it is:** it may be the only root key of
//! another realm. And no realm is founded whose root key is on two disks.
//!
//! A disk's driver says that the disk was taken out (`Drive`). The tests also
//! have one that doesn't. Then the run can only look before it writes, and a
//! disk that comes between the look and the write loses.

mod common;
mod node;

use aspis_ceremony::{
    disk::{Area, SECTOR},
    run::{End, Known, Step, Stop},
    world::SECOND,
};
use node::{
    Bound, Call, Fate, HOUR, Node, Usb,
    person::Person,
    watch::{has_root_key, is_whole, realm, says_the_truth},
};

fn new() -> Node {
    let mut node = Node::new(7);
    node.search = 5 * SECOND;
    node
}

/// A new node whose person has answered everything.
fn ready() -> (Node, Person) {
    let mut node = new();
    let mut person = Person::new();
    person.prepare(&mut node);
    node.idle(node.now() + 60 * SECOND, |_| false);
    (node, person)
}

/// The same, whose person has said when the clock was wrong. Such an answer is
/// taken off the disk before it is used.
fn ready_for_one_use() -> (Node, Person) {
    let mut node = new();
    node.run();
    let now = node.now();
    let wrong = node.time.borrow().truth(now + HOUR as u64 * SECOND);
    let confirmed = node.time.borrow_mut().confirm(wrong, now, false, now);
    confirmed.unwrap();
    node.idle(now + 60 * SECOND, |_| false);
    let mut person = Person::new();
    person.looks_at_the_clock = true;
    person.is_there = false;
    person.prepare(&mut node);
    (node, person)
}

/// The disk of another realm.
fn other() -> Usb {
    let mut node = Node::new(8);
    node.search = 5 * SECOND;
    let end = Person::called("other.test").attend(&mut node);
    assert!(matches!(end, End::Founded { .. }), "{end}");
    node.usb.clone()
}

/// Everything on a disk but the results, which are public and are written
/// again.
fn kept(usb: &Usb) -> &[u8] {
    &usb.written[..Area::Results.first() as usize * SECTOR]
}

/// Another disk comes before each of the first calls of a run.
fn at_every_call(make: impl Fn() -> (Node, Person), other: &Usb, noticed: bool, upto: Call) {
    let calls = {
        let (mut node, _) = make();
        let end = node.run().end();
        assert!(matches!(end, End::Founded { .. }), "{end}");
        node.calls.clone()
    };
    let is_empty = kept(other).iter().all(|octet| *octet == 0);
    let last = calls.iter().rposition(|call| *call == upto).unwrap();
    let mut stops = 0;
    let mut bound = Bound::new(1_000, 120);
    for (n, call) in calls.iter().enumerate().take(last + 1) {
        bound.step();
        let (mut node, mut person) = make();
        let disk = other.clone();
        node.before = Box::new(move |node, i, _| {
            if i == n {
                node.swap_disk(&disk, noticed);
            }
        });
        node.watch.is_root_elsewhere = true;
        let outcome = node.run();
        assert_eq!(node.calls[n], *call, "the runs are alike");
        says_the_truth(&node, &outcome);
        let what = format!("{n}, {call:?}: {outcome:?}\n{}", node.told());

        // It came between the look and the write, and nobody noticed.
        let is_lost = !noticed && matches!(call, Call::Write(first) if *first < 256);
        if !is_empty && !is_lost {
            assert!(kept(&node.usb) == kept(other), "{what}");
        }
        let out = node.taken_out.take().unwrap();
        let there = realm(&node);
        let is_out = there.is_some_and(|realm| has_root_key(&out, &realm));
        let is_in = there.is_some_and(|realm| has_root_key(&node.usb, &realm));
        assert_eq!(is_out ^ is_in, there.is_some(), "{what}");
        stops += usize::from(there.is_none());

        // The person finds the right disk.
        if !is_in {
            node.usb = out;
        }
        node.watch.is_root_elsewhere = false;
        node.boot();
        let end = person.attend(&mut node);
        let (End::Founded { realm, .. } | End::Stands { realm, .. }) = end else {
            panic!("{end}\n{}", node.told());
        };
        assert!(there.is_none_or(|there| there == realm));
        is_whole(&mut node, &realm);
    }
    println!("{stops} of {} runs stopped", last + 1);
    assert!(stops > 0);
}

#[test]
fn another_realms_disk_at_every_call() {
    let other = other();
    for noticed in [true, false] {
        at_every_call(ready, &other, noticed, Call::Flush);
    }
}

#[test]
fn an_empty_disk_at_every_call() {
    for noticed in [true, false] {
        at_every_call(ready, &Usb::new(), noticed, Call::Flush);
    }
}

/// The time that is good for one use is taken off its own disk, and off no
/// other.
#[test]
fn another_disk_while_the_time_is_confirmed() {
    let other = other();
    for noticed in [true, false] {
        at_every_call(ready_for_one_use, &other, noticed, Call::Confirm);
    }
}

/// A yes to question 7 is for the root key that it showed, and not for an empty
/// disk either.
#[test]
fn a_yes_is_for_one_disk() {
    let other = other();
    let empty = Usb::new();
    for (disk, noticed) in [
        (&other, true),
        (&other, false),
        (&empty, true),
        (&empty, false),
    ] {
        let (mut node, mut person) = ready();
        node.fates = Box::new(|_, call| match call {
            Call::Found => Fate::Crash {
                done: false,
                power: true,
            },
            _ => Fate::Well,
        });
        node.run();
        person.asked.clear();
        person.prepare(&mut node);
        assert!(person.asked.contains(&7));
        let disk = disk.clone();
        let before = kept(&disk).to_vec();
        node.before = Box::new(move |node, _, call| {
            if call == Call::Seal && node.taken_out.is_none() {
                node.swap_disk(&disk, noticed);
            }
        });
        let end = node.run().end();
        let End::Stopped {
            step: Step::Save,
            why: Stop::OtherDisk,
            realm: Known::NotMade,
        } = end
        else {
            panic!("{end}");
        };
        assert!(node.logged("Another one may be in its place"));
        assert!(kept(&node.usb) == before);
    }
}

/// A disk that says that it has written, and hasn't, or that gives back
/// something else: the run writes no more to it.
#[test]
fn a_disk_that_loses_what_it_is_given() {
    type Change = fn(&mut [u8], &[u8]);
    let cases: [Change; 2] = [
        |now, before| now.copy_from_slice(before),
        |now, _| now[Area::RootFile.first() as usize * SECTOR + 600] ^= 1,
    ];
    for change in cases {
        let (mut node, _) = ready();
        let before = node.usb.written.clone();
        node.before = Box::new(move |node, _, call| {
            if call == Call::Flush {
                change(&mut node.usb.written, &before);
            }
        });
        let end = node.run().end();
        assert!(
            matches!(
                end,
                End::Stopped {
                    step: Step::Save,
                    why: Stop::OtherDisk,
                    realm: Known::NotMade
                }
            ),
            "{end}"
        );
        assert!(node.logged("belongs to no realm"));
        let flushes = node.calls.iter().filter(|call| **call == Call::Flush);
        assert_eq!(flushes.count(), 1);
    }
}

/// A disk that never answers a write: 3 tries, and no realm.
#[test]
fn a_disk_that_takes_no_root_key() {
    for done in [false, true] {
        let (mut node, _) = ready();
        node.fates = Box::new(move |_, call| match call {
            Call::Write(first) if first >= Area::RootFile.first() => Fate::Lost { done },
            _ => Fate::Well,
        });
        let end = node.run().end();
        assert!(
            matches!(
                end,
                End::Stopped {
                    step: Step::Save,
                    why: Stop::NotKept,
                    realm: Known::NotMade
                }
            ),
            "{end}"
        );
        let seals = node.calls.iter().filter(|call| **call == Call::Seal);
        assert_eq!(seals.count(), 3);
    }
}
