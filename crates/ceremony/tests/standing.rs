// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A realm that is there already: its results are written again if they are
//! gone, and a session with the saved root key makes a new revocation list.

mod common;
mod node;

use aspis_ceremony::{
    disk::{Area, Body, Disk, SECTOR, read, write},
    genesis::FileKind,
    ids::{Ids, Place},
    run::{End, Known, Saved, Step, Stop},
    types,
    world::{RootError, SECOND},
};
use aspis_object_id::{Class, ObjectId, Random};
use aspis_tree::record::PrincipalKind;
use node::{Bound, Call, Fate, MINUTE, Node, Outcome, Service, person::Person, watch::is_whole};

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

/// The number of the list that a run has just made: the minute in which it
/// was signed, or more.
#[track_caller]
fn renewed(node: &Node, end: &End, realm: &ObjectId) -> u64 {
    let End::Renewed {
        realm: there,
        number,
    } = end
    else {
        panic!("{end}\n{}", node.told());
    };
    assert_eq!(there, realm);
    let now = node.time.borrow().truth(node.now()).seconds() as u64 / 60;
    assert!((now - 60..=now + 1).contains(number), "{number} at {now}");
    *number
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

/// The realm's first administrator, their group and the authorization service,
/// as the results on the disk name them.
fn named(node: &mut Node) -> [Option<ObjectId>; 3] {
    let body = read(&mut node.usb, Area::Results).unwrap().unwrap();
    let results = body.as_results().unwrap();
    [
        results.administrator,
        results.administrators,
        results.service,
    ]
    .map(|id| id.map(ObjectId::from_octets))
}

/// The results are gone, as after a crash that came just before them.
fn loses_its_results(node: &mut Node) {
    node.usb.write(Area::Results.first(), &[0; SECTOR]).unwrap();
}

/// The realm has grown. Its results name its first objects all the same, and
/// nobody who came later, whoever is in the group.
#[test]
fn a_realm_that_has_grown() {
    let (mut node, _, realm) = founded();
    let first = named(&mut node);
    let [Some(_), Some(group), Some(_)] = first else {
        panic!("a new realm has all three");
    };
    // People who aren't administrators, and then a second administrator.
    for (more, group) in [(5, None), (1, Some(group))] {
        for _ in 0..more {
            node.grow(group);
        }
        loses_its_results(&mut node);
        assert!(stands(&mut node, realm), "{}", node.told());
        assert_eq!(named(&mut node), first);
        is_whole(&mut node, &realm);
    }
    assert_eq!(results(&mut node), (types::SessionKind::Found, 1, 7));
}

/// The first administrator has given the group to somebody else. **That one
/// isn't named as the first,** though nobody else is in the group.
#[test]
fn a_realm_whose_administrator_has_changed() {
    let (mut node, _, realm) = founded();
    let first = named(&mut node);
    let [Some(person), Some(group), _] = first else {
        panic!("a new realm has all three");
    };
    node.hand_over(person, group);
    assert!(!stands(&mut node, realm), "the results are good");

    let end = Person::new().for_a_crl().attend(&mut node);
    let number = renewed(&node, &end, &realm);
    assert_eq!(results(&mut node), (types::SessionKind::Crl, number, 4));
    assert_eq!(named(&mut node), first);
    is_whole(&mut node, &realm);
}

/// One of the first objects is gone: its record was deleted, it was removed
/// for good, or there is something beside it with the same number, so that
/// nobody can tell. The results leave it out, and have everything else.
#[test]
fn first_objects_that_are_gone() {
    type Change = fn(&mut Node, ObjectId);
    let changes: [(&str, Change); 3] = [
        ("deleted", |node, id| node.deletes(id)),
        ("removed", |node, id| node.grow_large(&[id])),
        ("doubled", |node, id| {
            let random = Random::from_octets([1; 5]);
            let (authority, class) = (id.authority(), id.class());
            let other = ObjectId::from_parts(authority, id.sequence(), 1, class, random);
            node.adds(&other, PrincipalKind::PERSON);
        }),
    ];
    for (how, change) in changes {
        for gone in 0..3 {
            let (mut node, _, realm) = founded();
            let mut want = named(&mut node);
            change(&mut node, want[gone].take().unwrap());
            loses_its_results(&mut node);
            assert!(stands(&mut node, realm), "{how}, {gone}: {}", node.told());
            assert_eq!(named(&mut node), want, "{how}, {gone}");
            let lines = [
                "its first administrator ",
                "the administrators' group ",
                "its authorization service ",
            ];
            for (line, id) in lines.iter().zip(want) {
                assert_eq!(node.logged(line), id.is_some(), "{how}, {gone}: {line}");
                if let Some(id) = id {
                    assert!(node.logged(&format!("{line}{id}")), "{line}{id}");
                }
            }
            is_whole(&mut node, &realm);
        }
    }
}

/// Something of another kind has the place of a first object, and isn't taken
/// for it.
#[test]
fn another_kind_in_a_place_is_not_named() {
    let (person, service) = (PrincipalKind::PERSON, PrincipalKind::SERVICE);
    let (group, principal) = (Class::GROUP, Class::PRINCIPAL);
    for (gone, class, kind) in [
        (0, principal, service),
        (0, group, person),
        (1, principal, person),
        (2, principal, person),
        (2, group, service),
    ] {
        let (mut node, _, realm) = founded();
        let mut want = named(&mut node);
        let id = want[gone].take().unwrap();
        node.deletes(id);
        let random = Random::from_octets([7; 5]);
        let other = ObjectId::from_parts(id.authority(), id.sequence(), 1, class, random);
        node.adds(&other, kind);
        loses_its_results(&mut node);
        assert!(stands(&mut node, realm), "{}", node.told());
        assert_eq!(named(&mut node), want, "{class:?} {kind:?} for {gone}");
    }
}

/// 75 principals and a second service, and the first administrator was removed.
fn grown(node: &mut Node) -> [Option<ObjectId>; 3] {
    let [administrator, group, service] = named(node);
    node.grow_large(&[administrator.unwrap()]);
    [None, group, service]
}

/// However large the realm is, each run reads three places of it.
#[test]
fn a_large_realm_is_not_read() {
    let (mut node, _, realm) = founded();
    let want = grown(&mut node);
    node.grow_large(&[]);
    loses_its_results(&mut node);
    assert!(stands(&mut node, realm));
    assert_eq!(named(&mut node), want);
    let items = |call: &&Call| **call == Call::Items;
    assert_eq!(node.calls.iter().filter(items).count(), 3);
}

/// `found` was the last call of a crashed run, and the realm has grown since.
/// The next run writes the results, and may crash at each of its calls.
#[test]
fn a_large_realm_after_a_crash_in_found() {
    let make = || {
        let mut node = Node::new(41);
        node.search = 5 * SECOND;
        let mut person = Person::new();
        person.prepare(&mut node);
        node.fates = Box::new(|_, call| match call {
            Call::Found => Fate::Crash {
                done: true,
                power: true,
            },
            _ => Fate::Well,
        });
        assert_eq!(node.run(), Outcome::Crashed);
        assert!(read(&mut node.usb, Area::Results).unwrap().is_none());
        node.idle(node.now() + MINUTE, |node| {
            node.authz.phase() == aspis_authz::service::Phase::Serving
        });
        let realm = node.authz.status().realm.unwrap();
        // The places are known, and the results aren't there to ask.
        let first = |place| {
            let at = Ids::at(&realm, place).unwrap();
            node.principal_at(&at)
        };
        let [person, group, service] =
            [Place::Administrator, Place::Administrators, Place::Service].map(first);
        node.grow_large(&[person]);
        (node, realm, [None, Some(group), Some(service)])
    };
    let calls = {
        let (mut node, realm, want) = make();
        assert!(stands(&mut node, realm), "{}", node.told());
        assert_eq!(named(&mut node), want);
        is_whole(&mut node, &realm);
        node.calls.clone()
    };
    let mut bound = Bound::new(500, 60);
    for (n, call) in calls.iter().enumerate() {
        for (done, power) in [(false, true), (true, false)] {
            bound.step();
            let (mut node, realm, want) = make();
            let crash = Fate::Crash { done, power };
            assert_eq!(node.run_with(n, crash), Outcome::Crashed);
            assert_eq!(node.calls[n], *call, "the runs are alike");
            stands(&mut node, realm);
            if read(&mut node.usb, Area::Results).unwrap().is_none() {
                // The results were written and never flushed, so that run saw
                // them, and the disk lost them afterwards.
                assert!(done && !power, "{n}, {call:?}");
                node.boot();
                assert!(stands(&mut node, realm), "{}", node.told());
            }
            assert_eq!(named(&mut node), want, "{n}, {call:?}");
            is_whole(&mut node, &realm);
        }
    }
}

/// The same in a session for a new list.
#[test]
fn a_crash_at_every_call_in_a_large_realm() {
    let make = || {
        let (mut node, person, realm) = ready();
        let want = grown(&mut node);
        (node, person, realm, want)
    };
    let calls = {
        let (mut node, _, realm, want) = make();
        let end = node.run().end();
        renewed(&node, &end, &realm);
        assert_eq!(named(&mut node), want);
        is_whole(&mut node, &realm);
        node.calls.clone()
    };
    let mut bound = Bound::new(1_000, 60);
    for (n, call) in calls.iter().enumerate() {
        for (done, power) in [(false, true), (true, false)] {
            bound.step();
            let (mut node, mut person, realm, want) = make();
            let crash = Fate::Crash { done, power };
            assert_eq!(node.run_with(n, crash), Outcome::Crashed);
            assert_eq!(node.calls[n], *call, "the runs are alike");
            let end = person.attend(&mut node);
            renewed(&node, &end, &realm);
            assert_eq!(named(&mut node), want, "{n}, {call:?}");
            is_whole(&mut node, &realm);
        }
    }
}

/// The realm changes while its results are written, just before each call.
/// They are written all the same, with files and numbers that belong together.
#[test]
fn a_change_while_the_results_are_written() {
    let make = || {
        let (mut node, _, realm) = founded();
        node.usb.write(Area::Results.first(), &[0; SECTOR]).unwrap();
        (node, realm)
    };
    let count = {
        let (mut node, realm) = make();
        assert!(stands(&mut node, realm));
        node.calls.len()
    };
    let mut bound = Bound::new(500, 60);
    for n in 0..count {
        bound.step();
        let (mut node, realm) = make();
        node.before = Box::new(move |node, i, _| {
            if i == n {
                node.grow(None);
            }
        });
        assert!(stands(&mut node, realm), "{n}: {}", node.told());
        let (kind, crl_number, _) = results(&mut node);
        assert_eq!((kind, crl_number), (types::SessionKind::Found, 1));
    }
}

/// A new list comes while the results are written. The results have either
/// list, with its own number.
#[test]
fn a_new_list_while_the_results_are_written() {
    let (crl, new_number) = {
        let (mut node, mut person, realm) = ready();
        let end = person.attend(&mut node);
        let number = renewed(&node, &end, &realm);
        (node.public(FileKind::CRL.0), number)
    };
    let make = || {
        let (mut node, _, realm) = founded();
        let first = node.public(FileKind::CRL.0);
        // Later than the list was made, so that it is good.
        for _ in 0..6 {
            node.boot();
        }
        node.usb.write(Area::Results.first(), &[0; SECTOR]).unwrap();
        (node, realm, first)
    };
    let count = {
        let (mut node, realm, _) = make();
        assert!(stands(&mut node, realm));
        node.calls.len()
    };
    let mut seen = [0; 2];
    let mut bound = Bound::new(500, 60);
    for n in 0..count {
        bound.step();
        let (mut node, realm, first) = make();
        let new = crl.clone();
        node.before = Box::new(move |node, i, _| {
            // It takes none while it starts.
            if i == n && node.authz.status().realm.is_some() {
                node.takes_list(&new);
            }
        });
        assert!(stands(&mut node, realm), "{n}: {}", node.told());
        let body = read(&mut node.usb, Area::Results).unwrap().unwrap();
        let results = body.as_results().unwrap();
        let before = results
            .files
            .iter()
            .take_while(|file| file.kind != FileKind::CRL);
        let from: usize = before.map(|file| file.length as usize).sum();
        let octets = results.octets.to_vec();
        let (number, list) = match results.crl_number {
            1 => (0, &first),
            n if n == new_number => (1, &crl),
            other => panic!("list {other}"),
        };
        seen[number] += 1;
        assert!(octets[from..].starts_with(list), "{n}: not its own list");
    }
    assert!(seen.iter().all(|times| *times > 0), "{seen:?}");
}

/// The same in a session for a new list, from its first call on.
#[test]
fn a_change_while_a_list_is_made() {
    let count = {
        let (mut node, ..) = ready();
        node.run();
        node.calls.len()
    };
    let mut bound = Bound::new(500, 60);
    for n in 0..count {
        bound.step();
        let (mut node, _, realm) = ready();
        node.before = Box::new(move |node, i, _| {
            if i == n {
                node.grow(None);
            }
        });
        let End::Renewed {
            realm: there,
            number,
        } = node.run().end()
        else {
            panic!("{n}: {}", node.told());
        };
        assert_eq!(there, realm);
        assert!(
            node.logged("the results are written"),
            "{n}: {}",
            node.told()
        );
        let found = results(&mut node);
        assert_eq!((found.0, found.1), (types::SessionKind::Crl, number));
        assert_eq!(node.authz.status().crl_number, number);
    }
}

/// The last line doesn't say that nothing was changed when the results were.
#[test]
fn results_that_were_written_are_a_change() {
    let (mut node, _, realm) = founded();
    node.usb.write(Area::Results.first(), &[0; SECTOR]).unwrap();
    assert!(stands(&mut node, realm));
    let last = node.log.last().unwrap();
    assert!(
        last.contains("exists, and nothing of it was changed"),
        "{last}"
    );
}

// ---- A new revocation list -----------------------------------------------

#[test]
fn a_new_list() {
    let (mut node, mut person, realm) = ready();
    let end = person.attend(&mut node);
    let first = renewed(&node, &end, &realm);
    is_whole(&mut node, &realm);
    assert_eq!(results(&mut node), (types::SessionKind::Crl, first, 2));
    assert!(node.logged("ceremony: step 5: ") && node.logged("ceremony: step 9: "));

    // The answers still count, so a second start within the hour makes
    // another list, in the same minute. That does no harm.
    let end = person.attend(&mut node);
    assert_eq!(renewed(&node, &end, &realm), first + 1);
    is_whole(&mut node, &realm);
}

/// The epochs and the numbers go on, once the realm has changed.
#[test]
fn a_list_after_other_changes() {
    let (mut node, mut person, realm) = ready();
    for _ in 0..3 {
        node.grow(None);
    }
    let end = person.attend(&mut node);
    let number = renewed(&node, &end, &realm);
    is_whole(&mut node, &realm);
    assert_eq!(results(&mut node), (types::SessionKind::Crl, number, 5));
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
        (
            gone,
            Stop::NotSaved {
                file: Saved::There,
                recovery: Saved::Missing,
            },
        ),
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
        renewed(&node, &end, &realm);
        is_whole(&mut node, &realm);
    }
}

/// The file and the recovery key are kept apart, so one of them is missing
/// quite often. The run says which, and that the other is there. A disk that
/// doesn't answer has lost nothing.
#[test]
fn a_part_of_the_saved_root_key_that_is_missing() {
    const FILE: u32 = Area::RootFile.first();
    const RECOVERY: u32 = Area::RecoveryKey.first();
    for (gone, damaged, words) in [
        (
            vec![RECOVERY],
            vec![],
            "file is there, and its recovery key is missing",
        ),
        (
            (FILE..RECOVERY).collect(),
            vec![],
            "file is missing, and its recovery key is there",
        ),
        (
            (FILE..=RECOVERY).collect(),
            vec![],
            "file is missing, and its recovery key is missing",
        ),
        (
            vec![],
            vec![FILE],
            "file is damaged, and its recovery key is there",
        ),
        (
            vec![],
            vec![RECOVERY],
            "file is there, and its recovery key is damaged",
        ),
    ] {
        let (mut node, _, realm) = ready();
        for sector in gone {
            node.usb.write(sector, &[0; SECTOR]).unwrap();
        }
        for sector in damaged {
            node.usb.write(sector, &[1; SECTOR]).unwrap();
        }
        node.watch.is_root_elsewhere = true;
        let end = node.run().end();
        let End::Stopped {
            why: Stop::NotSaved { .. },
            realm: known,
            ..
        } = end
        else {
            panic!("{end}");
        };
        assert_eq!(known, Known::There(realm));
        assert!(node.logged(words), "{}", node.told());
    }
    let (mut node, ..) = ready();
    let mut looks = 0;
    node.fates = Box::new(move |_, call| {
        looks += u32::from(call == Call::Read(FILE));
        // The first look is question 7's.
        match call == Call::Read(FILE) && looks > 1 {
            true => Fate::Lost { done: false },
            false => Fate::Well,
        }
    });
    let End::Stopped { step, why, .. } = node.run().end() else {
        panic!("{}", node.told());
    };
    let silent = Stop::Silent(aspis_ceremony::run::Service::Disk);
    assert_eq!((step, why), (Step::Keys, silent));
}

/// A second person confirms a time after the new list was signed with the
/// first one's, or public time servers differ from it. It isn't handed in.
#[test]
fn another_time_stops_a_new_list() {
    for differs in [false, true] {
        let (mut node, _, realm) = ready();
        node.before = Box::new(move |node, _, call| {
            if call != Call::EndRoot {
                return;
            }
            let now = node.now();
            let truth = node.time.borrow().truth(now);
            if differs {
                node.time.borrow_mut().set_differs(now);
            } else {
                let confirmed = node.time.borrow_mut().confirm(truth, now, false, now);
                confirmed.unwrap();
            }
        });
        let End::Stopped {
            step,
            why,
            realm: known,
        } = node.run().end()
        else {
            panic!("{}", node.told());
        };
        let want = if differs {
            Stop::NetworkDiffers
        } else {
            Stop::SomebodyElse
        };
        assert_eq!((step, why), (Step::Commit, want));
        assert_eq!(known, Known::There(realm));
        assert!(node.calls.contains(&Call::RootSign));
        assert!(!node.calls.contains(&Call::SetCrl));
        assert_eq!(node.authz.status().crl_number, 1);
    }
}

/// The new list is stored, nobody says so, and then the state can't be read.
/// The run doesn't say that the list wasn't stored.
#[test]
fn a_phase_that_says_nothing_of_the_list() {
    use aspis_interfaces::aspis::authz::v1::types::Phase;
    for (phase, want) in [
        (Phase::DAMAGED, Stop::Damaged),
        (Phase::RESTORED, Stop::Restored(None)),
        (Phase::UNKNOWN, Stop::Phase(Phase::UNKNOWN.0)),
    ] {
        let (mut node, _, realm) = ready();
        node.fates = Box::new(|_, call| match call {
            Call::SetCrl => Fate::Lost { done: true },
            _ => Fate::Well,
        });
        node.before = Box::new(move |node, _, _| {
            if node.calls.contains(&Call::SetCrl) {
                node.says = Some((phase, None));
            }
        });
        let End::Stopped {
            step,
            why,
            realm: known,
        } = node.run().end()
        else {
            panic!("{}", node.told());
        };
        assert_eq!((step, why), (Step::Commit, want));
        assert_eq!(known, Known::There(realm));
        let sets = node.calls.iter().filter(|call| **call == Call::SetCrl);
        assert_eq!(sets.count(), 1);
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
                Outcome::Over(end @ End::Renewed { .. }) => {
                    renewed(&node, &end, &realm);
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
            // A list whose commit nobody answered for is there, and the next
            // one has a higher number.
            let was = node.authz.status().crl_number;
            let end = person.attend(&mut node);
            assert!(renewed(&node, &end, &realm) > was);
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
            End::Renewed { .. } => assert_eq!(times, 1),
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
    let end = node.run().end();
    renewed(&node, &end, &realm);
    let sets = |call: &&Call| **call == Call::SetCrl;
    assert_eq!(node.calls.iter().filter(sets).count(), 1);
    is_whole(&mut node, &realm);
}
