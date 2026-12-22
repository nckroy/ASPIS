// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whose state it is, when the node's authority isn't the one that the state
//! was written under: a disk that was moved, copied or restored, and what a
//! person says where nobody else can know. **`no_realm` is said for two
//! reasons alone:** the state says so, or the key service says that the
//! volume never had another identity.

mod common;

use aspis_authz::{
    ReadError, SetError,
    error::{WaitsFor, Why},
    service::Phase,
    world::{File, Note, SECOND},
};
use common::{Bound, model::*, papers::*, records::*, sim::*};

const MS: u64 = SECOND / 1000;

const PERSON: SetError = SetError::NotNow(WaitsFor::PERSON);

fn new_person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

/// A disk with a realm of two epochs, or without one.
fn disk(realm: bool) -> Life<Cheap> {
    let mut life = Life::new(1, cheap(TREE));
    if realm {
        life.found();
        life.make(&REGISTRY, &new_person(1));
    }
    life
}

/// The service starts again, and looks around.
fn start(life: &mut Life<Cheap>) -> Phase {
    life.restart(true);
    life.machine.sim().all_well();
    life.idle();
    life.service.phase()
}

/// The disk has one state, under the node's authority.
fn has_moved(life: &Life<Cheap>) {
    let sim = life.machine.look();
    assert!(sim.durable.contains_key(&sim.state_id()));
    let old = aspis_object_id::well_known::authz_state(authority(9)).unwrap();
    assert!(
        !sim.durable.contains_key(&old),
        "the old state is still there"
    );
}

fn invalid(why: Why) -> SetError {
    SetError::Invalid { why, index: None }
}

// ---- Each row of the table ---------------------------------------------

#[test]
fn a_state_of_the_nodes_own_goes_on() {
    let mut life = disk(true);
    // Whatever the key service says of the time before.
    life.machine.sim().identity.former = Some(authority(5));
    life.machine.sim().identity.incarnation = 2;
    assert_eq!(start(&mut life), Phase::Serving);
    life.check();
}

#[test]
fn a_new_volume_has_no_realm() {
    let mut life = disk(false);
    assert!(life.machine.look().durable_state().unwrap().realm.is_none());
    let early = life.send(&ALL, &new_person(1));
    assert_eq!(early, Err(SetError::NotNow(WaitsFor::REALM)));
    // The state says so from now on, whatever the key service says.
    life.machine.sim().identity.lost_slot = true;
    assert_eq!(start(&mut life), Phase::NoRealm);
}

/// An image that ran once, without a realm, and was copied or moved.
#[test]
fn a_moved_disk_without_a_realm_has_none() {
    let mut life = disk(false);
    life.machine.sim().moves(8, Some(authority(9)));
    assert_eq!(start(&mut life), Phase::NoRealm);
    has_moved(&life);
    assert!(
        life.machine
            .look()
            .notes
            .contains(&Note::Moved(authority(9)))
    );
    // It can found one.
    life.found();
    life.check();
}

#[test]
fn a_moved_disk_with_a_realm_is_restored() {
    let mut life = disk(true);
    life.machine.sim().moves(8, Some(authority(9)));
    assert_eq!(start(&mut life), Phase::Restored);
    has_moved(&life);
    // It is so for good, until a new key comes: after a restart, and after
    // the disk moves again.
    assert_eq!(start(&mut life), Phase::Restored);
    life.machine.sim().moves(7, Some(authority(8)));
    assert_eq!(start(&mut life), Phase::Restored);
    let done = life.turn(|s| genesis().found(s)).well();
    assert_eq!(done, Err(SetError::Sealed));
}

#[test]
fn a_former_identity_without_its_state_is_unknown() {
    let mut life = disk(true);
    life.machine.sim().moves(8, Some(authority(5)));
    assert_eq!(start(&mut life), Phase::Unknown);
    is_unknown(&mut life);
}

/// As every volume from one of ASPIS's own backups will be. The key service
/// can't say so yet (C25), and the volume looks new without that field.
#[test]
fn a_lost_slot_is_unknown() {
    for realm in [false, true] {
        let mut life = disk(realm);
        life.machine.sim().moves(8, None);
        life.machine.sim().identity.lost_slot = true;
        assert_eq!(start(&mut life), Phase::Unknown);
        is_unknown(&mut life);
    }
    // A later identity of it, whose former one never stored a state.
    let mut life = disk(true);
    life.machine.sim().moves(7, Some(authority(8)));
    life.machine.sim().identity.lost_slot = true;
    assert_eq!(start(&mut life), Phase::Unknown);
    // A volume that had more than one, of which none is named.
    let mut life = disk(true);
    life.machine.sim().moves(8, None);
    life.machine.sim().identity.incarnation = 2;
    assert_eq!(start(&mut life), Phase::Unknown);
}

/// Nothing is written, and nobody gets anything.
fn is_unknown(life: &mut Life<Cheap>) {
    assert!(life.machine.look().notes.contains(&Note::NoState));
    let writes = |op: &Op| matches!(op, Op::Write(_) | Op::Create(_) | Op::Commit);
    assert!(!life.machine.look().trace.iter().any(writes));
    let done = life.turn(|s| genesis().found(s)).well();
    assert_eq!(done, Err(PERSON));
    let set = new_person(2).submit(&mut life.service, &ALL);
    assert_eq!(set, Err(PERSON));
    assert_eq!(life.service.newest(&REPLICA).unwrap().root, None);
    assert_eq!(life.service.status().realm, None);
}

/// Storage or a key service that doesn't answer isn't a missing state.
#[test]
fn no_answer_is_no_reason() {
    for (realm, moved, op) in [
        (true, false, Op::Open(File::State)),
        (false, false, Op::Open(File::State)),
        (true, true, Op::Open(File::Former)),
        (false, true, Op::Open(File::Former)),
        (true, false, Op::Node),
    ] {
        for fate in [Fate::Refused, Fate::Silent { done: false }] {
            let mut life = disk(realm);
            if moved {
                life.machine.sim().moves(8, Some(authority(9)));
            }
            life.machine.sim().reset(move |_, asked| match asked {
                _ if asked == op => fate,
                _ => Fate::Well(MS),
            });
            life.restart(true);
            let mut bound = Bound::new(100, 10);
            while life.machine.look().trace.len() < 20 {
                bound.step();
                life.turn(|s| s.background());
                life.machine.sim().now += 5 * SECOND;
                assert_eq!(life.service.phase(), Phase::Starting, "{op:?}");
            }
            life.machine.sim().all_well();
            life.idle();
            let want = match (realm, moved) {
                (false, _) => Phase::NoRealm,
                (true, false) => Phase::Serving,
                (true, true) => Phase::Restored,
            };
            assert_eq!(life.service.phase(), want);
        }
    }
}

/// A move, a first start and a person's word, each stopped at each call: the
/// next start finds one state, and says what it is.
#[test]
fn a_move_is_whole_or_not_there_wherever_it_stops() {
    let moved = |realm| {
        let life = disk(realm);
        life.machine.sim().moves(8, Some(authority(9)));
        life
    };
    let new = || {
        let life = disk(false);
        life.machine.sim().wipe();
        life
    };
    let cases: [(&dyn Fn() -> Life<Cheap>, Phase); 3] = [
        (&|| moved(true), Phase::Restored),
        (&|| moved(false), Phase::NoRealm),
        (&new, Phase::NoRealm),
    ];
    for (make, want) in cases {
        let mut life = make();
        assert_eq!(start(&mut life), want);
        let calls = life.machine.look().trace.len();
        for n in 0..calls {
            for fate in [
                Fate::Crash {
                    done: false,
                    power: true,
                },
                Fate::Crash {
                    done: true,
                    power: false,
                },
                Fate::Silent { done: false },
                Fate::Silent { done: true },
                Fate::Refused,
            ] {
                let mut life = make();
                life.machine.sim().reset(move |i, op| match i == n {
                    // A date that nobody gives is another test's.
                    true if op != Op::Date => fate,
                    _ => Fate::Well(MS),
                });
                life.restart(true);
                life.idle();
                assert_eq!(life.service.phase(), want, "call {n}: {fate:?}");
                has_one_state(&life);
            }
        }
    }
}

fn has_one_state(life: &Life<Cheap>) {
    let sim = life.machine.look();
    let states = (1..=9).filter(|n| {
        let id = aspis_object_id::well_known::authz_state(authority(*n)).unwrap();
        sim.durable.contains_key(&id)
    });
    assert_eq!(states.count(), 1);
    assert!(sim.durable_state().is_some());
}

/// A state that was moved is read again under its new name.
#[test]
fn a_damaged_former_state_is_left_alone() {
    let mut life = disk(true);
    let id = life.machine.look().state_id();
    life.machine.sim().damage(&id, 300);
    life.machine.sim().moves(8, Some(authority(9)));
    assert_eq!(start(&mut life), Phase::Damaged);
    assert!(life.machine.look().durable.contains_key(&id));
    assert!(!life.machine.look().trace.contains(&Op::Commit));
}

// ---- What a person says ------------------------------------------------

/// A disk whose former identity nobody can name.
fn lost(realm: bool) -> Life<Cheap> {
    let mut life = disk(realm);
    life.machine.sim().moves(8, None);
    life.machine.sim().identity.lost_slot = true;
    assert_eq!(start(&mut life), Phase::Unknown);
    life
}

#[test]
fn a_person_says_whose_state_it_is() {
    for (realm, want) in [(true, Phase::Restored), (false, Phase::NoRealm)] {
        let mut life = lost(realm);
        let settle = |life: &mut Life<Cheap>, node, was| {
            life.turn(|s| s.settle(&CEREMONY, authority(node), was))
                .well()
        };
        // An answer for another machine, and one that names a disk that this
        // one isn't.
        let other = settle(&mut life, 9, Some(authority(9)));
        assert_eq!(other, Err(invalid(Why::OTHER_NODE)));
        let none = settle(&mut life, 9, None);
        assert_eq!(none, Err(invalid(Why::OTHER_NODE)));
        for nowhere in [5, 8] {
            let wrong = settle(&mut life, 8, Some(authority(nowhere)));
            assert_eq!(wrong, Err(SetError::NoState));
        }
        assert_eq!(life.service.phase(), Phase::Unknown);
        // Only the ceremony may say it.
        for caller in [&ALL, &REPLICA, &POLICY] {
            let done = life.turn(|s| s.settle(caller, authority(8), None)).well();
            assert_eq!(done, Err(SetError::NotYours));
        }
        assert_eq!(settle(&mut life, 8, Some(authority(9))), Ok(()));
        assert_eq!(life.service.phase(), Phase::Starting);
        life.idle();
        assert_eq!(life.service.phase(), want);
        has_moved(&life);
        // There is nothing more to say.
        for was in [None, Some(authority(9))] {
            let done = settle(&mut life, 8, was);
            assert_eq!(done, Err(invalid(Why::SETTLED)));
        }
        assert_eq!(start(&mut life), want);
    }
}

#[test]
fn a_person_says_that_there_was_no_realm() {
    // Even if that is wrong, the old tree stays where it is, unread.
    for realm in [false, true] {
        let mut life = lost(realm);
        let before = life.machine.look().durable.clone();
        let done = life.turn(|s| s.settle(&CEREMONY, authority(8), None));
        assert_eq!(done.well(), Ok(()));
        assert_eq!(life.service.phase(), Phase::NoRealm);
        let sim = life.machine.look();
        assert!(before.keys().all(|id| sim.durable.contains_key(id)));
        assert_eq!(sim.durable.len(), before.len() + 5);
        drop(sim);
        assert_eq!(start(&mut life), Phase::NoRealm);
        (life.epoch, life.plain) = Default::default();
        life.machine.sim().bodies.clear();
        life.found();
        life.check();
    }
}

#[test]
fn a_persons_word_whose_answer_is_lost_is_read_back() {
    for was in [None, Some(authority(9))] {
        for done in [false, true] {
            let mut life = lost(true);
            life.machine.sim().reset(move |_, op| match op {
                Op::Commit => Fate::Silent { done },
                _ => Fate::Well(MS),
            });
            let end = life.turn(|s| s.settle(&CEREMONY, authority(8), was));
            assert_eq!(end.well(), Err(SetError::Unfinished));
            assert_eq!(life.service.phase(), Phase::Starting);
            life.machine.sim().all_well();
            life.idle();
            let want = match (done, was) {
                (false, _) => Phase::Unknown,
                (true, None) => Phase::NoRealm,
                (true, Some(_)) => Phase::Restored,
            };
            assert_eq!(life.service.phase(), want);
        }
    }
}

// ---- After a restore ---------------------------------------------------

/// What a restore means is an open question for the project owner. If the
/// answer is another one than `restore::AFTER_A_RESTORE`'s, this changes, and
/// so do the other tests named `restored_*`.
#[test]
fn restored_disks_get_no_root_and_no_set() {
    let mut life = disk(true);
    life.machine.sim().moves(8, Some(authority(9)));
    // A restart doesn't end it, and neither does the old key, which signs
    // again once a person has confirmed it.
    for _ in 0..2 {
        assert_eq!(start(&mut life), Phase::Restored);
        assert!(!life.machine.look().trace.contains(&Op::Sign));
        let newest = life.service.newest(&REPLICA).unwrap();
        assert_eq!((newest.root, newest.current), (None, false));
        let status = life.service.status();
        assert_eq!((status.epoch, status.signed_epoch), (2, 0));
        let new_key = Err(SetError::NotNow(WaitsFor::NEW_KEY));
        assert_eq!(life.send(&REGISTRY, &new_person(2)), new_key);
        let revoke = Asks::new([Ask::Revoke(person_path(1).octets().to_vec())]);
        assert_eq!(life.send(&REGISTRY, &revoke), new_key);
        let list = life.new_crl(crl(2));
        assert_eq!(list, Err(SetError::NotNow(WaitsFor::NEW_KEY)));
        // The ceremony may look at the tree, and nobody else.
        let path = person_path(1).octets();
        assert!(life.service.record(&CEREMONY, 2, path, 0).is_ok());
        assert!(life.service.list(&CEREMONY, 2, &[], None).is_ok());
        assert_eq!(
            life.service.record(&REPLICA, 2, path, 0),
            Err(ReadError::NotNow)
        );
        assert!(life.service.prove(&CEREMONY, path).is_err());
    }
}

/// The way out: a new key, with what was revoked since the backup.
#[test]
fn restored_disks_go_on_with_a_new_key() {
    let mut life = disk(true);
    life.machine.sim().moves(8, Some(authority(9)));
    assert_eq!(start(&mut life), Phase::Restored);
    let again = Asks::new([Ask::Revoke(person_path(1).octets().to_vec())]);
    // The old key, or its certificate, doesn't do.
    let old = life.new_key(&again, TREE_CER, EMPTY_CRL);
    assert_eq!(old, Err(invalid(Why::NOT_NEWER)));
    let another = life.new_key(&again, tree(2, NEXT), EMPTY_CRL);
    assert_eq!(another, Err(invalid(Why::OTHER_KEY)));
    assert_eq!(life.service.phase(), Phase::Restored);
    life.machine.sim().signer = cheap(NEXT);
    let done = life.new_key(&again, tree(2, NEXT), EMPTY_CRL);
    assert_eq!(done, Ok(3));
    assert_eq!(life.service.phase(), Phase::Serving);
    life.check();
    let status = life.service.status();
    assert_eq!((status.generation, status.signed_epoch), (2, 3));
    assert!(life.service.newest(&REPLICA).unwrap().current);
    life.make(&REGISTRY, &new_person(2));
    assert_eq!(start(&mut life), Phase::Serving);
    life.check();
}

/// A new key that doesn't get stored leaves the disk restored.
#[test]
fn restored_disks_stay_so_if_the_new_key_isnt_stored() {
    for done in [false, true] {
        let mut life = disk(true);
        life.machine.sim().moves(8, Some(authority(9)));
        assert_eq!(start(&mut life), Phase::Restored);
        life.machine.sim().signer = cheap(NEXT);
        life.machine.sim().reset(move |_, op| match op {
            Op::Commit => Fate::Silent { done },
            _ => Fate::Well(MS),
        });
        let set = new_person(2);
        let end = life.new_key(&set, tree(2, NEXT), crl(2));
        assert_eq!(end, Err(SetError::Unfinished));
        assert_eq!(life.settle(&set), done);
        life.machine.sim().all_well();
        life.idle();
        let want = if done {
            Phase::Serving
        } else {
            Phase::Restored
        };
        assert_eq!(life.service.phase(), want);
        life.check();
    }
}
