// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Cases by hand: the phases, each call that fails, a stop at each call, lost
//! answers and sets that are sent again, and a disk that is damaged.

mod common;

use aspis_authz::{
    SetError,
    error::WaitsFor,
    limits::SWEEPS,
    service::Phase,
    world::{File, Note, SECOND},
};
use common::{Bound, model::*, records::*, sim::*};

const MS: u64 = SECOND / 1000;

fn founded() -> Life<Cheap> {
    Life::founded(1, cheap(0))
}

fn new_person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

/// Every call goes well but the first of this kind.
fn but(op: Op, fate: Fate) -> impl FnMut(usize, Op) -> Fate {
    let mut left = Some(fate);
    move |_, asked| {
        let well = Fate::Well(MS);
        if asked == op {
            left.take().unwrap_or(well)
        } else {
            well
        }
    }
}

#[test]
fn a_realm_is_founded_and_read_again() {
    let mut life = founded();
    life.check();
    life.make(&REGISTRY, &new_person(1));
    life.check();
    for power in [false, true] {
        life.restart(power);
        assert_eq!(life.service.phase(), Phase::Starting);
        let early = life.send(&REGISTRY, &new_person(2));
        assert_eq!(early, Err(SetError::NotNow(WaitsFor::START)));
        life.recover();
        life.check();
        let status = life.service.status();
        assert_eq!((status.epoch, status.signed_epoch), (2, 2));
        assert_eq!((status.generation, status.crl_number), (1, 1));
        assert_eq!(status.realm, Some(realm()));
        assert!(!status.log_filling && !status.tree_filling);
    }
    life.make(&REGISTRY, &new_person(2));
}

#[test]
fn nothing_is_taken_for_a_disk_without_a_realm() {
    // No state: only `store_no_realm` says that there was never a realm.
    let mut life = Life::<Cheap>::new(1, cheap(0));
    assert_eq!(life.service.phase(), Phase::Unknown);
    assert!(life.machine.look().notes.contains(&Note::NoState));
    let key = life.key();
    let person = SetError::NotNow(WaitsFor::PERSON);
    let done = life.turn(|s| genesis().begin(s, &key)).well();
    assert_eq!(done, Err(person));
    assert_eq!(life.send(&ALL, &new_person(1)), Err(person));
    // Storage that doesn't answer isn't a missing state.
    let mut life = founded();
    life.machine.sim().reset(|_, op| match op {
        Op::Open(File::State) => Fate::Refused,
        _ => Fate::Well(MS),
    });
    life.restart(true);
    let mut bound = Bound::new(100, 10);
    while life.machine.look().trace.len() < 20 {
        bound.step();
        life.turn(|s| s.background());
        life.machine.sim().now += 5 * SECOND;
        assert_eq!(life.service.phase(), Phase::Starting);
    }
    life.recover();
    life.check();
    // A state that says "no realm" is one, also after a restart.
    let mut life = Life::<Cheap>::new(1, cheap(0));
    life.turn(|s| s.store_no_realm()).well().unwrap();
    life.restart(true);
    life.idle();
    assert_eq!(life.service.phase(), Phase::NoRealm);
    let early = life.send(&ALL, &new_person(1));
    assert_eq!(early, Err(SetError::NotNow(WaitsFor::REALM)));
    assert!(life.turn(|s| s.store_no_realm()).well().is_err());
}

/// What a restore means is an open question for the project owner. If the
/// answer is another one than `restore::AFTER_A_RESTORE`'s, this changes.
#[test]
fn restored_disks_get_no_root_and_no_set() {
    let mut life = founded();
    life.make(&REGISTRY, &new_person(1));
    life.machine.sim().change_state(|s| {
        s.realm.as_mut().unwrap().restored = true;
    });
    // A restart doesn't end it, and neither does a key that signs.
    for _ in 0..2 {
        life.restart(true);
        life.machine.sim().all_well();
        life.idle();
        assert_eq!(life.service.phase(), Phase::Restored);
        assert!(!life.machine.look().trace.contains(&Op::Sign));
        let newest = life.service.newest(&REPLICA).unwrap();
        assert_eq!((newest.root, newest.current), (None, false));
        let done = life.send(&REGISTRY, &new_person(2));
        assert_eq!(done, Err(SetError::NotNow(WaitsFor::NEW_KEY)));
        let revoke = Asks::new([Ask::Revoke(person_path(1).octets().to_vec())]);
        let done = life.send(&REGISTRY, &revoke);
        assert_eq!(done, Err(SetError::NotNow(WaitsFor::NEW_KEY)));
        // The ceremony may look at the tree, and nobody else.
        let path = person_path(1).octets();
        assert!(life.service.record(&CEREMONY, 2, path, 0).is_ok());
        assert!(life.service.record(&REPLICA, 2, path, 0).is_err());
        assert!(life.service.prove(&CEREMONY, path).is_err());
    }
}

/// The calls that one set makes, when all goes well.
fn calls_of_a_set() -> Vec<Op> {
    let mut life = founded();
    life.machine.sim().all_well();
    life.send(&REGISTRY, &new_person(1)).unwrap();
    life.machine.look().trace.clone()
}

#[test]
fn a_set_is_whole_or_not_there_wherever_it_stops() {
    let calls = calls_of_a_set();
    assert!(calls.len() > 20);
    let commit = calls.iter().position(|c| *c == Op::Commit).unwrap();
    for n in 0..calls.len() {
        for done in [false, true] {
            for power in [false, true] {
                let mut life = founded();
                life.machine.sim().reset(move |i, _| match i == n {
                    true => Fate::Crash { done, power },
                    false => Fate::Well(MS),
                });
                let set = new_person(1);
                let end = life.turn(|s| set.submit(s, &REGISTRY));
                assert!(matches!(end, Done::Crashed));
                let stored = life.settle(&set);
                assert_eq!(stored, n > commit || (n == commit && done), "call {n}");
                life.check();
                life.recover();
                life.check();
                assert_eq!(life.listed(), life.plain);
                // What came of it can be asked by sending it again.
                let again = life.send(&REGISTRY, &set);
                if stored {
                    assert_eq!(again, Err(SetError::Conflict(0)));
                } else {
                    assert_eq!(again, Ok((2, true)));
                }
                life.check();
            }
        }
    }
}

#[test]
fn a_start_goes_on_wherever_it_stops() {
    let mut life = founded();
    life.restart(true);
    life.recover();
    let calls = life.machine.look().trace.clone();
    let never = |n: usize, op: Op| match op {
        Op::Read(_) => vec![Fate::Refused],
        Op::Sign if n > 0 => vec![Fate::Refused, Fate::Silent { done: true }, Fate::Wrong],
        _ => vec![
            Fate::Refused,
            Fate::Silent { done: true },
            Fate::Silent { done: false },
        ],
    };
    for (n, op) in calls.into_iter().enumerate() {
        let mut fates = never(n, op);
        fates.push(Fate::Crash {
            done: true,
            power: false,
        });
        for fate in fates {
            life.machine.sim().reset(move |i, _| match i == n {
                true => fate,
                false => Fate::Well(MS),
            });
            life.restart(false);
            life.idle();
            assert_eq!(life.service.phase(), Phase::Serving, "{op:?} {fate:?}");
            life.check();
        }
    }
}

#[test]
fn a_lost_answer_is_read_back() {
    for done in [false, true] {
        let mut life = founded();
        let silent = Fate::Silent { done };
        life.machine.sim().reset(but(Op::Commit, silent));
        let set = new_person(1);
        let end = life.send(&REGISTRY, &set);
        assert_eq!(end, Err(SetError::Unfinished));
        assert_eq!(life.service.phase(), Phase::Starting);
        // The old root is still given, and nobody takes it for the newest.
        let newest = life.service.newest(&REPLICA).unwrap();
        assert!(newest.root.is_some() && !newest.current);
        assert_eq!(life.settle(&set), done);
        life.recover();
        life.check();
        assert_eq!(life.service.status().epoch, if done { 2 } else { 1 });
    }
}

/// Every kind of change, sent again after it was made and its answer lost.
#[test]
fn a_set_that_is_sent_again_changes_nothing() {
    let object = object(1);
    let head = Head::new(object, 1, 1);
    let grant = GrantAt::new(object, Place(1, 1, 0, 0), 2, 0);
    let made = person_record(0, true);
    let sets = [
        new_person(1),
        Asks::new([Ask::put(
            person_path(0),
            person_record(0, false),
            Some(made.clone()),
        )]),
        Asks::new([Ask::delete(person_path(0), &made)]),
        Asks::new([head.put(None), grant.put(None)]).next(2),
        Asks::new([Ask::Revoke(generation(&object, 1))]),
    ];
    let again = [
        Err(SetError::Conflict(0)),
        Err(SetError::Conflict(0)),
        Err(SetError::Conflict(0)),
        Err(SetError::Moved(3)),
        Ok((2, false)),
    ];
    for (set, want) in sets.iter().zip(again) {
        let mut life = founded();
        life.machine
            .sim()
            .reset(but(Op::Commit, Fate::Silent { done: true }));
        assert_eq!(life.send(&ALL, set), Err(SetError::Unfinished));
        assert!(life.settle(set));
        life.recover();
        assert_eq!(life.send(&ALL, set), want, "{set:?}");
        life.check();
    }
}

#[test]
fn a_call_that_fails_changes_nothing() {
    let storage = SetError::NotNow(WaitsFor::STORAGE);
    let entropy = SetError::NotNow(WaitsFor::ENTROPY);
    for (op, fate, want) in [
        (Op::Commit, Fate::Refused, storage),
        (Op::Commit, Fate::Full, SetError::NoSpace),
        (Op::Entropy, Fate::Refused, entropy),
        (Op::Entropy, Fate::Silent { done: true }, entropy),
    ] {
        let mut life = founded();
        life.machine.sim().reset(but(op, fate));
        assert_eq!(life.send(&REGISTRY, &new_person(1)), Err(want));
        life.check();
        assert_eq!(life.service.phase(), Phase::Serving);
        // The next set begins with the files put back, and isn't charged for
        // the one that failed.
        life.machine.sim().all_well();
        assert_eq!(life.send(&REGISTRY, &new_person(1)), Ok((2, true)));
        let first = life.machine.look().trace[0];
        assert_eq!(first == Op::Revert, op == Op::Commit);
        life.check();
    }
}

#[test]
fn a_file_that_cant_grow_changes_nothing() {
    // Policies of 3 KB, until the records outgrow their first 256 KiB.
    let mut life = founded();
    let big = |n: u64| {
        let name = |i| format!("{n}-{i}");
        let put = |i| Ask::put(policy_path(&name(i)), policy(&name(i), 3_000), None);
        Asks::new((0..20).map(put))
    };
    life.make(&POLICY, &big(1));
    life.make(&POLICY, &big(2));
    life.make(&POLICY, &big(3));
    life.make(&POLICY, &big(4));
    for fate in [Fate::Full, Fate::Refused, Fate::Silent { done: true }] {
        life.machine
            .sim()
            .reset(but(Op::Resize(File::Records), fate));
        life.machine.sim().now += 30 * SECOND;
        let want = match fate {
            Fate::Full => SetError::NoSpace,
            _ => SetError::NotNow(WaitsFor::STORAGE),
        };
        assert_eq!(life.send(&POLICY, &big(5)), Err(want));
        let grew = Op::Resize(File::Records);
        assert!(life.machine.look().trace.contains(&grew));
        life.check();
    }
    life.machine.sim().all_well();
    life.make(&POLICY, &big(5));
    life.check();
}

#[test]
fn no_date_is_no_failure() {
    for fate in [Fate::Refused, Fate::Silent { done: false }] {
        let mut life = founded();
        life.machine.sim().reset(but(Op::Date, fate));
        assert_eq!(life.send(&REGISTRY, &new_person(1)), Ok((2, true)));
        let state = life.machine.look().durable_state().unwrap();
        assert_eq!(state.realm.unwrap().body.contents().issued, None);
        // The segment knows that an entry has no date, so it isn't erased by
        // the date of an older one.
        assert!(state.current().unwrap().1.undated);
        life.check();
        life.make(&REGISTRY, &new_person(2));
        let state = life.machine.look().durable_state().unwrap();
        assert!(!state.current().unwrap().1.undated);
        life.check();
    }
    // A node that never has one.
    let mut life = founded();
    life.machine.sim().date = None;
    life.make(&REGISTRY, &new_person(1));
    life.restart(true);
    life.recover();
    life.check();
}

#[test]
fn an_unsigned_epoch_is_signed_later_with_the_same_body() {
    let mut life = founded();
    life.machine.sim().reset(|_, op| match op {
        Op::Sign => Fate::Refused,
        _ => Fate::Well(0),
    });
    let set = new_person(1);
    assert_eq!(life.send(&REGISTRY, &set), Err(SetError::Unsigned(2)));
    assert!(life.settle(&set));
    life.check();
    let status = life.service.status();
    assert_eq!((status.epoch, status.signed_epoch), (2, 1));
    // No set comes in between.
    let next = life.send(&REGISTRY, &new_person(2));
    assert_eq!(next, Err(SetError::NotNow(WaitsFor::SIGNATURE)));
    // It is tried again after 1 s, then after twice as long, up to 30 s.
    let mut waits = Vec::new();
    let mut bound = Bound::new(100, 10);
    while waits.len() < 8 {
        bound.step();
        let next = life.turn(|s| s.background()).well();
        if let aspis_authz::service::Next::At(at) = next {
            let mut sim = life.machine.sim();
            waits.push((at.0 - sim.now) / SECOND);
            sim.now = at.0;
        }
    }
    assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
    // Another program signs the same body.
    life.restart(true);
    life.recover();
    life.check();
    assert_eq!(life.service.status().signed_epoch, 2);
}

#[test]
fn another_key_signs_nothing() {
    let mut life = founded();
    life.machine.sim().signer = cheap(1);
    life.restart(true);
    life.machine.sim().all_well();
    let mut bound = Bound::new(100, 10);
    while !life.machine.look().notes.contains(&Note::OtherKey(1)) {
        bound.step();
        life.turn(|s| s.background());
        life.machine.sim().now += SECOND;
    }
    assert_eq!(life.service.phase(), Phase::Unsigned);
    assert!(!life.machine.look().trace.contains(&Op::Sign));
    assert_eq!(life.service.newest(&REPLICA).unwrap().root, None);
    life.machine.sim().signer = cheap(0);
    life.recover();
    life.check();
}

#[test]
fn nobody_writes_over_what_is_damaged() {
    let life = founded();
    let state = life.machine.look().durable_state().unwrap();
    let ids = state.ids;
    let realm = state.realm.unwrap();
    let id = life.machine.look().state_id();
    let top = realm.top.unwrap().at.0 * 128;
    drop(life);
    // An octet of each part of the state, the tree's top, and the newest
    // link.
    let page = 4096;
    for (file, at) in [
        (id, 0),
        (id, 300),
        (id, 791),
        (id, page),
        (id, 2 * page),
        (id, 3 * page + 5),
        (ids.nodes, top + 20),
        (ids.links, 40),
        (ids.links, 100),
    ] {
        let mut life = founded();
        life.machine.sim().damage(&file, at);
        life.restart(true);
        let before = life.machine.look().durable.clone();
        life.machine.sim().all_well();
        life.idle();
        assert_eq!(life.service.phase(), Phase::Damaged, "{at}");
        let sim = life.machine.look();
        assert!(matches!(sim.notes.last(), Some(Note::Damaged(_))));
        assert!(
            !sim.trace
                .iter()
                .any(|op| matches!(op, Op::Write(_) | Op::Commit))
        );
        drop(sim);
        assert_eq!(life.service.newest(&REPLICA).unwrap().root, None);
        let done = life.send(&REGISTRY, &new_person(1));
        assert_eq!(done, Err(SetError::NotNow(WaitsFor::PERSON)));
        let now = life.machine.look().durable.clone();
        let same = |id| now[id].get(0, page as usize) == before[id].get(0, page as usize);
        assert!(before.keys().all(same));
    }
    // A later format is named, and left alone as well.
    let mut life = founded();
    life.machine.sim().damage(&id, 9);
    life.restart(true);
    life.idle();
    assert_eq!(life.service.phase(), Phase::Damaged);
    assert_eq!(
        life.machine.look().notes.last(),
        Some(&Note::UnknownFormat(0))
    );
}

/// A node that is met only when a set or a reader comes by.
#[test]
fn damage_that_shows_later_stops_the_service() {
    let mut life = founded();
    let set = Asks::new((1..40).map(|n| Ask::put(person_path(n), person_record(n, true), None)));
    life.make(&REGISTRY, &set);
    let ids = life.machine.look().durable_state().unwrap().ids;
    // Every record's octets, but none that a start reads.
    for unit in 0..45 {
        life.machine.sim().damage(&ids.records, unit * 256 + 3);
    }
    life.restart(true);
    life.recover();
    let path = person_path(1).octets();
    let done = life.turn(|s| s.record(&REPLICA, 2, path, 0)).well();
    assert!(done.is_err());
    assert_eq!(life.service.phase(), Phase::Damaged);
    assert_eq!(life.service.newest(&REPLICA).unwrap().root, None);
}

#[test]
fn no_more_revoked_branches_wait_than_there_is_room_for() {
    let mut life = founded();
    let person = |n| Ask::put(person_path(n), person_record(n, true), None);
    let mark = |n| Ask::Revoke(person_path(n).octets().to_vec());
    let sets = SWEEPS as u64 / 64;
    for i in 0..=sets {
        let set = |of: &dyn Fn(u64) -> Ask| Asks::new((1..=64).map(|n| of(i * 64 + n)));
        life.make(&REGISTRY, &set(&person));
        if i < sets {
            life.make(&REGISTRY, &set(&mark));
        }
    }
    let state = life.machine.look().durable_state().unwrap();
    assert_eq!(state.sweeps.len(), SWEEPS);
    life.check();
    let one = Asks::new([mark(sets * 64 + 1)]);
    let done = life.send(&REGISTRY, &one);
    assert_eq!(done, Err(SetError::NotNow(WaitsFor::SWEEPS)));
    life.check();
    // Anything else goes on, also after a restart.
    life.restart(true);
    life.recover();
    life.make(&REGISTRY, &Asks::new([person(100_000)]));
    life.check();
}
