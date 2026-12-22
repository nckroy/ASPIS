// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a start does with what it finds: each row of both tables, by itself,
//! in the pure decision and in the running service.

mod common;

use aspis_keys::decide::{Case, Seen, Sign, Stored, Why, case, sign};
use aspis_keys::service::{ManageError, Phase, Problem, SignError, WaitsFor};
use aspis_keys::world::{Note, SECOND, STORAGE_LIMIT};
use aspis_keys::{Purpose, Signs, Slot};
use aspis_object_id::{ObjectId, Uuid};
use common::model::*;

const SERIAL: &[u8] = b"DISK-1";

fn signs(serial: Option<&[u8]>, generation: Option<u8>) -> Signs {
    Signs {
        disk_serial: serial.map(<[u8]>::to_vec),
        vm_generation: generation.map(|g| [g; 16]),
    }
}

/// The five pairs of a sign that is stored and one that is seen, with what
/// each says.
const PAIRS: [(Option<u8>, Option<u8>, Sign); 5] = [
    (None, None, Sign::Same),
    (None, Some(1), Sign::Adopt),
    (Some(1), None, Sign::Another),
    (Some(1), Some(1), Sign::Same),
    (Some(1), Some(2), Sign::Another),
];

#[test]
fn each_pair_of_a_sign() {
    for (stored, seen, expected) in PAIRS {
        assert_eq!(sign(stored.as_ref(), seen.as_ref()), expected);
    }
}

/// The first table, with every value of what a row doesn't name.
#[test]
fn each_row_of_the_first_table() {
    let same = signs(Some(SERIAL), Some(1));
    let other = signs(Some(b"DISK-2"), Some(1));
    for counters in [false, true] {
        for moved in [false, true] {
            let seen = |new_machine| Seen {
                new_machine,
                counters,
                signs: if moved { other.clone() } else { same.clone() },
            };
            let stored = |must_renew| Stored::Identity {
                must_renew,
                signs: &same,
            };
            let empty = if counters { Why::SlotLost } else { Why::First };
            let valid = if moved {
                Case::Renew(Why::Moved)
            } else {
                Case::GoOn { adopt: false }
            };
            for new_machine in [false, true] {
                assert_eq!(case(Stored::Unusable, &seen(new_machine)), Case::Fail);
            }
            for stored in [Stored::Empty, stored(false), stored(true)] {
                assert_eq!(case(stored, &seen(true)), Case::Stop);
            }
            assert_eq!(case(Stored::Empty, &seen(false)), Case::Renew(empty));
            assert_eq!(case(stored(true), &seen(false)), Case::Renew(Why::Decided));
            assert_eq!(case(stored(false), &seen(false)), valid);
        }
    }
}

/// Both signs together: either is enough for a new identity, and else either
/// is enough to be adopted.
#[test]
fn both_signs_together() {
    let serial = |n: Option<u8>| n.map(|n| [n]);
    for (a, b, first) in PAIRS {
        for (c, d, second) in PAIRS {
            let (a, b) = (serial(a), serial(b));
            let stored = signs(a.as_ref().map(|s| &s[..]), c);
            let seen = Seen {
                signs: signs(b.as_ref().map(|s| &s[..]), d),
                ..Seen::default()
            };
            let stored = Stored::Identity {
                must_renew: false,
                signs: &stored,
            };
            let both = [first, second];
            let expected = if both.contains(&Sign::Another) {
                Case::Renew(Why::Moved)
            } else {
                Case::GoOn {
                    adopt: both.contains(&Sign::Adopt),
                }
            };
            assert_eq!(case(stored, &seen), expected);
        }
    }
}

// ---- In the running service ---------------------------------------------

/// A machine whose service has run once and made a tree key.
struct Before {
    world: World,
    node: Uuid,
    keys: [ObjectId; 2],
}

fn before(seed: u64) -> Before {
    let (world, keys, tree) = with_tree(seed);
    let node = keys.status().node.unwrap();
    let operational = keys.bind(Purpose::Operational).unwrap();
    drop(keys);
    world.reboot();
    Before {
        world,
        node,
        keys: [tree, operational],
    }
}

/// Runs the service until it serves, or can't. Between any two steps no key
/// signs and no UUID is told, but once it serves.
fn quietly(before: &Before, keys: &mut Service) {
    let mut bound = Bound::new(500, 20);
    while matches!(keys.phase(), Phase::Deciding | Phase::Renewing) {
        bound.step();
        let renewed = keys.phase() == Phase::Renewing && keys.status().node.is_some();
        for key in &before.keys {
            let waits_for = match keys.phase() {
                Phase::Deciding => WaitsFor::Deciding,
                _ => WaitsFor::Renewing,
            };
            assert_eq!(
                keys.sign(key, &DIGEST),
                Err(SignError::NotNow(waits_for)),
                "{:?}",
                keys.status()
            );
            assert_eq!(
                keys.create(Purpose::RpcCa),
                Err(ManageError::NotNow(waits_for))
            );
            assert_eq!(keys.confirm(key), Err(ManageError::NotNow(waits_for)));
            assert_eq!(keys.destroy(key), Err(ManageError::NotNow(waits_for)));
            assert_eq!(
                keys.certify_node("realm.test", 1_800_000_000),
                Err(ManageError::NotNow(waits_for))
            );
        }
        if let Some(node) = keys.status().node {
            assert!(renewed);
            let world = keys.world().clone();
            let disk = &world.see().disk;
            assert_eq!(disk.slot().unwrap().authority(), node);
            assert!(disk.counters.contains_key(&node));
        }
        turn(keys);
    }
}

/// The node went on as before.
fn goes_on(before: &Before, boots: u64) {
    let slot = before.world.see().disk.slot().unwrap();
    let boots_before = slot.boots;
    let mut keys = before.world.start(true);
    quietly(before, &mut keys);
    settle(&mut keys);
    assert_eq!(keys.status().node, Some(before.node));
    assert_eq!(keys.status().locked, 0);
    for key in &before.keys {
        keys.sign(key, &DIGEST).unwrap();
    }
    let slot = before.world.see().disk.slot().unwrap();
    assert_eq!(slot.boots, boots_before + boots);
    assert_eq!(slot.signs.disk_serial, before.world.see().serial);
    assert_eq!(slot.signs.vm_generation, before.world.see().generation);
    assert_eq!(slot.authority(), before.node);
}

/// The node got a new identity, and its realm keys are locked.
fn renews(before: &Before, why: Why) {
    let old = before.world.see().disk.slot().unwrap();
    let mut keys = before.world.start(true);
    quietly(before, &mut keys);
    settle(&mut keys);
    assert!(before.world.see().notes.contains(&Note::Renewing(why)));
    let node = keys.status().node.unwrap();
    assert_ne!(node, before.node);
    let slot = before.world.see().disk.slot().unwrap();
    assert_eq!(slot.incarnation.get(), old.incarnation.get() + 1);
    assert_eq!(slot.former[0], before.node);
    assert_eq!((slot.boots, slot.must_renew), (1, false));
    assert_eq!(slot.realm, None);
    assert_eq!(slot.key_table, old.key_table);
    assert_eq!(slot.signs.disk_serial, before.world.see().serial);
    assert_eq!(slot.signs.vm_generation, before.world.see().generation);
    // The mark came before the search.
    let trace = before.world.see().trace.clone();
    let mark = trace.iter().position(|op| *op == Op::Replace);
    let search = trace.iter().position(|op| *op == Op::GeneratePr(80));
    if why == Why::Decided {
        assert!(mark > search, "a mark that is there isn't written again");
    } else {
        assert!(mark < search);
    }

    let [tree, operational] = before.keys;
    assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::Locked));
    assert_eq!(keys.sign(&operational, &DIGEST), Err(SignError::NoKey));
    assert_eq!(keys.status().locked, 1);
    assert_eq!(keys.create(Purpose::Tree), Err(ManageError::Exists(tree)));
    assert_eq!(keys.confirm(&operational), Err(ManageError::NoSuchKey));
    keys.confirm(&tree).unwrap();
    assert_eq!(keys.status().locked, 0);
    keys.sign(&tree, &DIGEST).unwrap();
    // The same identity holds from then on.
    drop(keys);
    before.world.reboot();
    let mut keys = before.world.start(true);
    settle(&mut keys);
    assert_eq!(keys.status().node, Some(node));
    keys.sign(&tree, &DIGEST).unwrap();
}

fn store_signs(before: &Before, signs: Signs) {
    let mut sim = before.world.sim();
    let mut slot = sim.disk.slot().unwrap();
    slot.signs = signs;
    let record = slot.encode().unwrap().octets().to_vec();
    sim.disk.set_slot(record);
}

/// The second table: every pair, for each of the two signs, with the machine
/// resumed at each moment of the start, or never.
#[test]
fn each_row_of_the_second_table() {
    let mut seed = 100;
    for (stored, seen, says) in PAIRS {
        for generation in [false, true] {
            for resumed_at in [None, Some(1), Some(3), Some(5), Some(9), Some(12)] {
                seed += 1;
                let before = before(seed);
                let serial = |n: Option<u8>| n.map(|n| vec![b'0' + n]);
                if generation {
                    store_signs(&before, signs(Some(SERIAL), stored));
                    before.world.sim().generation = seen.map(|g| [g; 16]);
                } else {
                    store_signs(&before, signs(serial(stored).as_deref(), None));
                    before.world.sim().serial = serial(seen);
                }
                if let Some(op) = resumed_at {
                    let resume: Box<dyn FnOnce(&mut Sim)> = Box::new(|s| s.resume());
                    before.world.sim().scripts.insert(op, resume);
                }
                if says == Sign::Another {
                    renews(&before, Why::Moved);
                } else {
                    goes_on(&before, 1);
                    let adopted = before.world.see().notes.contains(&Note::Adopted);
                    assert_eq!(adopted, says == Sign::Adopt);
                    let blind = before.world.see().notes.contains(&Note::NoSigns);
                    let none = seen.is_none() && !generation;
                    assert_eq!(blind, none, "{stored:?} {seen:?} {generation}");
                }
            }
        }
    }
}

#[test]
fn a_first_boot_makes_an_identity() {
    let world = World::new(1);
    let mut keys = world.start(true);
    assert_eq!(keys.phase(), Phase::Deciding);
    assert_eq!(
        keys.bind(Purpose::Tree),
        Err(SignError::NotNow(WaitsFor::Deciding))
    );
    let status = settle(&mut keys);
    assert_eq!((status.incarnation, status.problem), (1, None));
    assert_eq!((status.disk_serial, status.vm_generation), (true, false));
    assert_eq!(status.waits_for, None);
    let see = world.see();
    assert!(see.notes.contains(&Note::Renewing(Why::First)));
    let slot = see.disk.slot().unwrap();
    assert_eq!((slot.boots, slot.must_renew), (1, false));
    assert!(slot.former.is_empty());
    assert_eq!(status.node, Some(slot.authority()));
    // Its identity, its operational key and one spare: three searches.
    assert_eq!(see.searches, 3);
    // Nothing was written before the search, and the entropy service looked
    // right before `renew`'s pieces.
    let at = |op| see.trace.iter().position(|o| *o == op).unwrap();
    let renew = at(Op::Renew(slot.authority()));
    let pieces = (0..see.trace.len())
        .filter(|n| *n < renew && matches!(see.trace[*n], Op::Put(_)))
        .collect::<Vec<_>>();
    assert_eq!(
        pieces.len(),
        slot.encode().unwrap().octets().len().div_ceil(768)
    );
    assert!(at(Op::GeneratePr(80)) < pieces[0]);
    assert_eq!(see.trace[pieces[0] - 1], Op::Generate(32));
    assert_eq!(renew, pieces.last().unwrap() + 1);
}

/// The counters came back from a backup, and the slot didn't.
#[test]
fn a_volume_without_its_slot_gets_a_new_identity() {
    let before = before(2);
    before.world.sim().disk.set_slot(Vec::new());
    let mut keys = before.world.start(true);
    quietly(&before, &mut keys);
    settle(&mut keys);
    let see = before.world.see();
    assert!(see.notes.contains(&Note::Renewing(Why::SlotLost)));
    assert_eq!(see.disk.counters.len(), 2);
    assert_ne!(keys.status().node, Some(before.node));
    drop(see);
    for key in &before.keys {
        assert_eq!(keys.sign(key, &DIGEST), Err(SignError::NoKey));
    }
}

#[test]
fn a_decision_of_an_earlier_run_holds() {
    let before = before(3);
    let mut sim = before.world.sim();
    let mut slot = sim.disk.slot().unwrap();
    slot.must_renew = true;
    let record = slot.encode().unwrap().octets().to_vec();
    sim.disk.set_slot(record);
    drop(sim);
    renews(&before, Why::Decided);
}

/// A slot that can't be used stops the service, whatever else holds, and
/// nothing is written.
#[test]
fn a_slot_that_cannot_be_used_is_never_written_over() {
    let good = before(4).world.see().disk.clone();
    let mut slots = Vec::new();
    let mut changed = good.slot[0].clone();
    changed[1] = 2;
    slots.push((changed, Problem::UnknownFormat));
    // One half of the genesis key or the other. The rest of the record is
    // for the store's own checksum.
    for at in [30, 500, 2700] {
        let mut changed = good.slot[0].clone();
        changed[at] ^= 1;
        slots.push((changed, Problem::Damaged));
    }
    slots.push((vec![0; 8193], Problem::Damaged));
    slots.push((vec![7; 3], Problem::Damaged));
    for (slot, problem) in slots {
        for (new_machine, serial) in [(0, SERIAL), (1, SERIAL), (0, b"OTHER")] {
            let world = World::new(9);
            let mut sim = world.sim();
            sim.disk = good.clone();
            sim.disk.set_slot(slot.clone());
            sim.new_machines = new_machine;
            sim.serial = Some(serial.to_vec());
            let disk = sim.disk.clone();
            drop(sim);
            let mut keys = world.start(true);
            for _ in 0..40 {
                turn(&mut keys);
            }
            let status = keys.status();
            assert_eq!(
                (status.phase, status.problem),
                (Phase::Failed, Some(problem))
            );
            assert_eq!((status.node, status.incarnation), (None, 0));
            assert!(!keys.wants_reboot());
            assert_eq!(keys.create(Purpose::Tree), Err(ManageError::Stopped));
            assert_eq!(keys.bind(Purpose::Tree), Err(SignError::Stopped));
            assert!(world.see().disk == disk, "it was written to");
        }
    }
}

/// The entropy service noticed a new machine earlier in this boot, perhaps
/// while nobody ran here. Even then the next boot makes the identity, never
/// this one.
#[test]
fn a_new_machine_from_earlier_in_the_boot_stops_every_run() {
    for empty in [false, true] {
        let before = before(5);
        if empty {
            before.world.sim().disk.set_slot(Vec::new());
        }
        before.world.sim().new_machines = 1;
        for _ in 0..3 {
            let mut keys = before.world.start(false);
            for _ in 0..40 {
                for key in &before.keys {
                    keys.sign(key, &DIGEST).unwrap_err();
                }
                turn(&mut keys);
            }
            let status = keys.status();
            assert_eq!(status.phase, Phase::Stopping);
            assert_eq!(status.problem, Some(Problem::NewMachine));
            assert_eq!(status.node, None);
            assert!(keys.wants_reboot());
            let sim = before.world.see();
            assert_eq!(
                sim.disk.slot().map(|s| s.must_renew),
                (!empty).then_some(true)
            );
            assert!(!sim.trace.contains(&Op::GeneratePr(80)));
        }
        before.world.reboot();
        if !empty {
            renews(&before, Why::Decided);
        }
    }
}

/// A start counts once in a boot.
#[test]
fn another_run_in_the_same_boot_does_not_count() {
    let before = before(6);
    let mut keys = before.world.start(false);
    settle(&mut keys);
    assert_eq!(keys.status().node, Some(before.node));
    assert_eq!(before.world.see().disk.slot().unwrap().boots, 1);
}

/// The count, or the sign, can't be stored: it serves all the same, and says
/// so.
#[test]
fn a_start_that_cannot_be_stored_still_serves() {
    for trouble in [Trouble::Offline, Trouble::Never { made: false }] {
        let before = before(7);
        before.world.sim().generation = Some([3; 16]);
        before.world.sim().trouble =
            Some(Box::new(move |op| (op == Op::Replace).then_some(trouble)));
        let mut keys = before.world.start(true);
        until(&mut keys, "serving", |k| k.phase() == Phase::Serving);
        for key in &before.keys {
            keys.sign(key, &DIGEST).unwrap();
        }
        let sim = before.world.see();
        assert!(sim.notes.contains(&Note::StartNotStored));
        assert_eq!(sim.disk.slot().unwrap().boots, 1);
    }
}

/// Nothing is guessed: while a call fails, the service decides nothing.
#[test]
fn it_decides_nothing_until_everybody_has_answered() {
    let ops: [fn(Op) -> bool; 2] = [|op| op == Op::Facts, |op| matches!(op, Op::Read(_))];
    for silent in ops {
        let before = before(8);
        before.world.sim().trouble = Some(Box::new(move |op| {
            silent(op).then_some(Trouble::Never { made: false })
        }));
        let mut keys = before.world.start(true);
        for _ in 0..20 {
            turn(&mut keys);
            assert_eq!(keys.phase(), Phase::Deciding);
        }
        assert_eq!(keys.status().waits_for, Some(WaitsFor::Storage));
        assert!(!before.world.see().trace.contains(&Op::Replace));
        before.world.sim().trouble = None;
        settle(&mut keys);
        assert_eq!(keys.status().node, Some(before.node));
    }
    let before = before(8);
    before.world.sim().entropy_answers = false;
    let mut keys = before.world.start(true);
    for _ in 0..20 {
        turn(&mut keys);
        assert_eq!(keys.phase(), Phase::Deciding);
    }
    assert_eq!(keys.status().waits_for, Some(WaitsFor::Entropy));
    before.world.sim().entropy_answers = true;
    settle(&mut keys);
}

/// With no physical entropy, and after eight searches that found nothing, a
/// node that needs a new identity signs nothing, for ever.
#[test]
fn no_identity_no_signature() {
    for searches in [false, true] {
        let before = before(10);
        let mut sim = before.world.sim();
        sim.serial = Some(b"OTHER".to_vec());
        sim.physical = searches;
        sim.finds_nothing = 8;
        sim.searches = 0;
        drop(sim);
        let mut keys = before.world.start(true);
        for _ in 0..200 {
            turn(&mut keys);
            for key in &before.keys {
                keys.sign(key, &DIGEST).unwrap_err();
            }
            assert_eq!(keys.status().node, None);
        }
        let status = keys.status();
        if searches {
            assert_eq!(status.phase, Phase::Failed);
            assert_eq!(status.problem, Some(Problem::NoKeyFound));
            assert_eq!(before.world.see().searches, 8);
        } else {
            assert_eq!(status.phase, Phase::Renewing);
            assert_eq!(status.waits_for, Some(WaitsFor::Entropy));
        }
        // The next start still knows that it needs one.
        assert!(before.world.see().disk.slot().unwrap().must_renew);
        before.world.reboot();
        before.world.sim().physical = true;
        before.world.sim().finds_nothing = 0;
        before.world.sim().serial = Some(SERIAL.to_vec());
        renews(&before, Why::Decided);
    }
    // Seven are not eight.
    let world = World::new(11);
    world.sim().finds_nothing = 7;
    settle(&mut world.start(true));
}

/// A copy that is made during the search has the same key, so the entropy
/// service is asked once more before the key is stored.
#[test]
fn a_copy_during_the_search_stores_nothing() {
    let world = World::new(12);
    let mut keys = world.start(true);
    until(&mut keys, "a search", |_| {
        world.see().trace.contains(&Op::GeneratePr(80))
    });
    world.sim().become_a_copy();
    until(&mut keys, "a stop", |k| k.wants_reboot());
    let sim = world.see();
    assert!(sim.disk.slot[0].is_empty());
    assert!(sim.disk.counters.is_empty());
    assert_eq!(keys.status().node, None);
}

/// `renew` gets no answer: what holds is read back, and the same key is used
/// again if it isn't there.
#[test]
fn a_new_identity_whose_outcome_is_not_known() {
    for made in [false, true] {
        let world = World::new(13);
        let mut silent = 1;
        world.sim().trouble = Some(Box::new(move |op| {
            if matches!(op, Op::Renew(_)) && silent > 0 {
                silent -= 1;
                return Some(Trouble::Never { made });
            }
            None
        }));
        let mut keys = world.start(true);
        until(&mut keys, "renew", |_| {
            world
                .see()
                .trace
                .iter()
                .any(|op| matches!(op, Op::Renew(_)))
        });
        assert_eq!(keys.status().node, None);
        assert_eq!(keys.phase(), Phase::Renewing);
        until(&mut keys, "serving", |k| k.phase() == Phase::Serving);
        let sim = world.see();
        assert_eq!(sim.disk.counters.len(), 1);
        assert_eq!(sim.disk.slot().map(|s| s.authority()), keys.status().node);
        let renews: Vec<_> = sim
            .trace
            .iter()
            .filter(|op| matches!(op, Op::Renew(_)))
            .collect();
        assert_eq!(renews.len(), if made { 1 } else { 2 });
        assert!(renews.iter().all(|op| *op == renews[0]), "another key");
    }
}

/// The authority has a counter, and this node didn't make it: the key is
/// given up, and the counter stays as it is.
#[test]
fn an_authority_that_has_a_counter_is_never_taken() {
    let world = World::new(14);
    let mut keys = world.start(true);
    let taken = std::rc::Rc::new(std::cell::Cell::new(None));
    let told = taken.clone();
    world.sim().trouble = Some(Box::new(move |op| {
        if let (Op::Renew(authority), None) = (op, told.get()) {
            told.set(Some(authority));
            // It isn't made here: the counter below is put beforehand.
            return Some(Trouble::Never { made: false });
        }
        None
    }));
    until(&mut keys, "renew", |_| taken.get().is_some());
    let first = taken.get().unwrap();
    world.sim().disk.counters.insert(first, 77_777);
    settle(&mut keys);
    let sim = world.see();
    assert_ne!(keys.status().node, Some(first));
    assert_eq!(sim.disk.counters[&first], 77_777);
}

#[test]
fn a_full_counter_table_fails() {
    let before = before(15);
    let mut sim = before.world.sim();
    sim.serial = None;
    for n in 0..63u8 {
        sim.disk.counters.insert(common::former(n), 1);
    }
    drop(sim);
    let mut keys = before.world.start(true);
    until(&mut keys, "failure", |k| k.phase() == Phase::Failed);
    assert_eq!(keys.status().problem, Some(Problem::AuthoritiesFull));
    assert_eq!(before.world.see().disk.counters.len(), 64);
    let slot: Slot = before.world.see().disk.slot().unwrap();
    assert_eq!((slot.authority(), slot.must_renew), (before.node, true));
}

/// The slot names a table that isn't there.
#[test]
fn a_table_that_is_gone_is_made_again() {
    let before = before(16);
    before.world.sim().disk.objects.clear();
    let mut keys = before.world.start(true);
    settle(&mut keys);
    assert!(before.world.see().notes.contains(&Note::TableGone));
    assert_eq!(keys.status().node, Some(before.node));
    keys.create(Purpose::Tree).unwrap();
}

/// Only the newest operational key of a former identity is kept, and
/// seventeen new identities leave sixteen former authorities.
#[test]
fn former_identities_do_not_pile_up() {
    let world = World::new(17);
    let mut keys = world.start(true);
    settle(&mut keys);
    let tree = keys.create(Purpose::Tree).unwrap();
    let mut nodes = vec![keys.status().node.unwrap()];
    for n in 0..17u8 {
        drop(keys);
        world.reboot();
        world.sim().serial = Some(vec![n + 1]);
        keys = world.start(true);
        settle(&mut keys);
        let rows = keys.list();
        assert_eq!(rows.len(), 3, "{rows:?}");
        nodes.insert(0, keys.status().node.unwrap());
        let slot = world.see().disk.slot().unwrap();
        assert_eq!(slot.incarnation.get(), u32::from(n) + 2);
        let kept = nodes.len().min(17);
        assert_eq!(slot.former, nodes[1..kept]);
    }
    keys.confirm(&tree).unwrap();
    keys.sign(&tree, &DIGEST).unwrap();
}

/// Not a wait passes its limit, though the start takes long.
#[test]
fn a_start_with_a_slow_storage_server() {
    for latency in [SECOND, STORAGE_LIMIT - SECOND] {
        let world = World::new(18);
        world.sim().latency = latency;
        let mut keys = world.start(true);
        settle(&mut keys);
    }
    let world = World::new(18);
    world.sim().latency = STORAGE_LIMIT + 1;
    let mut keys = world.start(true);
    for _ in 0..50 {
        turn(&mut keys);
    }
    assert_eq!(keys.phase(), Phase::Deciding);
}
