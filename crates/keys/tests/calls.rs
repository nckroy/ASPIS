// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each method of the key service, against the model: the order of what it
//! does, and what becomes of it when the machine changes, the storage server
//! doesn't answer, or the power goes in the middle.

mod common;

use aspis_keys::job::{Job, Outcome};
use aspis_keys::service::{KeyState, ManageError, Phase, Problem, SignError, WaitsFor, Which};
use aspis_keys::world::{Note, PIECE, Piece, SECOND, STORAGE_LIMIT};
use aspis_keys::{Page, Purpose, ROWS, Row, WrappingKey};
use aspis_object_id::{ObjectId, authority};
use common::model::*;

const NOW: i64 = 1_800_000_000;
const REALM: &str = "realm.test";

/// The operations since `from`, but for the slot's pieces.
fn since(world: &World, from: usize) -> Vec<Op> {
    let see = world.see();
    let after = &see.trace[from..];
    let kept = after
        .iter()
        .filter(|op| !matches!(op, Op::Put(_) | Op::Read(_)));
    kept.copied().collect()
}

fn state(keys: &Service, key: &ObjectId) -> Option<KeyState> {
    keys.info(key).ok().map(|(_, state)| state)
}

fn row_of(world: &World, key: &ObjectId) -> Option<usize> {
    let keys = world.see().disk.keys();
    keys.iter().find(|k| k.1.about().key == *key).map(|k| k.0)
}

/// Another start on the same disk, in the next boot.
fn next_boot(world: &World, keys: Service) -> Service {
    drop(keys);
    world.reboot();
    let mut keys = world.start(true);
    settle(&mut keys);
    keys
}

/// The same with the disk in another machine.
fn moved(world: &World, keys: Service) -> Service {
    world.sim().serial = Some(b"DISK-2".to_vec());
    next_boot(world, keys)
}

// ---- sign ---------------------------------------------------------------

/// The four steps: the entropy service's octets, the eventcount, the
/// signature, the eventcount.
#[test]
fn a_signature_takes_its_octets_and_two_looks() {
    let (world, mut keys, tree) = with_tree(1);
    let (ops, looks) = (world.see().trace.len(), world.see().looks);
    let now = world.see().now;
    let signature = keys.sign(&tree, &DIGEST).unwrap();
    assert_eq!(since(&world, ops), [Op::Generate(112)]);
    assert_eq!(world.see().looks, looks + 2);
    assert!(world.see().now - now < SECOND / 10);
    let public = keys.public_key(&tree).unwrap();
    let context = b"aspis.tree.root/1";
    assert!(cheap_verify(public, context, &DIGEST, &signature).is_some());
    assert!(cheap_verify(public, b"", &DIGEST, &signature).is_none());
    // The next one has others.
    assert!(keys.sign(&tree, &DIGEST).unwrap() != signature);
}

/// What changes the machine.
type Change = fn(&mut Sim);

/// Has `change` happen just before one of the four steps.
fn before_step(world: &World, step: usize, change: Change) {
    let mut sim = world.sim();
    match step {
        1 => {
            let next = sim.ops + 1;
            sim.scripts.insert(next, Box::new(change));
        }
        2 => sim.on_look = Some((1, Box::new(change))),
        3 => {
            let world = world.clone();
            while_signing(move || change(&mut world.sim()));
        }
        _ => sim.on_look = Some((2, Box::new(change))),
    }
}

/// The machine becomes another before each step. No answer leaves, and no
/// key signs again in this boot, whoever runs the service.
#[test]
fn a_new_machine_before_each_step_of_a_signature() {
    let noticed: Change = |s| {
        s.become_a_copy();
        s.look();
    };
    let unseen: Change = |s| s.become_a_copy();
    for (step, change) in [
        (1, unseen),
        (1, noticed),
        (2, noticed),
        (3, noticed),
        (4, noticed),
    ] {
        let (world, mut keys, tree) = with_tree(2);
        before_step(&world, step, change);
        assert_eq!(
            keys.sign(&tree, &DIGEST),
            Err(SignError::Stopped),
            "step {step}"
        );
        assert_eq!(world.see().new_machines, 1, "step {step}");
        assert_eq!(keys.phase(), Phase::Stopping);
        assert_eq!(keys.status().node, None);
        // The mark isn't there yet. Another run must stop all the same.
        assert!(!world.see().disk.slot().unwrap().must_renew);
        drop(keys);
        for _ in 0..2 {
            let mut keys = world.start(false);
            for _ in 0..30 {
                keys.sign(&tree, &DIGEST).unwrap_err();
                turn(&mut keys);
            }
            assert!(keys.wants_reboot());
            assert!(world.see().disk.slot().unwrap().must_renew);
        }
        world.reboot();
        let mut keys = world.start(true);
        settle(&mut keys);
        assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::Locked));
    }
}

/// The machine is resumed before each step: nothing leaves, since a copy
/// may have drawn the same octets. After the pause the same key signs.
#[test]
fn a_resume_before_each_step_of_a_signature() {
    for step in 1..=4 {
        let (world, mut keys, tree) = with_tree(3);
        let node = keys.status().node;
        before_step(&world, step, |s| s.resume());
        let refused = Err(SignError::NotNow(WaitsFor::Reseed));
        assert_eq!(keys.sign(&tree, &DIGEST), refused, "step {step}");
        // The pause goes on, and nobody waits for its end.
        let now = world.see().now;
        assert_eq!(keys.sign(&tree, &DIGEST), refused);
        assert!(world.see().now - now < SECOND / 10);
        world.sim().now += SECOND;
        keys.sign(&tree, &DIGEST).unwrap();
        assert_eq!(keys.status().node, node);
        assert_eq!(world.see().disk.slot().unwrap().incarnation.get(), 1);
    }
}

/// A key that is there signs without physical entropy.
#[test]
fn a_signature_needs_no_physical_entropy() {
    let (world, mut keys, tree) = with_tree(4);
    world.sim().physical = false;
    keys.sign(&tree, &DIGEST).unwrap();
    keys.create(Purpose::RpcCa).unwrap();
    // The next spare needs it.
    turn(&mut keys);
    turn(&mut keys);
    assert_eq!(keys.status().waits_for, Some(WaitsFor::Entropy));
    assert_eq!(keys.create(Purpose::HttpsCa), Err(ManageError::NoSpare));
}

#[test]
fn zeros_are_drawn_again() {
    let (world, mut keys, tree) = with_tree(5);
    world.sim().zeros = 2;
    keys.sign(&tree, &DIGEST).unwrap();
    world.sim().zeros = 3;
    let refused = Err(SignError::NotNow(WaitsFor::Entropy));
    assert_eq!(keys.sign(&tree, &DIGEST), refused);
    keys.sign(&tree, &DIGEST).unwrap();
}

/// The entropy service doesn't answer: no signature until it does.
#[test]
fn no_signature_without_an_answer() {
    let (world, mut keys, tree) = with_tree(6);
    let refused = Err(SignError::NotNow(WaitsFor::Entropy));
    world.sim().entropy_answers = false;
    assert_eq!(keys.sign(&tree, &DIGEST), refused);
    // It moved, and nobody says why.
    world.sim().restores += 1;
    turn(&mut keys);
    assert_eq!(keys.sign(&tree, &DIGEST), refused);
    world.sim().entropy_answers = true;
    // The first answer finds the count moved, so its octets don't count.
    keys.sign(&tree, &DIGEST).unwrap_err();
    keys.sign(&tree, &DIGEST).unwrap();
}

/// The service loses the restore eventcount, and the entropy service goes on
/// answering without giving it back. Nothing says any more whether the machine
/// was resumed, so nothing leaves and no key is made, however long that lasts
/// and however often somebody asks. When it is back, the same keys sign.
#[test]
fn nothing_is_signed_without_the_eventcount() {
    let (world, mut keys, tree) = with_tree(31);
    let slot = world.see().disk.slot().unwrap().incarnation;
    world.sim().eventcount = false;
    world.sim().brings_eventcount = false;
    let refused = SignError::NotNow(WaitsFor::Entropy);
    let ours = ManageError::NotNow(WaitsFor::Entropy);
    let searches = world.see().searches;
    for round in 0..6 {
        assert_eq!(keys.sign(&tree, &DIGEST), Err(refused), "round {round}");
        assert_eq!(keys.create(Purpose::RpcCa), Err(ours), "round {round}");
        let made = keys.certify_node(REALM, NOW, None, Which::Operational);
        assert_eq!(made, Err(ours), "round {round}");
        turn(&mut keys);
        assert_eq!(keys.status().waits_for, Some(WaitsFor::Entropy));
        assert_eq!(keys.status().phase, Phase::Serving);
        // What another copy may have too.
        assert!(!keys.status().spare);
    }
    assert_eq!(world.see().searches, searches);
    world.sim().brings_eventcount = true;
    settle(&mut keys);
    keys.sign(&tree, &DIGEST).unwrap();
    assert_eq!(world.see().disk.slot().unwrap().incarnation, slot);
}

/// The same, and then the machine is copied. No answer leaves on the copy.
/// The entropy service's own count says what it is, and the service stops.
#[test]
fn a_copy_is_noticed_without_the_eventcount() {
    let (world, mut keys, tree) = with_tree(32);
    world.sim().eventcount = false;
    world.sim().brings_eventcount = false;
    for _ in 0..3 {
        keys.sign(&tree, &DIGEST).unwrap_err();
        turn(&mut keys);
    }
    world.sim().become_a_copy();
    assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::Stopped));
    assert_eq!(keys.phase(), Phase::Stopping);
    until(&mut keys, "the mark", |k| k.wants_reboot());
    assert!(world.see().disk.slot().unwrap().must_renew);

    // It was one before this run began, and the eventcount never came.
    drop(keys);
    let mut keys = world.start(false);
    assert_eq!(keys.sign(&tree, &DIGEST).unwrap_err(), {
        SignError::NotNow(WaitsFor::Deciding)
    });
    until(&mut keys, "a stop", |k| k.wants_reboot());
    assert!(!world.see().eventcount);
}

/// A run that never gets the eventcount doesn't decide whose the disk is. As
/// soon as it has it, it goes on.
#[test]
fn a_start_waits_for_the_eventcount() {
    let (world, keys, tree) = with_tree(33);
    drop(keys);
    world.sim().brings_eventcount = false;
    let mut keys = world.start(false);
    for _ in 0..5 {
        turn(&mut keys);
        let status = keys.status();
        assert_eq!(status.phase, Phase::Deciding);
        assert_eq!(status.waits_for, Some(WaitsFor::Entropy));
        keys.sign(&tree, &DIGEST).unwrap_err();
    }
    world.sim().brings_eventcount = true;
    settle(&mut keys);
    keys.sign(&tree, &DIGEST).unwrap();
}

/// Nobody asks for anything, and still a new machine is noticed within 5
/// seconds of the entropy service's own look.
#[test]
fn an_idle_service_looks_too() {
    let (world, mut keys, _) = with_tree(7);
    world.sim().become_a_copy();
    world.sim().look();
    let now = world.see().now;
    until(&mut keys, "a stop", |k| k.phase() == Phase::Stopping);
    assert!(world.see().now - now <= 5 * SECOND);
    until(&mut keys, "the mark", |k| k.wants_reboot());
    assert!(world.see().disk.slot().unwrap().must_renew);
}

/// The slot can't be marked: the service stops all the same, and says so.
#[test]
fn a_copy_that_cannot_be_marked() {
    for trouble in [
        Trouble::Offline,
        Trouble::Never { made: false },
        Trouble::Never { made: true },
    ] {
        let (world, mut keys, tree) = with_tree(8);
        world.sim().trouble = Some(Box::new(move |op| (op == Op::Replace).then_some(trouble)));
        world.sim().become_a_copy();
        keys.sign(&tree, &DIGEST).unwrap_err();
        until(&mut keys, "the end", |k| k.wants_reboot());
        let made = trouble == Trouble::Never { made: true };
        assert_eq!(world.see().notes.contains(&Note::MarkNotStored), !made);
        assert_eq!(world.see().disk.slot().unwrap().must_renew, made);
        assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::Stopped));
    }
}

// ---- create and destroy -------------------------------------------------

#[test]
fn create_puts_the_wrapping_key_first() {
    let (world, mut keys, tree) = with_tree(9);
    let ops = world.see().trace.len();
    let key = keys.create(Purpose::RpcCa).unwrap();
    let row = row_of(&world, &key).unwrap();
    let expected = [
        Op::Generate(37),
        Op::Replace,
        Op::Generate(12),
        Op::WriteRow(row),
    ];
    assert_eq!(since(&world, ops), expected);
    assert_eq!(keys.bind(Purpose::RpcCa), Ok(key));
    let (about, state) = keys.info(&key).unwrap();
    assert_eq!((about.purpose, state), (Purpose::RpcCa, KeyState::Live));
    assert_eq!(key.authority(), keys.status().node.unwrap());
    keys.sign(&key, &DIGEST).unwrap();

    // It never waits: there is no spare until the next search is done.
    assert_eq!(keys.create(Purpose::HttpsCa), Err(ManageError::NoSpare));
    assert_eq!(keys.create(Purpose::Tree), Err(ManageError::Exists(tree)));
    let changes = world.see().changes;
    settle(&mut keys);
    assert!(world.see().changes > changes);
    keys.create(Purpose::HttpsCa).unwrap();
    assert_eq!(keys.list().len(), 4);
}

/// The power goes between the slot and the table. The next key in that row
/// has another wrapping key.
#[test]
fn a_crash_in_create_between_the_slot_and_the_table() {
    let (world, mut keys, _) = with_tree(10);
    let slot = world.see().disk.slot[0].clone();
    let ops = world.see().ops;
    // Generate, the pieces, Replace.
    let at = ops + 1 + slot.len().div_ceil(PIECE) + 1;
    world.sim().crash_at = Some((at, When::After));
    assert!(crashes(|| keys.create(Purpose::RpcCa)).is_err());
    assert_eq!(world.see().trace.last(), Some(&Op::Replace));
    let left = wrapping_key_in(&world.see().disk.slot[0], 2).unwrap();
    assert_eq!(wrapping_key_in(&slot, 2), None);

    let mut keys = next_boot(&world, keys);
    assert_eq!(keys.bind(Purpose::RpcCa), Err(SignError::NoKey));
    assert_eq!(keys.list().len(), 2, "a wrapping key alone is no row");
    let key = keys.create(Purpose::RpcCa).unwrap();
    assert_eq!(row_of(&world, &key), Some(2));
    let sim = world.see();
    for copy in &sim.disk.slot {
        assert_ne!(wrapping_key_in(copy, 2).unwrap(), left);
    }
}

#[test]
fn destroy_takes_the_wrapping_key_first() {
    let (world, mut keys, tree) = with_tree(11);
    let row = row_of(&world, &tree).unwrap();
    let secret = wrapping_key_in(&world.see().disk.slot[0], row).unwrap();
    let page = world.see().disk.table().unwrap()[row];
    let ops = world.see().trace.len();
    keys.destroy(&tree).unwrap();
    assert_eq!(since(&world, ops), [Op::Replace, Op::WriteRow(row)]);
    let sim = world.see();
    for copy in &sim.disk.slot {
        assert_eq!(wrapping_key_in(copy, row), None);
        assert!(!copy.windows(32).any(|w| w == secret));
    }
    assert_eq!(sim.disk.table().unwrap()[row], [0; 4096]);
    drop(sim);
    assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::NoKey));
    assert_eq!(keys.public_key(&tree), Err(SignError::NoKey));
    assert_eq!(keys.destroy(&tree), Err(ManageError::NoSuchKey));

    // The old row put back is a destroyed one, and then another key's
    // wrapping key doesn't open it.
    world.sim().disk.table_mut()[row] = page;
    let mut keys = next_boot(&world, keys);
    assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::NoKey));
    assert_eq!(world.see().disk.table().unwrap()[row], [0; 4096]);
    let next = keys.create(Purpose::Tree).unwrap();
    assert_eq!(row_of(&world, &next), Some(row));
    world.sim().disk.table_mut()[row] = page;
    let mut keys = next_boot(&world, keys);
    assert_eq!(state(&keys, &tree), Some(KeyState::Damaged));
    assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::NoKey));
    // With the wrapping key that it had, it would have opened.
    let Ok(Page::Key(old)) = Page::read(&page, true) else {
        panic!("not a row");
    };
    assert_eq!(old.about().key, tree);
    assert!(WrappingKey::new(&secret).is_some());
}

/// The power goes between the slot and the table: the key is destroyed, not
/// damaged, and its row is cleared by the next start.
#[test]
fn a_crash_in_destroy_between_the_slot_and_the_table() {
    let (world, mut keys, tree) = with_tree(12);
    let row = row_of(&world, &tree).unwrap();
    let ops = world.see().ops;
    let pieces = world.see().disk.slot[0].len().div_ceil(PIECE);
    world.sim().crash_at = Some((ops + pieces + 1, When::After));
    assert!(crashes(|| keys.destroy(&tree)).is_err());
    assert_eq!(world.see().trace.last(), Some(&Op::Replace));
    assert_ne!(world.see().disk.table().unwrap()[row], [0; 4096]);

    drop(keys);
    let mut keys = world.start(false);
    let mut listed = Vec::new();
    until(&mut keys, "serving", |k| {
        listed.extend(k.list());
        k.phase() == Phase::Serving
    });
    let ends: Vec<_> = listed.iter().filter(|l| l.row == row).collect();
    assert!(!ends.is_empty() && ends.iter().all(|l| l.state == KeyState::Destroyed));
    settle(&mut keys);
    assert_eq!(world.see().disk.table().unwrap()[row], [0; 4096]);
    assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::NoKey));
}

/// The disk fails between the slot's two copies. The key's end isn't said to
/// be done until neither copy has its wrapping key.
#[test]
fn a_disk_that_fails_in_the_middle_of_destroy() {
    let (world, mut keys, tree) = with_tree(13);
    let row = row_of(&world, &tree).unwrap();
    let mut failures = 2;
    world.sim().trouble = Some(Box::new(move |op| {
        if op == Op::Replace && failures > 0 {
            failures -= 1;
            return Some(Trouble::Media);
        }
        None
    }));
    let has = |world: &World| {
        let sim = world.see();
        let each = sim.disk.slot.iter();
        each.map(|c| wrapping_key_in(c, row).is_some())
            .collect::<Vec<_>>()
    };
    assert_eq!(keys.destroy(&tree), Err(ManageError::Unfinished));
    assert_eq!(has(&world), [false, true]);
    let waits = Err(SignError::NotNow(WaitsFor::Storage));
    assert_eq!(keys.sign(&tree, &DIGEST), waits);
    // Until then nothing else is changed.
    assert_eq!(keys.destroy(&tree), Err(ManageError::StorageOffline));
    let done = |k: &Service| k.info(&tree).is_err();
    until(&mut keys, "the end of the key", |k| {
        assert!(!done(k) || !has(&world).contains(&true));
        done(k)
    });
    assert_eq!(has(&world), [false, false]);
    assert_eq!(keys.destroy(&tree), Err(ManageError::NoSuchKey));
}

/// The power goes between the slot's two copies while a key is destroyed. No
/// later run clears the row, or says that there is no such key, until neither
/// copy has its wrapping key. That includes a run whose own first write of the
/// slot fails before the second copy.
#[test]
fn a_crash_between_the_slots_two_copies() {
    for (first_run, fails) in [(false, 0), (true, 0), (true, 1), (true, 2)] {
        let (world, mut keys, tree) = with_tree(34);
        let row = row_of(&world, &tree).unwrap();
        let has = |world: &World| {
            let sim = world.see();
            sim.disk
                .slot
                .each_ref()
                .map(|c| wrapping_key_in(c, row).is_some())
        };
        let pieces = world.see().disk.slot[0].len().div_ceil(PIECE);
        let at = world.see().ops + pieces + 1;
        world.sim().crash_at = Some((at, When::Half));
        assert!(crashes(|| keys.destroy(&tree)).is_err());
        assert_eq!(has(&world), [false, true]);
        if first_run {
            world.reboot();
        } else {
            world.sim().crash_at = None;
        }
        let mut left = fails;
        world.sim().trouble = Some(Box::new(move |op| {
            (op == Op::Replace && left > 0).then(|| {
                left -= 1;
                Trouble::Media
            })
        }));
        let mut keys = world.start(first_run);
        let mut bound = Bound::new(200, 20);
        loop {
            bound.step();
            let clear = world.see().disk.table().unwrap()[row] == [0; 4096];
            let gone = keys.destroy(&tree) == Err(ManageError::NoSuchKey);
            let told = gone && !keys.list().iter().any(|l| l.row == row);
            assert!(!(clear || told) || has(&world) == [false, false], "{fails}");
            if clear && told {
                break;
            }
            turn(&mut keys);
        }
    }
}

/// Nobody answered for a change. The next change is made only once it was read
/// back what holds, whoever asks for it, and though the service had no turn of
/// its own in between. Else it would put the old slot back, and with it the
/// destroyed key's wrapping key.
#[test]
fn an_unknown_outcome_is_read_back_before_the_next_change() {
    type Next = fn(&mut Service, &ObjectId) -> Result<(), ManageError>;
    let next: [Next; 4] = [
        |k, _| k.create(Purpose::HttpsCa).map(drop),
        |k, rpc| k.confirm(rpc),
        |k, rpc| k.destroy(rpc),
        |k, _| {
            k.certify_node(REALM, NOW, None, Which::Operational)
                .map(drop)
        },
    ];
    let troubles = [
        Trouble::Media,
        Trouble::Never { made: true },
        Trouble::Never { made: false },
    ];
    for call in next {
        for trouble in troubles {
            for row_write in [false, true] {
                let (world, mut keys, tree) = with_tree(35);
                let rpc = keys.create(Purpose::RpcCa).unwrap();
                let mut keys = moved(&world, keys);
                let mut armed = true;
                let hit = move |op| match row_write {
                    true => matches!(op, Op::WriteRow(_)),
                    false => op == Op::Replace,
                };
                if !row_write {
                    keys.confirm(&tree).unwrap();
                }
                world.sim().trouble = Some(Box::new(move |op| {
                    (hit(op) && std::mem::take(&mut armed)).then_some(trouble)
                }));
                let row = row_of(&world, &tree).unwrap();
                let secret = wrapping_key_in(&world.see().disk.slot[0], row).unwrap();
                let changed = match row_write {
                    true => keys.confirm(&tree),
                    false => keys.destroy(&tree),
                };
                assert_eq!(changed, Err(ManageError::Unfinished));

                world.sim().now += 11 * STORAGE_LIMIT;
                let from = world.see().trace.len();
                call(&mut keys, &rpc).unwrap();
                let trace = world.see().trace[from..].to_vec();
                let read = match row_write {
                    true => Op::ReadRow(row),
                    false => Op::Read(0),
                };
                let first = trace
                    .iter()
                    .find(|op| !matches!(op, Op::Generate(_) | Op::GeneratePr(_) | Op::Machine));
                assert_eq!(first, Some(&read), "{trouble:?}");
                let made = trouble != Trouble::Never { made: false };
                assert_eq!(keys.sign(&tree, &DIGEST).is_ok(), row_write == made);
                if !row_write && made {
                    for copy in &world.see().disk.slot {
                        assert!(!copy.windows(32).any(|w| w == secret));
                    }
                }
            }
        }
    }
}

/// The row can't be cleared. The key is gone all the same.
#[test]
fn a_row_that_cannot_be_cleared_yet() {
    let (world, mut keys, tree) = with_tree(14);
    let row = row_of(&world, &tree).unwrap();
    world.sim().trouble = Some(Box::new(|op| {
        matches!(op, Op::WriteRow(_)).then_some(Trouble::Offline)
    }));
    keys.destroy(&tree).unwrap();
    let listed = keys.list();
    let at = listed.iter().find(|l| l.row == row).unwrap();
    assert_eq!((at.state, &at.about), (KeyState::Destroyed, &None));
    world.sim().trouble = None;
    settle(&mut keys);
    until(&mut keys, "a clear row", |k| k.list().len() == 1);
    assert_eq!(world.see().disk.table().unwrap()[row], [0; 4096]);
}

/// Every row is taken by something that nobody may write over.
#[test]
fn a_full_table_and_rows_of_a_later_version() {
    let (world, mut keys, tree) = with_tree(15);
    let mut sim = world.sim();
    let mut slot = sim.disk.slot().unwrap();
    for row in 2..ROWS {
        let secret = WrappingKey::new(&[row as u8; 32]).unwrap();
        slot.wrapping_keys.set(row, Some(secret));
    }
    let record = slot.encode().unwrap().octets().to_vec();
    sim.disk.set_slot(record);
    for row in 2..ROWS {
        let mut page = [0; 4096];
        // Five octets of a row of format 2, or a page of nonsense.
        page[..9].copy_from_slice(&[0, 0, 0, 5, 0, 2, 1, 0, 1]);
        if row >= 5 {
            page = [0xee; 4096];
        }
        sim.disk.table_mut()[row] = page;
    }
    let table = sim.disk.table().unwrap().clone();
    drop(sim);
    keys = next_boot(&world, keys);
    let states: Vec<_> = keys.list().iter().map(|l| l.state).collect();
    let mut expected = vec![KeyState::Live; 2];
    expected.extend([KeyState::Unknown; 3]);
    expected.extend([KeyState::Damaged; 3]);
    assert_eq!(states, expected);
    assert_eq!(keys.create(Purpose::RpcCa), Err(ManageError::NoRoom));
    keys.sign(&tree, &DIGEST).unwrap();
    assert!(*world.see().disk.table().unwrap() == table);
    // A key that goes makes room.
    keys.destroy(&tree).unwrap();
    keys.create(Purpose::RpcCa).unwrap();
}

/// One key is damaged: the others work, its purpose is free, and it goes when
/// somebody asks for that.
#[test]
fn a_damaged_key_harms_no_other() {
    for purpose in [Purpose::Tree, Purpose::Operational] {
        let (world, mut keys, tree) = with_tree(16);
        let operational = keys.bind(Purpose::Operational).unwrap();
        let (hit, other) = match purpose {
            Purpose::Tree => (tree, operational),
            _ => (operational, tree),
        };
        let row = row_of(&world, &hit).unwrap();
        world.sim().disk.table_mut()[row][2600] ^= 4;
        let page = world.see().disk.table().unwrap()[row];
        keys = next_boot(&world, keys);
        assert_eq!(state(&keys, &hit), Some(KeyState::Damaged));
        assert_eq!(keys.sign(&hit, &DIGEST), Err(SignError::NoKey));
        assert_eq!(keys.confirm(&hit), Err(ManageError::Damaged));
        keys.sign(&other, &DIGEST).unwrap();
        // A new operational key is made without anybody asking.
        let next = match purpose {
            Purpose::Tree => keys.create(Purpose::Tree).unwrap(),
            _ => keys.bind(Purpose::Operational).unwrap(),
        };
        assert_ne!(next, hit);
        keys.sign(&next, &DIGEST).unwrap();
        assert_eq!(world.see().disk.table().unwrap()[row], page);
        keys.destroy(&hit).unwrap();
        assert_eq!(world.see().disk.table().unwrap()[row], [0; 4096]);
    }
}

/// A page that can't be read, or whose length is broken, shows no key. So its
/// key can't be ended by its ID, and is ended by the row's number. Until then
/// it could come back.
#[test]
fn a_row_that_shows_no_key_is_ended_by_its_number() {
    for unreadable in [false, true] {
        for trouble in [None, Some(true), Some(false)] {
            let (world, keys, tree) = with_tree(31);
            let row = row_of(&world, &tree).unwrap();
            let page = world.see().disk.table().unwrap()[row];
            let spoil = |sim: &mut Sim| {
                if unreadable {
                    sim.disk.unreadable.insert(row);
                } else {
                    sim.disk.table_mut()[row][2] ^= 1;
                }
            };
            spoil(&mut world.sim());
            let keys = next_boot(&world, keys);
            let shown = |keys: &Service| {
                let row = keys.list().into_iter().find(|l| l.row == row);
                row.map(|l| (l.state, l.about))
            };
            assert_eq!(shown(&keys), Some((KeyState::Damaged, None)));

            // It passes, and the key signs again.
            world.sim().disk.unreadable.clear();
            world.sim().disk.table_mut()[row] = page;
            let mut keys = next_boot(&world, keys);
            keys.sign(&tree, &DIGEST).unwrap();

            spoil(&mut world.sim());
            let mut keys = next_boot(&world, keys);
            assert_eq!(keys.destroy(&tree), Err(ManageError::NoSuchKey));
            let has = |world: &World| {
                let sim = world.see();
                sim.disk
                    .slot
                    .each_ref()
                    .map(|c| wrapping_key_in(c, row).is_some())
            };
            assert_eq!(has(&world), [true, true]);
            let row = row as u8;
            if let Some(made) = trouble {
                let mut armed = true;
                world.sim().trouble = Some(Box::new(move |op| {
                    (op == Op::Replace && std::mem::take(&mut armed))
                        .then_some(Trouble::Never { made })
                }));
                assert_eq!(keys.destroy_row(row), Err(ManageError::Unfinished));
                assert_eq!(shown(&keys), Some((KeyState::Damaged, None)));
                world.sim().now += 700 * SECOND;
                turn(&mut keys);
                assert_eq!(
                    shown(&keys).is_some_and(|s| s.0 == KeyState::Damaged),
                    !made
                );
                if !made {
                    keys.destroy_row(row).unwrap();
                }
                until(&mut keys, "a clear row", |k| shown(k).is_none());
            } else {
                keys.destroy_row(row).unwrap();
                assert_eq!(shown(&keys), None);
            }
            assert_eq!(has(&world), [false, false]);
            assert_eq!(
                world.see().disk.table().unwrap()[usize::from(row)],
                [0; 4096]
            );
            assert_eq!(keys.destroy_row(row), Err(ManageError::NoSuchKey));
            // The page comes back, and the key doesn't.
            world.sim().disk.unreadable.clear();
            world.sim().disk.table_mut()[usize::from(row)] = page;
            let mut keys = next_boot(&world, keys);
            assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::NoKey));
            assert_eq!(shown(&keys), None);
            keys.create(Purpose::Tree).unwrap();
        }
    }
}

/// Only a damaged row is ended by its number: not a sound key, a row of a
/// later version, an empty row or one that isn't there.
#[test]
fn no_other_row_is_ended_by_its_number() {
    let (world, mut keys, _) = with_tree(32);
    keys.create(Purpose::RpcCa).unwrap();
    let mut keys = moved(&world, keys);
    // A row of format 2.
    let later = row_of(&world, &keys.bind(Purpose::RpcCa).unwrap()).unwrap();
    world.sim().disk.table_mut()[later][5] = 2;
    keys = next_boot(&world, keys);
    let states: Vec<_> = keys.list().iter().map(|l| l.state).collect();
    for state in [
        KeyState::Live,
        KeyState::Locked,
        KeyState::Former,
        KeyState::Unknown,
    ] {
        assert!(states.contains(&state), "{state:?} in {states:?}");
    }
    let disk = world.see().disk.clone();
    for row in 0..=u8::MAX {
        assert_eq!(keys.destroy_row(row), Err(ManageError::NoSuchKey));
    }
    assert!(world.see().disk == disk);
}

/// Every field of a row is authenticated, and that is checked for a key that
/// doesn't sign too. One changed bit in a locked or a former key's row makes
/// it damaged, and no later start gives its public key, takes it for another
/// kind of key, or clears it.
#[test]
fn nothing_in_a_changed_row_is_believed() {
    let (world, mut keys, _) = with_tree(33);
    keys.create(Purpose::HttpsCa).unwrap();
    let keys = moved(&world, keys);
    let ca = keys.bind(Purpose::HttpsCa).unwrap();
    let former = keys.list();
    let former = former.iter().find(|l| l.state == KeyState::Former).unwrap();
    let former = former.about.clone().unwrap().key;
    drop(keys);
    world.reboot();
    let disk = world.see().disk.clone();
    let mut seen = Vec::new();
    for key in [ca, former] {
        let row = row_of(&world, &key).unwrap();
        let page = disk.table().unwrap()[row];
        let find = |what: &[u8]| page.windows(what.len()).position(|w| w == what).unwrap();
        let public = find(
            disk.keys()
                .iter()
                .find(|k| k.0 == row)
                .unwrap()
                .1
                .public_key(),
        );
        let nonce = find(&nonce_in(&page));
        let end = page.iter().rposition(|b| *b != 0).unwrap();
        // Every octet before the public key, with all bits of the purpose,
        // and some of each later field.
        let mut bits: Vec<_> = (0..public).map(|at| (at, 2)).collect();
        bits.extend((0..8).map(|bit| (9, 1 << bit)));
        for at in [
            public,
            public + 999,
            public + 2349,
            nonce,
            nonce + 11,
            end - 1200,
            end,
        ] {
            bits.push((at, 0x10));
        }
        for (at, bit) in bits {
            let world = World::new(at as u64);
            world.sim().disk = disk.clone();
            world.sim().serial = Some(b"DISK-2".to_vec());
            world.sim().disk.table_mut()[row][at] ^= bit;
            let changed = world.see().disk.table().unwrap()[row];
            let secret = wrapping_key_in(&disk.slot[0], row);
            let mut keys = world.start(true);
            settle(&mut keys);
            for serial in [b"DISK-2", b"DISK-3", b"DISK-4"] {
                world.sim().serial = Some(serial.to_vec());
                keys = next_boot(&world, keys);
                for _ in 0..4 {
                    turn(&mut keys);
                }
                let listed = keys.list();
                let state = listed.iter().find(|l| l.row == row).map(|l| l.state);
                let known = [Some(KeyState::Damaged), Some(KeyState::Unknown)];
                assert!(known.contains(&state), "{at} {bit}: {state:?}");
                seen.push(state);
                assert_eq!(keys.public_key(&key), Err(SignError::NoKey), "{at} {bit}");
                if key == ca {
                    assert_eq!(keys.bind(Purpose::HttpsCa), Err(SignError::NoKey));
                }
                let sim = world.see();
                assert!(sim.disk.table().unwrap()[row] == changed, "{at} {bit}");
                assert_eq!(wrapping_key_in(&sim.disk.slot[0], row), secret);
            }
        }
    }
    assert!(seen.contains(&Some(KeyState::Unknown)) && seen.contains(&Some(KeyState::Damaged)));
}

/// A row that couldn't be read for a while is sound again, after another key
/// was made for its purpose. The newer one counts.
#[test]
fn of_two_keys_for_one_purpose_the_newer_counts() {
    // A confirmed key's number is of an earlier authority, and says nothing
    // beside one of the present authority. This one's is higher.
    let (world, mut keys, _) = with_tree(17);
    keys.destroy(&keys.bind(Purpose::Tree).unwrap()).unwrap();
    for _ in 0..4 {
        keys = next_boot(&world, keys);
        let key = keys.create(Purpose::RpcCa).unwrap();
        keys.destroy(&key).unwrap();
    }
    settle(&mut keys);
    let old = keys.create(Purpose::Tree).unwrap();
    let row = row_of(&world, &old).unwrap();
    let mut keys = moved(&world, keys);
    keys.confirm(&old).unwrap();
    let page = world.see().disk.table().unwrap()[row];
    world.sim().disk.unreadable.insert(row);
    let mut keys = next_boot(&world, keys);
    let new = keys.create(Purpose::Tree).unwrap();
    assert!(old.sequence() > new.sequence());
    world.sim().disk.unreadable.clear();
    let mut keys = next_boot(&world, keys);
    assert_eq!(keys.bind(Purpose::Tree), Ok(new));
    keys.sign(&new, &DIGEST).unwrap();
    assert_eq!(keys.sign(&old, &DIGEST), Err(SignError::NoKey));
    assert_eq!(state(&keys, &old), Some(KeyState::Damaged));
    assert!(world.see().disk.table().unwrap()[row] == page);

    for lock in [false, true] {
        let (world, keys, old) = with_tree(17);
        let row = row_of(&world, &old).unwrap();
        let page = world.see().disk.table().unwrap()[row];
        world.sim().disk.table_mut()[row] = [0xee; 4096];
        let mut keys = if lock {
            moved(&world, keys)
        } else {
            next_boot(&world, keys)
        };
        let new = keys.create(Purpose::Tree).unwrap();
        world.sim().disk.table_mut()[row] = page;
        let mut keys = next_boot(&world, keys);
        assert_eq!(keys.bind(Purpose::Tree), Ok(new));
        keys.sign(&new, &DIGEST).unwrap();
        keys.sign(&old, &DIGEST).unwrap_err();
        let (expected, answer) = if lock {
            (KeyState::Locked, ManageError::Exists(new))
        } else {
            (KeyState::Damaged, ManageError::Damaged)
        };
        assert_eq!(state(&keys, &old), Some(expected));
        assert_eq!(keys.confirm(&old), Err(answer));
        keys.destroy(&old).unwrap();
        keys.sign(&new, &DIGEST).unwrap();
    }
}

// ---- confirm ------------------------------------------------------------

/// The row is written again, with its wrapping key and a new nonce.
#[test]
fn confirm_keeps_the_wrapping_key() {
    let (world, keys, tree) = with_tree(18);
    let row = row_of(&world, &tree).unwrap();
    let mut keys = moved(&world, keys);
    assert_eq!(keys.bind(Purpose::Tree), Ok(tree));
    assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::Locked));
    let secret = wrapping_key_in(&world.see().disk.slot[0], row).unwrap();
    let page = world.see().disk.table().unwrap()[row];
    let ops = world.see().trace.len();
    keys.confirm(&tree).unwrap();
    assert_eq!(since(&world, ops), [Op::Generate(12), Op::WriteRow(row)]);
    let sim = world.see();
    assert_eq!(wrapping_key_in(&sim.disk.slot[0], row), Some(secret));
    let now = sim.disk.table().unwrap()[row];
    assert_ne!(nonce_in(&now), nonce_in(&page));
    drop(sim);
    keys.sign(&tree, &DIGEST).unwrap();
    // A live key stays as it is.
    let ops = world.see().trace.len();
    keys.confirm(&tree).unwrap();
    assert!(since(&world, ops).is_empty());
    let nobody = keys.bind(Purpose::Operational).unwrap();
    keys.confirm(&nobody).unwrap();
    // Its last write holds after a start.
    let mut keys = next_boot(&world, keys);
    keys.sign(&tree, &DIGEST).unwrap();
}

/// A locked key whose row is damaged, which the start finds out, and one whose
/// two halves aren't a pair, which shows when it is to be confirmed.
#[test]
fn a_damaged_key_cannot_be_confirmed() {
    let (world, keys, tree) = with_tree(19);
    let row = row_of(&world, &tree).unwrap();
    let mut keys = moved(&world, keys);
    world.sim().disk.table_mut()[row][2600] ^= 4;
    let mut keys = {
        drop(keys);
        keys = world.start(false);
        settle(&mut keys);
        keys
    };
    assert_eq!(state(&keys, &tree), Some(KeyState::Damaged));
    assert_eq!(keys.bind(Purpose::Tree), Err(SignError::NoKey));
    assert_eq!(keys.confirm(&tree), Err(ManageError::Damaged));
    keys.create(Purpose::Tree).unwrap();

    // A key of the real scheme is no pair to the stand-in.
    let (world, keys, tree) = with_tree(19);
    let mut sim = world.sim();
    let about = sim
        .disk
        .keys()
        .iter()
        .find(|k| k.0 == row)
        .unwrap()
        .1
        .about()
        .clone();
    let slot = sim.disk.slot().unwrap();
    let secret = slot.wrapping_keys.get(row).unwrap();
    let sealed = Row::seal(about, &common::key("tree").open(), secret, &[1; 12]).unwrap();
    sim.disk.table_mut()[row] = *sealed.page().unwrap();
    drop(sim);
    let mut keys = moved(&world, keys);
    assert_eq!(state(&keys, &tree), Some(KeyState::Locked));
    assert_eq!(keys.confirm(&tree), Err(ManageError::Damaged));
    assert_eq!(state(&keys, &tree), Some(KeyState::Damaged));
    keys.create(Purpose::Tree).unwrap();
}

/// After a restore nobody has the node issue tokens or prove a login: both
/// keys are locked, and `confirm` unlocks the one that it names alone, for
/// later starts too.
#[test]
fn a_restore_locks_the_keys_of_tokens_and_sessions() {
    for (first, second) in [
        (Purpose::Token, Purpose::Session),
        (Purpose::Session, Purpose::Token),
    ] {
        let (world, mut keys, tree) = with_tree(34);
        let mut create = |purpose| {
            let key = keys.create(purpose).unwrap();
            settle(&mut keys);
            keys.sign(&key, &DIGEST).unwrap();
            key
        };
        let (one, other) = (create(first), create(second));
        let mut keys = moved(&world, keys);
        settle(&mut keys);
        for (purpose, key) in [(first, one), (second, other)] {
            assert_eq!(state(&keys, &key), Some(KeyState::Locked));
            assert_eq!(keys.sign(&key, &DIGEST), Err(SignError::Locked));
            // It can be bound, so that a client learns that it is locked, and
            // it holds its purpose.
            assert_eq!(keys.bind(purpose), Ok(key));
            assert_eq!(keys.create(purpose), Err(ManageError::Exists(key)));
        }
        keys.confirm(&one).unwrap();
        for is_later in [false, true] {
            if is_later {
                keys = next_boot(&world, keys);
            }
            let public = keys.public_key(&one).unwrap().to_vec();
            let signature = keys.sign(&one, &DIGEST).unwrap();
            assert!(cheap_verify(&public, b"", &DIGEST, &signature).is_some());
            for key in [&other, &tree] {
                assert_eq!(keys.sign(key, &DIGEST), Err(SignError::Locked));
            }
        }
        keys.confirm(&other).unwrap();
        keys.sign(&other, &DIGEST).unwrap();
        assert_eq!(state(&keys, &tree), Some(KeyState::Locked));
    }
}

// ---- certify_node -------------------------------------------------------

/// The realm is stored before the genesis key says it, once.
#[test]
fn the_first_realm_is_the_only_one() {
    let (world, mut keys, _) = with_tree(20);
    let ops = world.see().trace.len();
    let certificate = keys
        .certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    let expected = [Op::Generate(128), Op::Replace, Op::Generate(128)];
    assert_eq!(since(&world, ops), expected);
    let slot = world.see().disk.slot().unwrap();
    assert_eq!(slot.realm.as_ref().unwrap().as_str(), REALM);
    let operational = keys.bind(Purpose::Operational).unwrap();
    let public = keys.public_key(&operational).unwrap();
    let right = cheap_certificate(slot.public_key(), public, REALM);
    assert!(certificate == right);

    let ops = world.see().trace.len();
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    assert_eq!(since(&world, ops), [Op::Generate(128)]);
    let other = Err(ManageError::OtherRealm);
    assert_eq!(
        keys.certify_node("other.test", NOW, None, Which::Operational),
        other
    );
    let mut keys = next_boot(&world, keys);
    assert_eq!(
        keys.certify_node("other.test", NOW, None, Which::Operational),
        other
    );
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    for realm in ["", "Realm.test", "test", "none.invalid"] {
        assert_eq!(
            keys.certify_node(realm, NOW, None, Which::Operational),
            Err(ManageError::BadRealm)
        );
    }
    for at in [i64::MIN, -1, 59, 253_402_300_799, i64::MAX] {
        assert_eq!(
            keys.certify_node(REALM, at, None, Which::Operational),
            Err(ManageError::BadDate)
        );
    }
    keys.certify_node(REALM, 60, None, Which::Operational)
        .unwrap();
    // A new identity can have another realm.
    let mut keys = moved(&world, keys);
    keys.certify_node("other.test", NOW, None, Which::Operational)
        .unwrap();
}

/// A crash after the realm was stored, and one before.
#[test]
fn a_crash_in_the_first_certificate() {
    for when in [When::Before, When::After] {
        let (world, mut keys, _) = with_tree(21);
        let pieces = world.see().disk.slot[0].len().div_ceil(PIECE);
        let at = world.see().ops + 1 + pieces + 1;
        world.sim().crash_at = Some((at, when));
        assert!(crashes(|| keys.certify_node(REALM, NOW, None, Which::Operational)).is_err());
        assert_eq!(world.see().trace.last(), Some(&Op::Replace));
        let mut keys = next_boot(&world, keys);
        let other = keys.certify_node("other.test", NOW, None, Which::Operational);
        assert_eq!(other.is_ok(), when == When::Before);
    }
}

#[test]
fn a_certificate_needs_an_operational_key() {
    let world = World::new(22);
    let mut keys = world.start(true);
    until(&mut keys, "serving", |k| k.phase() == Phase::Serving);
    let none = Err(ManageError::NoSpare);
    assert_eq!(
        keys.certify_node(REALM, NOW, None, Which::Operational),
        none
    );
    assert_eq!(world.see().disk.slot().unwrap().realm, None);
    settle(&mut keys);
    // After a resume the call isn't refused as if nothing was stored.
    let pieces = world.see().disk.slot[0].len().div_ceil(PIECE);
    let at = world.see().ops + 1 + pieces + 1;
    world.sim().scripts.insert(at, Box::new(|s| s.resume()));
    let answer = keys.certify_node(REALM, NOW, None, Which::Operational);
    assert_eq!(answer, Err(ManageError::Unfinished));
    world.sim().now += 2 * SECOND;
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
}

// ---- Slow and silent storage --------------------------------------------

/// Every method while each call to the storage server takes 1 second, or 59.
/// The model checks that each call has the service's own limit, whatever a
/// client's deadline is: no method takes one.
#[test]
fn storage_that_answers_late() {
    for latency in [SECOND, STORAGE_LIMIT - SECOND] {
        let (world, keys, tree) = with_tree(23);
        let mut keys = moved(&world, keys);
        world.sim().latency = latency;
        let sound = |keys: &mut Service, key: &ObjectId| {
            let now = world.see().now;
            keys.sign(key, &DIGEST).unwrap();
            assert!(world.see().now - now < SECOND);
        };
        keys.confirm(&tree).unwrap();
        sound(&mut keys, &tree);
        let key = keys.create(Purpose::RpcCa).unwrap();
        sound(&mut keys, &key);
        keys.certify_node(REALM, NOW, None, Which::Operational)
            .unwrap();
        keys.destroy(&key).unwrap();
        sound(&mut keys, &tree);
    }
}

type Call = fn(&mut Service, &ObjectId) -> Result<(), ManageError>;
/// A method, the change in it that isn't answered for, and what the client is
/// told.
type Unanswered = (&'static str, Call, fn(Op) -> bool, ManageError);

/// The storage server never answers one change, and has made it or not. The
/// outcome is read back, and signing goes on meanwhile, for ten times as long
/// as the wait took.
#[test]
fn storage_that_never_answers() {
    let calls: [Unanswered; 5] = [
        (
            "create, the slot",
            |k, _| k.create(Purpose::RpcCa).map(drop),
            |op| op == Op::Replace,
            ManageError::StorageOffline,
        ),
        (
            "create, the row",
            |k, _| k.create(Purpose::RpcCa).map(drop),
            |op| matches!(op, Op::WriteRow(_)),
            ManageError::Unfinished,
        ),
        (
            "destroy",
            |k, tree| k.destroy(tree),
            |op| op == Op::Replace,
            ManageError::Unfinished,
        ),
        (
            "confirm",
            |k, tree| k.confirm(tree),
            |op| matches!(op, Op::WriteRow(_)),
            ManageError::Unfinished,
        ),
        (
            "certify",
            |k, _| {
                k.certify_node(REALM, NOW, None, Which::Operational)
                    .map(drop)
            },
            |op| op == Op::Replace,
            ManageError::Unfinished,
        ),
    ];
    for (name, call, is, told) in calls {
        for made in [false, true] {
            let (world, keys, tree) = with_tree(24);
            let mut keys = moved(&world, keys);
            if name != "confirm" {
                keys.confirm(&tree).unwrap();
            }
            let operational = keys.bind(Purpose::Operational).unwrap();
            let mut armed = true;
            world.sim().trouble = Some(Box::new(move |op| {
                (armed && is(op)).then(|| {
                    armed = false;
                    Trouble::Never { made }
                })
            }));
            let began = world.see().now;
            assert_eq!(call(&mut keys, &tree), Err(told), "{name} {made}");
            let waited = world.see().now - began;
            assert!((STORAGE_LIMIT..STORAGE_LIMIT + SECOND).contains(&waited));

            // For ten minutes nobody waits for the storage server.
            let ops = world.see().trace.len();
            let refused = keys.create(Purpose::HttpsCa);
            assert_eq!(refused, Err(ManageError::StorageOffline));
            let mut bound = Bound::new(500, 20);
            let rest = world.see().now + 9 * STORAGE_LIMIT;
            while world.see().now < rest {
                bound.step();
                turn(&mut keys);
                keys.sign(&operational, &DIGEST).unwrap();
            }
            let asked = world.see().trace[ops..].to_vec();
            let storage =
                |op: &Op| !matches!(op, Op::Generate(_) | Op::Machine | Op::GeneratePr(_));
            assert!(!asked.iter().any(storage), "{asked:?}");

            // Then it is asked what holds.
            for _ in 0..40 {
                turn(&mut keys);
            }
            settle(&mut keys);
            let tree_signs = keys.sign(&tree, &DIGEST).is_ok();
            let realm = world.see().disk.slot().unwrap().realm.is_some();
            match name {
                "create, the slot" => {
                    assert_eq!(keys.bind(Purpose::RpcCa), Err(SignError::NoKey));
                }
                "create, the row" => assert_eq!(keys.bind(Purpose::RpcCa).is_ok(), made),
                "destroy" => assert_eq!(tree_signs, !made),
                "confirm" => assert_eq!(tree_signs, made),
                _ => assert_eq!(realm, made),
            }
            // And everything can be changed again.
            let key = match keys.bind(Purpose::RpcCa) {
                Ok(key) => key,
                Err(_) => keys.create(Purpose::RpcCa).unwrap(),
            };
            keys.sign(&key, &DIGEST).unwrap();
            settle(&mut keys);
            let mut keys = next_boot(&world, keys);
            keys.sign(&key, &DIGEST).unwrap();
        }
    }
}

/// The storage server starts again between two pieces, and forgets the ones
/// before.
#[test]
fn a_new_session_between_two_pieces() {
    for restarts in 1..=3 {
        let (world, mut keys, _) = with_tree(25);
        let before = world.see().disk.slot[0].clone();
        let mut left = restarts;
        world.sim().trouble = Some(Box::new(move |op| {
            if op == Op::Put(2 * PIECE) && left > 0 {
                left -= 1;
                return Some(Trouble::Restart);
            }
            None
        }));
        let made = keys.create(Purpose::RpcCa);
        if restarts < 3 {
            made.unwrap();
        } else {
            // It gives up, and nothing changed.
            assert_eq!(made, Err(ManageError::StorageOffline));
            assert!(world.see().disk.slot[0] == before);
        }
    }
}

/// Pieces that make no record: the service decides nothing.
#[test]
fn a_slot_that_comes_in_wrong_pieces() {
    let changes: [fn(usize, &mut Piece); 5] = [
        |_, p| p.len = 0,
        |_, p| p.len = PIECE + 1,
        |at, p| p.record -= usize::from(at > 0),
        |at, p| p.record += usize::from(at > 0),
        // So short that they never end.
        |_, p| p.len = p.len.min(100),
    ];
    for change in changes {
        let (world, keys, tree) = with_tree(26);
        drop(keys);
        world.reboot();
        world.sim().on_read = Some(change);
        let mut keys = world.start(true);
        for _ in 0..20 {
            turn(&mut keys);
            assert_eq!(keys.phase(), Phase::Deciding);
            keys.sign(&tree, &DIGEST).unwrap_err();
        }
        world.sim().on_read = None;
        settle(&mut keys);
        keys.sign(&tree, &DIGEST).unwrap();
    }
    // Shorter pieces than there could be are no mistake.
    let (world, keys, tree) = with_tree(26);
    world.sim().on_read = Some(|_, p| p.len = p.len.min(500));
    let mut keys = next_boot(&world, keys);
    keys.sign(&tree, &DIGEST).unwrap();
    // The longest record is read in 12 pieces.
    world.reboot();
    world.sim().on_read = None;
    world.sim().disk.set_slot(vec![1; 8192]);
    let mut keys = world.start(true);
    until(&mut keys, "failure", |k| k.phase() == Phase::Failed);
    let see = world.see();
    let reads = see.trace.iter().filter(|op| matches!(op, Op::Read(_)));
    assert_eq!(reads.count(), 12);
}

// ---- Searches, and the rest ---------------------------------------------

/// Eight searches find nothing while it serves: the keys that are there go
/// on.
#[test]
fn no_spare_can_be_found() {
    let (world, mut keys, tree) = with_tree(27);
    world.sim().finds_nothing = 100;
    let searches = world.see().searches;
    keys.create(Purpose::RpcCa).unwrap();
    until(&mut keys, "a problem", |k| k.status().problem.is_some());
    for _ in 0..50 {
        turn(&mut keys);
    }
    assert_eq!(world.see().searches, searches + 8);
    let status = keys.status();
    assert_eq!(status.phase, Phase::Serving);
    assert_eq!(status.problem, Some(Problem::NoKeyFound));
    keys.sign(&tree, &DIGEST).unwrap();
    keys.destroy(&tree).unwrap();
    assert_eq!(keys.create(Purpose::Tree), Err(ManageError::NoSpare));
}

/// A search that never ends shows after 20 minutes, and keys sign. It shows
/// too once it was given up, since the searching thread still has it.
#[test]
fn a_search_that_never_ends() {
    let (world, mut keys, tree) = with_tree(28);
    keys.create(Purpose::RpcCa).unwrap();
    let began = world.see().now;
    let mut bound = Bound::new(2_000, 20);
    let mut seed = None;
    while world.see().now < began + 21 * 60 * SECOND {
        bound.step();
        let again = keys.work();
        // The search begins, and nothing more is heard of it.
        let job = keys.world().clone();
        seed = seed.or_else(|| job.job().begin());
        let next = again.0.max(world.see().now + 1);
        world.sim().now = next;
        if world.see().now < began + 20 * 60 * SECOND {
            assert!(!keys.is_degraded());
        }
    }
    assert!(keys.is_degraded());
    keys.sign(&tree, &DIGEST).unwrap();
    world.sim().resume();
    turn(&mut keys);
    turn(&mut keys);
    assert!(keys.is_degraded(), "given up, and not over");
    // It was only slow. Its key isn't wanted any more, and the next search
    // finds one.
    keys.world()
        .job()
        .finish(Some(&cheap_key(&seed.unwrap()[..])));
    assert!(!keys.is_degraded());
    settle(&mut keys);
    assert!(!keys.is_degraded());
}

/// After `clear` nothing signs, and nothing is stored.
#[test]
fn clear_forgets_every_key() {
    let (world, mut keys, tree) = with_tree(29);
    let disk = world.see().disk.clone();
    keys.clear();
    assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::Stopped));
    assert_eq!(keys.create(Purpose::RpcCa), Err(ManageError::Stopped));
    for _ in 0..20 {
        turn(&mut keys);
    }
    assert!(!keys.wants_reboot());
    assert_eq!((keys.status().node, keys.list().len()), (None, 0));
    assert!(world.see().disk == disk);
    let mut keys = next_boot(&world, keys);
    keys.sign(&tree, &DIGEST).unwrap();
}

/// A shutdown right after the machine turned out to be a copy, before the slot
/// is marked: the mark is tried once more, since the next start may see no
/// sign. If it can't be stored, the log says so.
#[test]
fn clear_keeps_the_mark_of_a_copy() {
    for (reading, fails) in [(false, false), (false, true), (true, false), (true, true)] {
        let (world, mut keys, tree) = with_tree(36);
        let node = keys.status().node;
        if reading {
            // It is noticed before the slot was read.
            drop(keys);
            world.reboot();
            world.sim().new_machines = 1;
            keys = world.start(true);
            keys.work();
            assert_eq!(keys.phase(), Phase::Deciding);
        } else {
            world.sim().become_a_copy();
            assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::Stopped));
            assert_eq!(keys.phase(), Phase::Stopping);
        }
        assert!(!world.see().disk.slot().unwrap().must_renew);
        if fails {
            world.sim().trouble = Some(Box::new(move |op| {
                let hit = match reading {
                    true => matches!(op, Op::Read(_)),
                    false => op == Op::Replace,
                };
                hit.then_some(Trouble::Never { made: false })
            }));
        }
        keys.clear();
        assert_eq!(world.see().disk.slot().unwrap().must_renew, !fails);
        let notes = world.see().notes.clone();
        let count = notes.iter().filter(|n| **n == Note::MarkNotStored).count();
        assert_eq!(count, usize::from(fails), "{notes:?}");
        assert!(keys.wants_reboot());
        assert_eq!((keys.status().node, keys.list().len()), (None, 0));
        // Nothing in the next boot shows that it is a copy, but the mark.
        let mut keys = next_boot(&world, keys);
        assert_eq!(keys.status().node == node, fails);
        assert_eq!(keys.sign(&tree, &DIGEST).is_ok(), fails);
    }
}

/// A service that has stopped says so, and not that a key is gone.
#[test]
fn a_stopped_service_does_not_say_that_a_key_is_gone() {
    let (world, mut keys, tree) = with_tree(37);
    world.sim().become_a_copy();
    keys.sign(&tree, &DIGEST).unwrap_err();
    let (cleared_world, mut cleared, cleared_tree) = with_tree(37);
    cleared.clear();
    for (world, mut keys, tree) in [(world, keys, tree), (cleared_world, cleared, cleared_tree)] {
        for _ in 0..4 {
            assert_eq!(keys.phase(), Phase::Stopping);
            assert_eq!(keys.public_key(&tree), Err(SignError::Stopped));
            assert_eq!(keys.info(&tree), Err(SignError::Stopped));
            assert_eq!(keys.sign(&tree, &DIGEST), Err(SignError::Stopped));
            assert_eq!(keys.confirm(&tree), Err(ManageError::Stopped));
            turn(&mut keys);
        }
        assert_eq!(world.see().disk.keys().len(), 2);
    }
    // And one that has failed.
    let world = World::new(37);
    world.sim().disk.set_slot(vec![7; 3]);
    let mut keys = world.start(true);
    until(&mut keys, "failure", |k| k.phase() == Phase::Failed);
    assert_eq!(keys.public_key(&tree), Err(SignError::Stopped));
    assert_eq!(keys.info(&tree), Err(SignError::Stopped));
}

/// `public_key` of `aspis.keys.manage`: the genesis key's and every row's,
/// also a locked one's, and never a session that signs. Each answer is what
/// the disk has.
#[test]
fn the_public_keys_need_no_session_that_signs() {
    let (world, mut keys, tree) = with_tree(41);
    let genesis = world.see().disk.slot().unwrap().public_key().to_vec();
    assert_eq!(keys.public_key_of(None), Ok(&genesis[..]));
    let public: &[u8; 2350] = genesis.as_slice().try_into().unwrap();
    assert_eq!(keys.status().node, Some(authority::node(public)));
    let operational = keys.bind(Purpose::Operational).unwrap();
    let on_disk = world.see().disk.keys();
    assert_eq!(on_disk.len(), 2);
    for (_, row) in &on_disk {
        let key = row.about().key;
        assert!([operational, tree].contains(&key));
        assert_eq!(keys.public_key_of(Some(&key)), Ok(row.public_key()));
    }
    // It asks nobody outside, and changes nothing.
    let (ops, changes) = (world.see().ops, world.see().changes);
    keys.public_key_of(None).unwrap();
    assert_eq!((world.see().ops, world.see().changes), (ops, changes));
    // A key that is gone, and one that never was.
    keys.destroy(&tree).unwrap();
    let nobody = ObjectId::from_octets([1; 32]);
    for key in [tree, nobody] {
        let answer = keys.public_key_of(Some(&key));
        assert_eq!(answer, Err(ManageError::NoSuchKey));
    }
    // In another machine the genesis key is a new one, and a realm's keys are
    // locked.
    let ca = keys.create(Purpose::RpcCa).unwrap();
    settle(&mut keys);
    let public = keys.public_key_of(Some(&ca)).unwrap().to_vec();
    let keys = moved(&world, keys);
    assert_eq!(state(&keys, &ca), Some(KeyState::Locked));
    assert_eq!(keys.public_key_of(Some(&ca)), Ok(&public[..]));
    assert_ne!(keys.public_key_of(None), Ok(&genesis[..]));
}

/// Before the table is read, a key isn't said to be gone, and once the
/// service has stopped nothing is said of any.
#[test]
fn a_public_key_waits_for_the_table() {
    let (world, keys, tree) = with_tree(42);
    drop(keys);
    world.reboot();
    let mut keys = world.start(true);
    let mut bound = Bound::new(500, 20);
    while keys.phase() != Phase::Serving {
        bound.step();
        let waits = Err(ManageError::NotNow(WaitsFor::Deciding));
        assert_eq!(keys.public_key_of(Some(&tree)), waits);
        assert_eq!(keys.public_key_of(None), waits);
        turn(&mut keys);
    }
    keys.public_key_of(Some(&tree)).unwrap();
    keys.public_key_of(None).unwrap();
    keys.clear();
    assert_eq!(keys.public_key_of(Some(&tree)), Err(ManageError::Stopped));
    assert_eq!(keys.public_key_of(None), Err(ManageError::Stopped));
}

/// The eventcount advances when `status` or `list` changes, and only then.
#[test]
fn the_watchers_hear_of_each_change() {
    let world = World::new(30);
    let mut keys = world.start(true);
    let mut last = (keys.status(), keys.list());
    let mut heard = 0;
    let mut bound = Bound::new(500, 20);
    let mut look = |keys: &Service| {
        let now = (keys.status(), keys.list());
        let changes = world.see().changes;
        assert_eq!(changes > heard, now != last, "{now:?} after {last:?}");
        (last, heard) = (now, changes);
    };
    while !(keys.status().spare && keys.bind(Purpose::Operational).is_ok()) {
        bound.step();
        turn(&mut keys);
        look(&keys);
    }
    let key = keys.create(Purpose::Tree).unwrap();
    look(&keys);
    keys.sign(&key, &DIGEST).unwrap();
    look(&keys);
    keys.confirm(&key).unwrap();
    look(&keys);
    keys.destroy(&key).unwrap();
    look(&keys);
    for _ in 0..20 {
        turn(&mut keys);
        look(&keys);
    }
}

/// The record between the two threads, taken back in each of its states.
#[test]
fn a_search_that_is_given_up() {
    let seed = [7; 80];
    let job = Job::new();
    assert!(matches!(job.take(), Outcome::Idle));
    assert!(job.begin().is_none());
    // Before it begins.
    assert!(job.ask(&seed));
    assert!(!job.ask(&seed), "one at a time");
    assert!(matches!(job.take(), Outcome::Busy));
    job.cancel();
    assert!(job.begin().is_none());
    // While it runs.
    assert!(job.ask(&seed));
    assert_eq!(&job.begin().unwrap()[..], seed);
    job.cancel();
    job.cancel();
    assert!(!job.ask(&seed), "the other thread still has it");
    job.finish(Some(&cheap_key(&seed)));
    assert!(matches!(job.take(), Outcome::Idle));
    // After it.
    assert!(job.ask(&seed));
    job.begin().unwrap();
    job.finish(Some(&cheap_key(&seed)));
    job.cancel();
    assert!(matches!(job.take(), Outcome::Idle));
    // And one that nobody gives up is taken once.
    assert!(job.ask(&seed));
    job.begin().unwrap();
    job.finish(Some(&cheap_key(&seed)));
    let Outcome::Found(found) = job.take() else {
        panic!("nothing found");
    };
    assert!(found.private.octets() == cheap_key(&seed).private.octets());
    assert!(found.public == cheap_key(&seed).public);
    assert!(matches!(job.take(), Outcome::Idle));
    assert!(job.ask(&seed));
    job.begin().unwrap();
    job.finish(None);
    assert!(matches!(job.take(), Outcome::Nothing));
}
