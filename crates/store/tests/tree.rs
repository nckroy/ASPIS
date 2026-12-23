// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tree against a `BTreeMap`: seeded changes, at the fewest frames and
//! with more, with checkpoints and mounts between them.

mod common;

use aspis_object_id::Uuid;
use aspis_store::{
    Block, Error, Memory,
    cache::{Cache, Tag},
    engine::MARGIN,
    format::{
        key::{Key, Part},
        record::{NO_FLOOR, Value},
    },
    memory::MIN_FRAMES,
    mount::{Probe, probe},
    testing::{
        Rng, Room, SimDisk, TreeModel, audit, format,
        rig::{check_pages, mount_tree},
        runs,
    },
};

const BLOCKS: u64 = 4096;

fn formatted(room: &mut Room, blocks: u64) -> SimDisk {
    let mut disk = SimDisk::new(blocks);
    format(&mut disk, room.work(), common::UUID).unwrap();
    disk
}

/// Fills a tree and empties it again, and gives the most levels it had.
fn grow_and_shrink(seed: u64, frames: usize) -> u64 {
    let mut room = Room::new(BLOCKS, frames);
    let mut disk = formatted(&mut room, BLOCKS);
    let mut model = TreeModel::new(seed);
    let mut highest = 0;
    for batch in 0..48 {
        // Mounts in between show that what is on the disk is the tree.
        let (mut engine, report) = mount_tree(&mut disk, room.memory()).unwrap();
        assert_eq!(report.fell_back, None);
        assert_eq!(report.totals.octets == 0, model.records.is_empty());
        let growth = match batch {
            0..20 => 16,
            20..28 => 13,
            28..34 => 8,
            _ => 1,
        };
        for part in 0..3 {
            for _ in 0..40 {
                // A header's removal takes up to 65 changes.
                engine.ensure(65).unwrap();
                model.step(&mut engine, growth).unwrap();
            }
            highest = highest.max(model.check(&mut engine).unwrap().height);
            if part == 1 {
                engine.tree().flush_tree().unwrap();
                model.check(&mut engine).unwrap();
            }
        }
        engine.checkpoint().unwrap();
        check_pages(&mut engine, &model.records).unwrap();
        // The journal isn't needed here, and grows.
        disk.settle();
    }
    highest
}

#[test]
fn matches_a_map_at_the_fewest_frames() {
    let mut highest = 0;
    for seed in 0..runs(3) {
        highest = highest.max(grow_and_shrink(seed, MIN_FRAMES));
    }
    assert!(highest >= 3, "the trees had {highest} levels");
}

#[test]
fn matches_a_map_with_more_frames() {
    for seed in 100..100 + runs(3) {
        grow_and_shrink(seed, 700);
    }
}

#[test]
fn a_tree_empties() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = formatted(&mut room, BLOCKS);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    let object = TreeModel::object(&mut Rng::new(1));
    let key = |i: u32| Key::new(object, Part::Attribute(0x100 + i), true);
    let value = [7; 300];
    for i in 0..1500 {
        engine.ensure(20).unwrap();
        let tree = engine.tree();
        tree.insert_or_replace(&key(i), &Value::Attribute(&value))
            .unwrap();
        // However many frames the change left dirty, a search has enough.
        assert_eq!(tree.get(&key(i / 2)), Ok(Some(Value::Attribute(&value))));
    }
    let full = audit(&mut engine).unwrap();
    assert!(full.height >= 3 && full.records.len() == 1500);
    // From both ends, so that both kinds of sibling are used.
    for i in 0..750 {
        engine.ensure(20).unwrap();
        for i in [i, 1499 - i] {
            assert_eq!(engine.tree().remove(&key(i)), Ok(true));
            assert_eq!(engine.tree().remove(&key(i)), Ok(false));
        }
        if i % 50 == 0 {
            audit(&mut engine).unwrap();
        }
    }
    let empty = audit(&mut engine).unwrap();
    assert_eq!((empty.height, empty.totals.nodes), (1, 1));
    assert_eq!(engine.tree().at_or_after(&Key::MIN), Ok(None));
    // Two checkpoints give everything back but the root, the log's head,
    // and the heads that the older root record and this one before it had.
    engine.checkpoint().unwrap();
    engine.checkpoint().unwrap();
    assert!(engine.tree().space().free() >= BLOCKS - 128 - 4);
}

/// Values that change size where they are: every way a leaf gets too full
/// or too empty without a new key.
#[test]
fn replacing_grows_and_shrinks() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = formatted(&mut room, BLOCKS);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    let object = TreeModel::object(&mut Rng::new(2));
    let mut rng = Rng::new(3);
    let octets = [9; 512];
    for round in 0..8 {
        for i in 0..400 {
            let key = Key::new(object, Part::Attribute(0x100 + i), true);
            let len = match round % 2 {
                0 => 512 - rng.below(10),
                _ => rng.below(3),
            } as usize;
            engine.ensure(20).unwrap();
            let value = Value::Attribute(&octets[..len]);
            engine.tree().insert_or_replace(&key, &value).unwrap();
            assert_eq!(engine.tree().get(&key), Ok(Some(value)));
        }
        let found = audit(&mut engine).unwrap();
        assert_eq!(found.records.len(), 400);
        // 400 records of 560 octets, or of 50.
        assert!(found.totals.nodes < if round % 2 == 0 { 170 } else { 24 });
    }
}

#[test]
fn a_change_that_makes_no_record_is_refused() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = formatted(&mut room, BLOCKS);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    let object = TreeModel::object(&mut Rng::new(1));
    let attribute = Key::new(object, Part::Attribute(0x100), false);
    let tree = engine.tree();
    for (key, value) in [
        (Key::MIN, Value::Attribute(b"")),
        (attribute, Value::Tombstone),
        (attribute, Value::Attribute(&[0; 513])),
    ] {
        assert_eq!(tree.insert_or_replace(&key, &value), Err(Error::Invalid));
    }
    assert!(!tree.is_offline());
    assert_eq!(audit(&mut engine).unwrap().records.len(), 0);
}

#[test]
fn a_full_volume_refuses_a_change_and_keeps_what_it_has() {
    let mut room = Room::new(2048, MIN_FRAMES);
    let mut disk = formatted(&mut room, 2048);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    let object = TreeModel::object(&mut Rng::new(1));
    let key = |i: u32| Key::new(object, Part::Attribute(0x100 + i), false);
    let header = common::header(0, NO_FLOOR, 1, 0);
    let of_header = Key::new(object, Part::Header, false);
    let tree = engine.tree();
    tree.insert_or_replace(&of_header, &Value::Header(header))
        .unwrap();
    let mut put = 0;
    // Nothing reserves space at this level, so the blocks can run out.
    let end = loop {
        let value = Value::Attribute(&[1; 512]);
        match engine.tree().insert_or_replace(&key(put), &value) {
            Ok(()) => put += 1,
            Err(e) => break e,
        }
    };
    assert_eq!(end, Error::NoSpace);
    assert!(!engine.tree().is_offline());
    let found = audit(&mut engine).unwrap();
    assert_eq!(found.records.len(), 1 + put as usize);
    // It still becomes durable, and there is nothing that a checkpoint
    // could free.
    assert_eq!(engine.ensure(1), Err(Error::NoSpace));
    assert!(engine.tree().is_offline());
    let _ = engine.into_device();
    let (mut engine, report) = mount_tree(&mut disk, room.memory()).unwrap();
    assert_eq!(report.fell_back, None);
    assert_eq!(audit(&mut engine).unwrap().records.len(), 1 + put as usize);
}

#[test]
fn ensure_takes_two_checkpoints_at_most() {
    let mut room = Room::new(2048, MIN_FRAMES);
    let mut disk = formatted(&mut room, 2048);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    let mut model = TreeModel::new(5);
    for _ in 0..200 {
        model.step(&mut engine, 14).unwrap();
    }
    engine.checkpoint().unwrap();
    // Rewriting the same tree holds more and more, so it must checkpoint
    // now and then, and two are always enough.
    let first = engine.generation();
    let ask = engine.tree().space().free() - MARGIN - 40;
    for _ in 0..4000 {
        let before = engine.generation();
        engine.ensure(ask).unwrap();
        assert!(engine.generation() <= before + 2);
        assert!(engine.tree().space().free() >= ask + MARGIN);
        model.step(&mut engine, 7).unwrap();
    }
    let made = engine.generation() - first;
    assert!(made > 4, "{made} checkpoints");
    model.check(&mut engine).unwrap();
}

#[test]
fn only_an_empty_device_is_formatted() {
    let mut room = Room::new(2048, MIN_FRAMES);
    let mut small = SimDisk::new(2047);
    assert_eq!(probe(&mut small, room.work()), Err(Error::Invalid));
    let mut disk = SimDisk::new(2048);
    for uuid in [Uuid::NIL, Uuid::MAX] {
        assert_eq!(format(&mut disk, room.work(), uuid), Err(Error::Invalid));
    }
    assert_eq!(probe(&mut disk, room.work()), Ok(Probe::Empty));
    assert_eq!(disk.events(), 0);
    assert_eq!(
        mount_tree(&mut disk, room.memory()).map(|_| ()),
        Err(Error::Corrupt)
    );
    format(&mut disk, room.work(), common::UUID).unwrap();
    assert_eq!(probe(&mut disk, room.work()), Ok(Probe::Formatted));
    let events = disk.events();
    let again = format(&mut disk, room.work(), common::UUID);
    assert_eq!((again, disk.events()), (Err(Error::Exists), events));

    // One octet anywhere in the reserved blocks, but not in slot 1, which
    // a crash within a format may leave torn.
    for block in [0, 3, 4, 63, 68, 127] {
        let mut image = aspis_store::testing::Image::new(2048);
        image.flip(block, 4095, 1);
        let mut disk = SimDisk::from_image(image);
        assert_eq!(probe(&mut disk, room.work()), Ok(Probe::Foreign));
        let refused = format(&mut disk, room.work(), common::UUID);
        assert_eq!((refused, disk.events()), (Err(Error::Invalid), 0));
    }
}

#[test]
fn too_little_memory_is_refused() {
    let mut room = Room::new(2048, MIN_FRAMES);
    let mut disk = formatted(&mut room, 2048);
    let events = disk.events();
    let mut few = Room::new(2048, MIN_FRAMES - 1);
    let mut short = Room::new(2048 - 64, MIN_FRAMES);
    for room in [&mut few, &mut short] {
        let refused = mount_tree(&mut disk, room.memory()).map(|_| ());
        assert_eq!(refused, Err(Error::Invalid));
    }
    assert_eq!(disk.events(), events);
    assert_eq!(Memory::bitmap_words(2048), 96);
}

#[test]
fn a_frame_in_use_is_not_reused() {
    let mut frames = [const { Block::ZERO }; 3];
    let mut tags = [Tag::FREE; 3];
    let mut cache = Cache::new(&mut frames, &mut tags);
    let first = cache.take(200).unwrap();
    let second = cache.take(201).unwrap();
    let third = cache.take(202).unwrap();
    assert_eq!(cache.take(203), None);
    // The next operation may reuse what it doesn't use, and isn't dirty.
    cache.begin();
    cache.touch(first);
    cache.set_dirty(second, true);
    assert_eq!(cache.take(203), Some(third));
    assert_eq!(cache.take(204), None);
    assert_eq!(
        [200, 202, 203].map(|a| cache.find(a)),
        [Some(first), None, Some(third)]
    );
}

#[test]
fn a_volume_may_be_smaller_than_its_device() {
    let mut room = Room::new(2048, MIN_FRAMES);
    let disk = formatted(&mut room, 2048);
    let mut image = aspis_store::testing::Image::new(5000);
    for block in disk.image().written() {
        image.set_block(block, disk.image().block(block));
    }
    let mut disk = SimDisk::from_image(image);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    assert_eq!(engine.tree().volume().blocks, 2048);
    audit(&mut engine).unwrap();
}
