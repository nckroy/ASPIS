// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Errors of the device, at every call. An error in writing takes the
//! volume offline, reads go on, and the next mount has a checkpoint. An
//! error in reading changes nothing.

mod common;

use std::collections::BTreeMap;

use aspis_store::{
    Error,
    engine::Engine,
    format::{
        key::{Key, Part},
        record::Value,
    },
    memory::MIN_FRAMES,
    mount::{Probe, probe},
    testing::{
        Held, Image, Room, Seeded, SimDisk, TreeModel, audit, format,
        rig::{Records, forget_frames, mount_tree},
    },
};

const BLOCKS: u64 = 2048;

#[derive(Clone, Copy, Debug)]
enum Call {
    Read,
    Write,
    Flush,
}

impl Call {
    fn fail(self, disk: &mut SimDisk, after: u64, lasts: bool) {
        match self {
            Self::Read => disk.fail_read(after, lasts),
            Self::Write => disk.fail_write(after, lasts),
            Self::Flush => disk.fail_flush(after, lasts),
        }
    }
}

/// A volume with a tree too large for its frames, and the tree's model.
fn volume(room: &mut Room) -> (Image, TreeModel) {
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), common::UUID).unwrap();
    let mut model = TreeModel::new(11);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    for _ in 0..2500 {
        engine.ensure(65).unwrap();
        model.step(&mut engine, 16).unwrap();
    }
    let found = audit(&mut engine).unwrap();
    let nodes = found.totals.nodes;
    assert!(nodes > MIN_FRAMES as u64 + 20, "only {nodes} nodes");
    engine.checkpoint().unwrap();
    (disk.image().clone(), model)
}

/// Changes and checkpoints, until the first error. Each checkpoint that
/// may be on the disk goes to `done`.
fn work(
    engine: &mut Engine<'_, &mut SimDisk, Seeded>,
    model: &mut TreeModel,
    done: &mut BTreeMap<u64, Records>,
) -> Result<(), Error> {
    for _ in 0..3 {
        for _ in 0..40 {
            model.step(engine, 10)?;
        }
        done.insert(engine.generation() + 1, model.records.clone());
        engine.checkpoint()?;
    }
    Ok(())
}

fn refuses_changes(engine: &mut Engine<'_, &mut SimDisk, Seeded>) {
    let events = engine.tree().device().events();
    let tree = engine.tree();
    assert!(tree.is_offline());
    let key = common::a();
    let key = Key::new(key, Part::Attribute(0x100), false);
    let put = tree.insert_or_replace(&key, &Value::Attribute(b"late"));
    assert_eq!(put, Err(Error::Offline));
    assert_eq!(tree.remove(&key), Err(Error::Offline));
    assert_eq!(tree.flush_tree(), Err(Error::Offline));
    assert_eq!(engine.ensure(1), Err(Error::Offline));
    assert_eq!(engine.checkpoint(), Err(Error::Offline));
    assert_eq!(engine.tree().device().events(), events);
}

#[test]
fn an_error_in_writing_takes_the_volume_offline() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (image, model) = volume(&mut room);
    for call in [Call::Write, Call::Flush] {
        for lasts in [false, true] {
            let mut after = 0;
            loop {
                let mut disk = SimDisk::from_image(image.clone());
                let mut model = model.clone();
                let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
                let mut done = BTreeMap::new();
                done.insert(engine.generation(), model.records.clone());
                call.fail(engine.tree().device(), after, lasts);
                let failed = work(&mut engine, &mut model, &mut done);
                if failed.is_ok() {
                    break;
                }
                assert_eq!(failed, Err(Error::Media));
                refuses_changes(&mut engine);
                // The tree in memory is still whole, and can be read.
                model.check(&mut engine).unwrap();
                let last = engine.generation();
                let _ = engine.into_device();
                disk.mend();
                let (mut engine, report) = mount_tree(&mut disk, room.memory()).unwrap();
                assert!((last..last + 2).contains(&report.generation));
                assert_eq!(report.fell_back, None);
                let found = audit(&mut engine).unwrap();
                assert!(found.records == done[&report.generation]);
                after += if matches!(call, Call::Write) { 5 } else { 1 };
            }
            assert!(after >= 6, "{call:?} failed {after} times");
        }
    }
}

/// A change writes dirty nodes itself when it needs their frames, and an
/// error there counts as much as one in a checkpoint.
#[test]
fn an_error_in_a_changes_own_writes_takes_the_volume_offline() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (image, mut model) = volume(&mut room);
    let mut disk = SimDisk::from_image(image);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    let last = engine.generation();
    let before = model.records.clone();
    engine.tree().device().fail_write(0, false);
    // A new value for one attribute after the other: only the frames can
    // make a change write.
    let attributes = before.iter();
    let mut attributes = attributes.filter(|(_, held)| matches!(held, Held::Attribute(_)));
    let failed = loop {
        let (key, _) = attributes.next().expect("no change wrote");
        let held = Held::Attribute(vec![5; 100]);
        match engine.tree().insert_or_replace(key, &held.value()) {
            Ok(()) => model.records.insert(*key, held),
            Err(e) => break e,
        };
    };
    assert_eq!(failed, Error::Media);
    refuses_changes(&mut engine);
    model.check(&mut engine).unwrap();
    let _ = engine.into_device();
    let (mut engine, report) = mount_tree(&mut disk, room.memory()).unwrap();
    assert_eq!((report.generation, report.fell_back), (last, None));
    assert!(audit(&mut engine).unwrap().records == before);
}

#[test]
fn an_error_in_reading_changes_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (image, mut model) = volume(&mut room);
    let mut disk = SimDisk::from_image(image);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    let mut failed = 0;
    for i in 0..3000 {
        engine.ensure(65).unwrap();
        engine.tree().device().fail_read(i % 2, false);
        match model.step(&mut engine, 8) {
            Ok(()) => {}
            Err(e) => {
                assert_eq!(e, Error::Media);
                failed += 1;
            }
        }
        engine.tree().device().mend();
        assert!(!engine.tree().is_offline());
        if i % 100 == 0 {
            model.check(&mut engine).unwrap();
        }
    }
    assert!(failed > 50, "{failed} reads failed");
    engine.checkpoint().unwrap();
    model.check(&mut engine).unwrap();
}

/// Every read of one change fails in turn, siblings' too, with no node in a
/// frame before it.
#[test]
fn an_error_in_any_read_of_a_change_changes_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (image, mut model) = volume(&mut room);
    let mut disk = SimDisk::from_image(image);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    let height = audit(&mut engine).unwrap().height;
    // Pages stay, since their blocks are the caller's to free.
    let others = model.records.iter();
    let others = others.filter(|(_, held)| !matches!(held, Held::Page(_)));
    let keys: Vec<Key> = others.map(|(key, _)| *key).collect();
    let (mut most, mut changes) = (0, 0);
    for (i, key) in keys.iter().enumerate() {
        // Mostly removals, so that nodes get too empty.
        let attribute = key.part() != Ok(Part::Header);
        let new = (i % 20 == 0 && attribute).then(|| Held::Attribute(vec![i as u8; 512]));
        let mut reads = 0;
        loop {
            forget_frames(&mut engine).unwrap();
            engine.tree().device().fail_read(reads, false);
            let tree = engine.tree();
            let done = match &new {
                Some(held) => tree.insert_or_replace(key, &held.value()),
                None => tree.remove(key).map(|there| assert!(there)),
            };
            engine.tree().device().mend();
            if done.is_ok() {
                break;
            }
            assert_eq!(done, Err(Error::Media));
            assert!(!engine.tree().is_offline());
            if i % 40 == 0 {
                assert!(audit(&mut engine).unwrap().records == model.records);
            }
            reads += 1;
        }
        match new {
            Some(held) => model.records.insert(*key, held),
            None => model.records.remove(key),
        };
        most = most.max(reads);
        changes += 1;
        if i % 40 == 0 {
            assert!(audit(&mut engine).unwrap().records == model.records);
        }
        engine.ensure(65).unwrap();
    }
    assert!(audit(&mut engine).unwrap().records == model.records);
    assert!(changes > 500, "{changes} changes");
    // A path, and a sibling at two levels.
    assert!(most >= height + 2, "{most} reads at most");
}

/// Mount doesn't go back to the older root record because a read failed,
/// and writes nothing.
#[test]
fn an_error_in_a_mount_ends_it() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (image, mut model) = volume(&mut room);
    let mut disk = SimDisk::from_image(image.clone());
    let (_, report) = mount_tree(&mut disk, room.memory()).unwrap();
    // Both root records, four blocks each, each node, and the head of the
    // log. The reads after that are of the older root record's tree and
    // log, which mount can do without.
    let needed = 8 + report.totals.nodes + 1;
    for after in 0..needed {
        let mut disk = SimDisk::from_image(image.clone());
        disk.fail_read(after, false);
        let failed = mount_tree(&mut disk, room.memory()).map(|_| ());
        assert_eq!((failed, disk.events()), (Err(Error::Media), 0));
    }
    let (reads, _, _) = disk.calls();
    for after in needed..reads {
        let mut disk = SimDisk::from_image(image.clone());
        disk.fail_read(after, false);
        let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
        audit(&mut engine).unwrap();
    }
    for call in [Call::Write, Call::Flush] {
        for after in 0..2 {
            let mut disk = SimDisk::from_image(image.clone());
            call.fail(&mut disk, after, true);
            let failed = mount_tree(&mut disk, room.memory()).map(|_| ());
            assert_eq!(failed, Err(Error::Media));
            disk.mend();
            let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
            model.check(&mut engine).unwrap();
        }
    }
}

#[test]
fn an_error_in_a_format_leaves_nothing_or_a_volume() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    for call in [Call::Read, Call::Write, Call::Flush] {
        let mut after = 0;
        loop {
            let mut disk = SimDisk::new(BLOCKS);
            call.fail(&mut disk, after, true);
            match format(&mut disk, room.work(), common::UUID) {
                Ok(()) => break,
                Err(e) => assert_eq!(e, Error::Media),
            }
            disk.mend();
            if probe(&mut disk, room.work()) == Ok(Probe::Empty) {
                format(&mut disk, room.work(), common::UUID).unwrap();
            }
            mount_tree(&mut disk, room.memory()).unwrap();
            after += 1;
        }
        assert!(after >= 3);
    }
}
