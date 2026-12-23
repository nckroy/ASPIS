// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a crash leaves (ADR 0077, rule 2 and Consequences): at every write
//! and flush of a workload, whatever the unflushed writes did, a mount
//! gives the last checkpoint that returned, or the one under way, whole.

mod common;

use std::collections::BTreeMap;

use aspis_store::{
    BLOCK_SIZE, Error,
    format::root::{ROOT_BLOCKS, SLOTS, slot_of},
    memory::MIN_FRAMES,
    mount::{MountReport, Probe, probe},
    testing::{
        Held, Image, Loss, Room, SimDisk, TreeModel, audit, format,
        rig::{Records, check_pages, mount_tree, open},
        runs,
    },
};

const BLOCKS: u64 = 2048;

/// A workload that ran once: what each checkpoint made durable.
struct Run {
    disk: SimDisk,
    /// By generation: the tree, and how many events the journal had when
    /// the checkpoint returned.
    done: BTreeMap<u64, (Records, usize)>,
}

/// Runs seeded changes with a checkpoint now and then, on a volume that has
/// some records already.
fn run(seed: u64, checkpoints: u64, changes: u64) -> Run {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), common::UUID).unwrap();
    let mut model = TreeModel::new(seed);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    for _ in 0..600 {
        engine.ensure(65).unwrap();
        model.step(&mut engine, 15).unwrap();
    }
    // Two, so that both root records are of the workload's kind.
    engine.checkpoint().unwrap();
    engine.checkpoint().unwrap();
    engine.tree().device().settle();
    let mut done = BTreeMap::new();
    done.insert(engine.generation() - 1, (model.records.clone(), 0));
    done.insert(engine.generation(), (model.records.clone(), 0));
    for _ in 0..checkpoints {
        for _ in 0..changes {
            model.step(&mut engine, 9).unwrap();
        }
        engine.checkpoint().unwrap();
        let events = engine.tree().device().events();
        done.insert(engine.generation(), (model.records.clone(), events));
    }
    Run { disk, done }
}

impl Run {
    /// The newest generation whose checkpoint had returned at `point`.
    fn returned(&self, point: usize) -> u64 {
        let mut done = self.done.iter().filter(|(_, (_, events))| *events <= point);
        *done.next_back().unwrap().0
    }

    /// Mounts an image and checks that it is what the generation that the
    /// mount took had. Gives the disk after the mount.
    fn check(&self, room: &mut Room, image: Image) -> (MountReport, SimDisk) {
        let mut disk = SimDisk::from_image(image);
        let (mut engine, report) = mount_tree(&mut disk, room.memory()).unwrap();
        // The mount made a checkpoint of its own.
        assert_eq!(engine.generation(), report.generation + 1);
        let (records, _) = &self.done[&report.generation];
        let found = audit(&mut engine).unwrap();
        assert!(found.records == *records, "not what was made durable");
        assert_eq!(found.totals.objects, report.totals.objects);
        assert_eq!(found.totals.pages, report.totals.pages);
        check_pages(&mut engine, records).unwrap();
        (report, disk)
    }
}

#[test]
fn a_crash_at_any_write_leaves_a_checkpoint() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    for seed in 0..runs(3) {
        let run = run(seed, 6, 25);
        let (mut under_way, mut points) = (0, 0);
        let mut crashes = run.disk.crashes();
        loop {
            let point = crashes.point();
            let losses = [
                Loss::All,
                Loss::None,
                Loss::AllButLast,
                Loss::Random(seed),
                Loss::Random(seed + 1000),
            ];
            for loss in losses {
                let (report, _) = run.check(&mut room, crashes.image(loss));
                let returned = run.returned(point);
                let taken = report.generation;
                assert!(taken == returned || taken == returned + 1);
                assert_eq!(report.fell_back, None, "{point}, {loss:?}");
                under_way += u64::from(taken != returned);
            }
            points += 1;
            if !crashes.advance() {
                break;
            }
        }
        assert_eq!(points, run.disk.events() + 1);
        assert!(under_way > 0, "no crash kept a checkpoint under way");
    }
}

#[test]
fn a_crash_in_a_mount_leaves_a_checkpoint() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    for seed in 0..runs(2) {
        let run = run(seed, 3, 15);
        for point in (0..=run.disk.events()).step_by(7) {
            let image = run.disk.crash(point, Loss::Random(seed));
            let (first, disk) = run.check(&mut room, image);
            // The mount only made a checkpoint, of the same records.
            let mut crashes = disk.crashes();
            loop {
                let image = crashes.image(Loss::Random(seed + point as u64));
                let mut again = SimDisk::from_image(image);
                let (mut engine, report) = mount_tree(&mut again, room.memory()).unwrap();
                assert!((0..2).contains(&(report.generation - first.generation)));
                let found = audit(&mut engine).unwrap();
                assert!(found.records == run.done[&first.generation].0);
                if !crashes.advance() {
                    break;
                }
            }
        }
    }
}

/// The events between two generations' checkpoints that wrote the root
/// record of the later one.
fn root_writes(run: &Run, generation: u64) -> Vec<usize> {
    let slot = SLOTS[slot_of(generation)];
    let (start, end) = (run.done[&(generation - 1)].1, run.done[&generation].1);
    let written = |&e: &usize| {
        let block = run.disk.written_by(e);
        block.is_some_and(|b| (slot..slot + ROOT_BLOCKS).contains(&b))
    };
    (start..end).filter(written).collect()
}

/// A card that said a root record was durable, and lost it.
#[test]
fn a_lost_root_record_falls_back_to_the_one_before() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut torn = 0;
    for seed in 0..runs(3) {
        let run = run(seed, 6, 25);
        let first = *run.done.keys().next().unwrap() + 2;
        for (&generation, &(_, events)) in run.done.range(first..) {
            let lost = root_writes(&run, generation);
            assert_eq!(lost.len() as u64, ROOT_BLOCKS);
            let all = run.disk.crash(events, Loss::None);
            // Until the next record is written, the one before still has
            // its whole tree, whatever was written since.
            let next = generation + 1;
            let until = match run.done.contains_key(&next) {
                true => root_writes(&run, next)[0],
                false => run.disk.events(),
            };
            for point in (events..=until).step_by(3).chain([until]) {
                // All of it lost, or any one block, or all but one.
                let ones = lost.iter().map(|&e| vec![e]);
                let others = lost
                    .iter()
                    .map(|&e| lost.iter().copied().filter(|&o| o != e).collect());
                for lost in ones.chain(others).chain([lost.clone()]) {
                    let image = run.disk.without(point, &lost);
                    // A block that is the same in both records of the slot
                    // loses nothing.
                    let whole = lost.iter().all(|&e| {
                        let block = run.disk.written_by(e).unwrap();
                        image.block(block) == all.block(block)
                    });
                    let (report, _) = run.check(&mut room, image);
                    assert_eq!(report.generation, generation - u64::from(!whole));
                    assert_eq!(report.fell_back, None);
                    torn += u64::from(!whole);
                }
            }
        }
    }
    assert!(torn > 0);
}

/// A card that kept a root record and lost a node of its tree.
#[test]
fn a_lost_node_falls_back_to_the_root_record_before() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let run = run(7, 5, 25);
    let first = *run.done.keys().next().unwrap() + 2;
    let (mut fell_back, mut lost_pages) = (0, 0);
    for (&generation, &(_, events)) in run.done.range(first..) {
        let start = run.done[&(generation - 1)].1;
        for lost in start..events {
            let Some(block) = run.disk.written_by(lost).filter(|&b| b >= 128) else {
                continue;
            };
            let image = run.disk.without(events, &[lost]);
            // A lost page doesn't stop a mount, which reads none, and its
            // checksum tells when it is read.
            let mut disk = SimDisk::from_image(image.clone());
            let (mut engine, report) = mount_tree(&mut disk, room.memory()).unwrap();
            if report.fell_back.is_none() {
                assert_eq!(report.generation, generation);
                let records = &run.done[&generation].0;
                let whole = image.block(block) == run.disk.crash(events, Loss::None).block(block);
                // The page may have been replaced before the checkpoint.
                let named = |h: &Held| matches!(h, Held::Page(p) if p.address == block);
                let lost = !whole && records.values().any(named);
                let read = check_pages(&mut engine, records);
                assert_eq!(read, if lost { Err(Error::Checksum) } else { Ok(()) });
                lost_pages += u64::from(lost);
                continue;
            }
            assert_eq!(report.generation, generation - 1);
            fell_back += 1;
            let (_, disk) = run.check(&mut room, image);
            // The mount wrote over the root record that it went back from.
            // A crash on the way leaves the same records.
            let mut crashes = disk.crashes();
            loop {
                for loss in [Loss::All, Loss::None, Loss::Random(lost as u64)] {
                    let mut again = SimDisk::from_image(crashes.image(loss));
                    let (mut engine, report) = mount_tree(&mut again, room.memory()).unwrap();
                    assert!((generation - 1..=generation).contains(&report.generation));
                    let found = audit(&mut engine).unwrap();
                    assert!(found.records == run.done[&(generation - 1)].0);
                }
                if !crashes.advance() {
                    break;
                }
            }
        }
    }
    assert!(fell_back > 20, "{fell_back} fell back");
    assert!(lost_pages > 5, "{lost_pages} lost pages");
}

/// Mount holds every block that only the older root record needs, so that
/// it can still be gone back to if the mount doesn't end.
#[test]
fn a_mount_holds_the_older_root_records_blocks() {
    let (mut room, mut other) = (Room::new(BLOCKS, MIN_FRAMES), Room::new(BLOCKS, MIN_FRAMES));
    let run = run(5, 4, 25);
    let newest = *run.done.keys().next_back().unwrap();
    let mut image = run.disk.image().clone();
    let mut engine = open(SimDisk::from_image(image.clone()), room.memory()).unwrap();
    assert_eq!(engine.generation(), newest);
    let blocks = audit(&mut engine).unwrap().blocks;

    image.set_block(SLOTS[slot_of(newest)], &[0; BLOCK_SIZE]);
    let mut older = open(SimDisk::from_image(image), other.memory()).unwrap();
    assert_eq!(older.generation(), newest - 1);
    let all = audit(&mut older).unwrap().blocks;
    let only: Vec<u64> = all.difference(&blocks).copied().collect();
    assert!(only.len() > 5);
    // Those, and nothing else.
    let space = engine.tree().space();
    let held: Vec<u64> = (128..BLOCKS).filter(|&b| space.is_held(b)).collect();
    assert_eq!(held, only);
}

#[test]
fn a_crash_in_format_leaves_nothing_or_a_volume() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), common::UUID).unwrap();
    let mut seen = [0; 2];
    for seed in 0..runs(60) {
        let mut crashes = disk.crashes();
        loop {
            for loss in [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(seed)] {
                let mut disk = SimDisk::from_image(crashes.image(loss));
                match probe(&mut disk, room.work()).unwrap() {
                    Probe::Empty => {
                        seen[0] += 1;
                        format(&mut disk, room.work(), common::UUID).unwrap();
                    }
                    Probe::Formatted => seen[1] += 1,
                    Probe::Foreign => panic!("{} {loss:?}", crashes.point()),
                }
                let (mut engine, report) = mount_tree(&mut disk, room.memory()).unwrap();
                assert_eq!((report.totals.nodes, report.fell_back), (1, None));
                let mut model = TreeModel::new(seed);
                for _ in 0..3 {
                    model.step(&mut engine, 16).unwrap();
                }
                model.check(&mut engine).unwrap();
            }
            if !crashes.advance() {
                break;
            }
        }
    }
    assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
}
