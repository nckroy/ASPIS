// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The intent log and recovery (ADR 0077, rules 2, 3 and 5, and its
//! Consequences): whatever a crash, a lying disk, damage or an error leaves,
//! a mount gives a state that was committed, whole, and no page that isn't
//! the one that was written.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_object_id::{ObjectId, Uuid};
use aspis_store::{
    BLOCK_SIZE, Block, Error, MAX_SEQUENCE_BLOCK, Store,
    format::{
        DATA_START,
        log::{LogRef, MAX_LOG_BLOCKS, MAX_SET, MAX_TRANSACTION_BLOCKS},
        node::NodeRef,
        root::{ROOT_BLOCKS, Root, SLOTS},
    },
    memory::MIN_FRAMES,
    mount::{Probe, probe},
    testing::{
        Committed, Forced, KEY, Loss, Model, Op, Rng, Room, Seeded, Shape, SimDisk, Workload,
        mount,
        objects::{check_volume, device, engine, limit_log},
        plant,
        rig::{forget_frames, mount_forced, open},
        runs,
    },
};
use common::{
    history::{BLOCKS, Run, Setup, check, check_marks, empty, started, whole},
    object,
};

const PAGE: u64 = BLOCK_SIZE as u64;

/// Seeded calls of every kind, on a volume whose log is as long as the
/// format's or, for most seeds, shorter.
fn mixed(room: &mut Room, seed: u64, count: u64) -> Run {
    let shape = Shape {
        objects: 8,
        pages: 7,
        commits: 6,
    };
    let mut calls = Workload::new(seed, shape);
    let (disk, start) = started(room, &mut calls, 60);
    let mut calls = calls.with_sequences(9);
    let mut setup = Setup {
        limits: [(64, 16), (2, 1), (1, 1), (64, 0)][seed as usize % 4],
        ..Setup::default()
    };
    if seed % 3 == 2 {
        setup.forced = Forced::OneIn(12, Rng::new(seed));
    }
    let mut left = count;
    Run::new(disk, room, &start, setup, |model| {
        left = left.checked_sub(1)?;
        Some(calls.next(model))
    })
}

/// Seeded calls of which nearly every commit is in the log, since no call
/// makes a checkpoint after the first few. Promotions are slow, so that a
/// mount has them to do.
fn mostly_logged(room: &mut Room, seed: u64, count: u64) -> Run {
    let shape = Shape {
        objects: 6,
        pages: 5,
        commits: 5,
    };
    let mut calls = Workload::new(seed, shape);
    let (disk, start) = started(room, &mut calls, 50);
    let mut calls = calls.with_sequences(8);
    let mut made = 0;
    Run::new(disk, room, &start, Setup::default(), |model| {
        made += 1;
        let any = Uuid::from_octets([1; 16]);
        match calls.next(model) {
            _ if made == 1 => Some(Op::AddAuthority(any)),
            _ if made > count => None,
            Op::AddAuthority(_) => Some(Op::Reserve(any, 5)),
            Op::Checkpoint | Op::Work(_) => Some(Op::Work(1)),
            op => Some(op),
        }
    })
}

/// The events that wrote each root record, in order.
fn root_writes(disk: &SimDisk) -> Vec<Vec<usize>> {
    let in_slot = |b: u64| SLOTS.iter().any(|&s| (s..s + ROOT_BLOCKS).contains(&b));
    let all = (0..disk.events()).filter(|&e| disk.written_by(e).is_some_and(in_slot));
    let all: Vec<usize> = all.collect();
    let (groups, []) = all.as_chunks::<{ ROOT_BLOCKS as usize }>() else {
        panic!("half a root record");
    };
    groups.iter().map(|g| g.to_vec()).collect()
}

// Case 1: a crash at every write and flush.

#[test]
fn a_crash_at_any_write_of_logged_and_checkpointed_commits() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut kinds = [0; 2];
    let (mut under_way, mut issued) = (0, 0);
    for seed in 0..runs(8) {
        let run = mixed(&mut room, seed, 90);
        for commit in &run.commits[1..] {
            kinds[usize::from(commit.logged)] += 1;
        }
        issued += run.issued.len();
        under_way += run.crash_everywhere(&mut room, seed).1;
    }
    let seen = (kinds, under_way, issued);
    assert!(kinds[0] > 20 && kinds[1] > 30, "{seen:?}");
    assert!(under_way > 30 && issued > 25, "{seen:?}");
}

/// A transaction of more than one block, of each length up to the longest
/// and one more, at the real limits.
#[test]
fn a_commit_goes_to_the_log_if_it_fits_a_transaction() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let id = object(1, [1; 5]);
    // A block has room for 7 attributes of 512 octets, after a header 7
    // too.
    for (attributes, blocks) in [(0, 1), (7, 1), (8, 2), (15, 3), (112, 16), (113, 17)] {
        let mut disk = empty(&mut room);
        let mut model = Model::default();
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        let mut ops = vec![Op::Create(id, 9, PAGE), Op::Write(id, 0, 5)];
        ops.retain(|_| attributes % 2 == 0);
        if ops.is_empty() {
            ops.push(Op::Create(id, 9, 0));
        }
        let page = usize::from(ops.len() == 2);
        let values = (0..attributes).map(|a| Op::SetAttribute(id, 0x100 + a, vec![a as u8; 512]));
        ops.extend(values);
        for op in &ops {
            model.apply(&mut store, op).unwrap();
        }
        let before = store.info().generation;
        model.apply(&mut store, &Op::Commit(vec![id])).unwrap();
        let info = store.info();
        // What a block holds: 4,000 octets, of which the object takes 36,
        // the header 80, a page 64 and an attribute 528.
        let mut used = 36 + 80 + page * 64;
        let mut count = 1;
        for _ in 0..attributes {
            if used + 528 > 4000 {
                (used, count) = (36, count + 1);
            }
            used += 528;
        }
        assert_eq!(count, blocks, "{attributes} attributes");
        if blocks as usize <= MAX_TRANSACTION_BLOCKS {
            assert_eq!((info.log, info.generation), (blocks, before));
        } else {
            assert_eq!((info.log, info.generation), (0, before + 1));
        }
        let image = disk.crash(disk.events(), Loss::All);
        whole(&mut room, image, &[model.committed()]);
    }
}

/// The log takes 64 blocks, and then a commit and a sequence block each
/// make the checkpoint that starts the next one.
#[test]
fn a_full_log_ends_in_a_checkpoint() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let id = object(1, [1; 5]);
    let authority = Uuid::from_octets([5; 16]);
    for counter in [false, true] {
        let mut disk = empty(&mut room);
        let mut model = Model::default();
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        for op in [Op::Create(id, 9, PAGE), Op::AddAuthority(authority)] {
            model.apply(&mut store, &op).unwrap();
        }
        let generation = store.info().generation;
        let mut images = Vec::new();
        for n in 0..MAX_LOG_BLOCKS + 3 {
            let wants = n > MAX_LOG_BLOCKS - MAX_TRANSACTION_BLOCKS as u64;
            assert_eq!(store.wants_checkpoint(), wants && n < 65, "{n}");
            let last = match counter {
                true => Op::Reserve(authority, 7),
                false => Op::Commit(vec![id]),
            };
            for op in [Op::Write(id, 0, n), last] {
                model.apply(&mut store, &op).unwrap();
            }
            let info = store.info();
            if n < MAX_LOG_BLOCKS {
                assert_eq!((info.log, info.generation), (n + 1, generation));
            } else {
                assert_eq!((info.log, info.generation), (n - 64, generation + 1));
            }
            let image = device(&mut store).image().clone();
            images.push((image, model.committed(), model.issued.clone()));
        }
        // A mount replays all of it.
        for (n, (image, committed, issued)) in images.into_iter().enumerate() {
            let mut disk = SimDisk::from_image(image);
            let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
            check(&mut store, &report, &[committed]);
            check_marks(&store, &issued);
            assert_eq!((report.replayed, report.cut), ((n as u64 + 1) % 65, None));
        }
    }
}

/// A page that a logged commit wrote, and a later one replaced in the same
/// generation, stays on the disk: a mount replays both.
#[test]
fn a_logged_page_is_held_when_it_is_replaced() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let id = object(1, [1; 5]);
    model
        .apply(&mut store, &Op::Create(id, 9, 3 * PAGE))
        .unwrap();
    let generation = store.info().generation;
    let mut left = store.info().free;
    let mut commits = 0;
    // As many blocks as are free go by, so that a freed one would be used
    // again.
    for round in 0..19 {
        for page in 0..3 {
            let write = Op::Write(id, page, 100 * round + page);
            model.apply(&mut store, &write).unwrap();
        }
        let ops = [
            Op::Commit(vec![id]),
            Op::Work(u64::MAX),
            Op::Resize(id, PAGE),
            Op::Commit(vec![id]),
            Op::Resize(id, 3 * PAGE),
        ];
        for op in &ops {
            model.apply(&mut store, op).unwrap();
        }
        commits += 2;
        assert!(store.info().free < left);
        left = store.info().free;
        // Uncommitted pages come and go at once, over the whole volume.
        for tag in 0..100 {
            model.apply(&mut store, &Op::Write(id, 1, tag)).unwrap();
        }
    }
    assert_eq!(store.info().generation, generation);
    let image = disk.crash(disk.events(), Loss::None);
    let mut disk = SimDisk::from_image(image);
    let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!((report.replayed, report.cut), (commits, None));
    check(&mut store, &report, &[model.committed()]);
}

// Cases 2 and 5: a crash in the recovery, and in the one after it, with a
// checkpoint between any two steps.

#[test]
fn a_crash_at_any_write_of_a_recovery_twice_over() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (mut replayed, mut mounts, mut kept) = (0, 0, 0);
    for seed in 0..runs(6) {
        let run = mostly_logged(&mut room, seed + 70, 60);
        let point = run.disk.events();
        let (allowed, issued) = (run.allowed(point), run.issued(point));
        let image = run.disk.crash(point, Loss::Random(seed));
        let forced = |n: u64| match n % 3 {
            0 => Forced::Always,
            1 => Forced::OneIn(6, Rng::new(n)),
            _ => Forced::Never,
        };
        let mut again = |image, forced, took: Option<&Committed>| {
            let mut disk = SimDisk::from_image(image);
            let (mut store, report) = mount_forced(&mut disk, room.memory(), forced).unwrap();
            let allowed = took.map_or(&allowed[..], std::slice::from_ref);
            let took = check(&mut store, &report, allowed);
            check_marks(&store, &issued);
            mounts += 1;
            replayed += report.replayed;
            // A generation is a checkpoint, and the last two, or one, start
            // a new log.
            let made = store.info().generation - report.generation;
            kept += u64::from(made > 2 && report.replayed > 0);
            (took, disk)
        };
        let (took, disk) = again(image, forced(seed), None);
        let mut crashes = disk.crashes();
        loop {
            let n = seed + crashes.point() as u64;
            for loss in [Loss::None, Loss::Random(n)] {
                let (_, disk) = again(crashes.image(loss), forced(n), Some(&took));
                let every = disk.events() / 3 + 1;
                if !n.is_multiple_of(16) {
                    continue;
                }
                for point in (n as usize % every..disk.events()).step_by(every) {
                    let image = disk.crash(point, Loss::Random(n));
                    again(image, forced(n + 1), Some(&took));
                }
            }
            if !crashes.advance() {
                break;
            }
        }
    }
    let seen = (replayed, mounts, kept);
    assert!(replayed > 1000 && mounts > 1000 && kept > 100, "{seen:?}");
}

/// The root record of a checkpoint within a recovery is lost, or a node of
/// its tree. The older one still has its whole log.
#[test]
fn a_lost_root_record_of_a_recovery() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (mut lost_roots, mut replayed) = (0, 0);
    for seed in 0..runs(4) {
        let run = mixed(&mut room, 4 * seed, 60);
        let point = run.disk.events();
        let (allowed, issued) = (run.allowed(point), run.issued(point));
        let image = run.disk.crash(point, Loss::None);
        let mut disk = SimDisk::from_image(image);
        let forced = Forced::OneIn(5, Rng::new(seed));
        let (mut store, report) = mount_forced(&mut disk, room.memory(), forced).unwrap();
        let took = check(&mut store, &report, &allowed);
        let roots = root_writes(&disk);
        for (i, lost) in roots.iter().enumerate() {
            let until = roots.get(i + 1).map_or(disk.events(), |next| next[0]);
            let first = lost.last().unwrap() + 2;
            for point in (first..=until).step_by(4).chain([until]) {
                let mut disk = SimDisk::from_image(disk.without(point, lost));
                let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
                check(&mut store, &report, std::slice::from_ref(&took));
                check_marks(&store, &issued);
                lost_roots += 1;
                replayed += report.replayed;
            }
        }
    }
    assert!(
        lost_roots > 100 && replayed > 100,
        "{lost_roots}, {replayed}"
    );
}

// Case 3: a disk that lost a root record it had flushed.

/// The older root record and its whole log mount, and no number is issued
/// twice.
#[test]
fn a_lost_root_record_falls_back_to_the_older_ones_log() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (mut back, mut replayed, mut behind) = (0, 0, 0);
    for seed in 0..runs(8) {
        let run = mixed(&mut room, seed, 90);
        let roots = root_writes(&run.disk);
        // The first two are the first mount's.
        for (i, lost) in roots.iter().enumerate().skip(2) {
            let until = match roots.get(i + 1) {
                Some(next) => next[0],
                None => run.disk.events(),
            };
            // From the flush after it on.
            let first = lost.last().unwrap() + 2;
            for point in (first..=until).step_by(5).chain([until]) {
                let image = run.disk.without(point, lost);
                // What had returned when the checkpoint began: a commit
                // under way is the checkpoint, or comes after it.
                let commits = run.commits.iter();
                let old = commits.rev().find(|c| c.returned <= lost[0]).unwrap();
                let newest = run.allowed(point);
                let mut disk = SimDisk::from_image(image);
                let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
                check(&mut store, &report, std::slice::from_ref(&old.objects));
                back += 1;
                replayed += report.replayed;
                behind += u64::from(newest[0] != old.objects);

                let issued = run.issued(point);
                check_marks(&store, &issued);
                for (authority, last) in issued {
                    let (first, _) = store.reserve_block(&authority, 1).unwrap();
                    assert!(first > last, "{first} was issued: {last}");
                }
            }
        }
    }
    let seen = (back, replayed, behind);
    assert!(back > 100 && replayed > 100 && behind > 20, "{seen:?}");
}

/// What the older root record needs isn't used again, however much is
/// written before a newer one takes its slot: not its tree, not its log,
/// and not a page that only its log names.
#[test]
fn what_the_older_root_record_needs_is_held() {
    // Every block that is free is written in each generation. Or none is,
    // and then the first blocks that a mount takes are those that the first
    // generation freed.
    // How many leaves change moves the blocks that it writes, over those of
    // the older log's pages too.
    the_older_root_record_mounts(BLOCKS + 100, 100);
    for attributes in (5..=100).step_by(5) {
        the_older_root_record_mounts(0, attributes);
    }
}

fn the_older_root_record_mounts(spare: u64, attributes: u32) {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let ids = [object(1, [1; 5]), object(2, [1; 5])];
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    for id in ids {
        let create = Op::Create(id, 9, 4 * PAGE);
        model.apply(&mut store, &create).unwrap();
        model.apply(&mut store, &Op::Commit(vec![id])).unwrap();
    }
    // The state at the end of each generation, and its image then.
    let mut ends = Vec::new();
    for round in 0..5 {
        for a in 0..attributes {
            let value = vec![round as u8; 500];
            let set = Op::SetAttribute(ids[0], 0x100 + a, value);
            model.apply(&mut store, &set).unwrap();
        }
        for n in 0..6 {
            for page in 0..4 {
                let write = Op::Write(ids[0], page, 100 * round + 10 * n + page);
                model.apply(&mut store, &write).unwrap();
            }
            let commit = Op::Commit(vec![ids[0]]);
            model.apply(&mut store, &commit).unwrap();
            // The page before is in the log only.
            model.apply(&mut store, &Op::Work(u64::MAX)).unwrap();
        }
        ends.push((model.committed(), device(&mut store).image().clone()));
        for tag in 0..spare {
            model.apply(&mut store, &Op::Write(ids[1], 0, tag)).unwrap();
        }
        model.apply(&mut store, &Op::Checkpoint).unwrap();
    }

    // While the volume is in use, the newest root record is lost.
    let roots = root_writes(&disk);
    for (n, (committed, _)) in ends.iter().enumerate() {
        // The record that ended this generation, after those of the mount.
        let i = roots.len() - ends.len() + n;
        let until = match roots.get(i + 1) {
            Some(next) => next[0],
            None => disk.events(),
        };
        let image = disk.without(until, &roots[i]);
        let mut disk = SimDisk::from_image(image);
        let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
        assert_eq!(
            (report.replayed, report.cut),
            (6 + 2 * u64::from(n == 0), None)
        );
        check(&mut store, &report, std::slice::from_ref(committed));
    }

    // While a mount replays the newest one's log, that record is lost.
    for n in 1..ends.len() {
        let image = ends[n].1.clone();
        let of = |slot| plant::read(&image, slot).fields().generation;
        let slot = usize::from(of(1) > of(0));
        let mut mounted = SimDisk::from_image(image);
        let (_, report) = mount(&mut mounted, room.memory()).unwrap();
        assert_eq!((report.replayed, report.fell_back), (6, None));
        let first = root_writes(&mounted)[0][0];
        for point in 0..=first {
            let mut image = mounted.crash(point, Loss::None);
            for block in SLOTS[slot]..SLOTS[slot] + ROOT_BLOCKS {
                image.set_block(block, &[0; BLOCK_SIZE]);
            }
            let mut disk = SimDisk::from_image(image);
            let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
            assert_eq!(report.cut, None);
            check(&mut store, &report, std::slice::from_ref(&ends[n - 1].0));
        }
    }
}

/// The same disk loses the last root record of each run, over and over,
/// also the one that a mount wrote with its raised marks.
#[test]
fn no_number_is_issued_twice_however_often_a_root_record_is_lost() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let authority = Uuid::from_octets([5; 16]);
    let mut rng = Rng::new(9);
    for add_only in [true, false] {
        let mut disk = empty(&mut room);
        let mut taken = BTreeMap::new();
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        store.add_authority(&authority).unwrap();
        if !add_only {
            store.checkpoint().unwrap();
        }
        for _ in 0..12 {
            // As many as one log has, the largest there are.
            for n in 0..rng.below(80) {
                let count = match n % 3 {
                    0 => MAX_SEQUENCE_BLOCK,
                    _ => 1 + rng.below(1000) as u32,
                };
                let (first, last) = store.reserve_block(&authority, count).unwrap();
                let before = taken.range(..=last).next_back();
                let free = before.is_none_or(|(_, end)| *end < first);
                assert!(free, "{first} to {last} was issued: {before:?}");
                taken.insert(first, last);
            }
            let disk = store.into_device();
            let lost = root_writes(disk).pop().unwrap();
            let image = disk.without(disk.events(), &lost);
            *disk = SimDisk::from_image(image);
            (store, _) = mount(disk, room.memory()).unwrap();
        }
        assert!(taken.len() > 200);
    }
}

// Case 4: a log that landed, and a page it names that didn't.

/// Any one write since the last checkpoint is lost, and the later ones
/// aren't. What a mount finds is every commit up to one of them.
#[test]
fn a_log_without_its_data_ends_before_it() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (mut cut_by_page, mut cut_by_log, mut unneeded) = (0, 0, 0);
    for seed in 0..runs(6) {
        let run = match seed % 2 {
            0 => mixed(&mut room, 2 * seed, 60),
            _ => mostly_logged(&mut room, seed, 60),
        };
        let roots = root_writes(&run.disk);
        for (at, commit) in run.commits.iter().enumerate().skip(1) {
            if !commit.logged || at % 3 == 0 {
                continue;
            }
            let point = commit.returned;
            // After the flush of the last root record before it.
            let mut ends = roots.iter().rev().map(|r| r[r.len() - 1] + 2);
            let start = ends.find(|e| *e <= point).unwrap();
            let mut since = run.commits[..=at].iter();
            let since = since.rposition(|c| c.returned <= start).unwrap();
            let states: Vec<Committed> = run.commits[since..=at]
                .iter()
                .map(|c| c.objects.clone())
                .collect();
            let whole = run.disk.without(point, &[]);
            let logs = [0, 1].map(|slot| plant::log(&whole, slot)).concat();
            let mut found = Vec::new();
            for event in start..point {
                if run.disk.written_by(event).is_none_or(|b| b < DATA_START) {
                    continue;
                }
                let block = run.disk.written_by(event).unwrap();
                let image = run.disk.without(point, &[event]);
                let is_log = logs.iter().any(|at| at.address == block);
                let mut disk = SimDisk::from_image(image);
                let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
                let took = check(&mut store, &report, &states);
                let index = states.iter().position(|s| *s == took).unwrap();
                found.push(index);
                if index + 1 == states.len() {
                    unneeded += 1;
                } else if is_log {
                    cut_by_log += 1;
                } else {
                    cut_by_page += 1;
                    // The log's own blocks are there, so it shows.
                    assert!(report.cut.is_some());
                }
            }
            // The last commit's own block is among them.
            assert!(found.contains(&(states.len() - 2)));
        }
    }
    let seen = (cut_by_page, cut_by_log, unneeded);
    assert!(
        cut_by_page > 30 && cut_by_log > 30 && unneeded > 5,
        "{seen:?}"
    );
}

// Case 6: a log at the same address, of the same generation.

/// Two mounts of the same volume write root records that say the same, and
/// the disk lost the first. The log that followed that one isn't the
/// second's, whose number is another. And since the second mount clears its
/// log's head, the block that was there isn't taken for a commit of its own
/// that a crash cut off.
#[test]
fn a_stale_log_of_another_attempt_is_never_replayed() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let id = object(1, [1; 5]);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    for op in [Op::Create(id, 9, PAGE), Op::Write(id, 0, 1)] {
        model.apply(&mut store, &op).unwrap();
    }
    model.apply(&mut store, &Op::Commit(vec![id])).unwrap();
    store.checkpoint().unwrap();
    let start = model.committed();
    let image = disk.image().clone();

    // The first mount, and a commit in its log.
    let mut disk = SimDisk::from_image(image);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let slot = store.info().generation as usize % 2;
    model.apply(&mut store, &Op::Write(id, 0, 2)).unwrap();
    model.apply(&mut store, &Op::Commit(vec![id])).unwrap();
    assert_eq!(store.info().log, 1);
    let first = plant::read(disk.image(), slot);
    let head = first.log();
    assert_eq!(plant::log(disk.image(), slot).len(), 1);
    let lost = root_writes(&disk).pop().unwrap();
    let image = disk.without(disk.events(), &lost);
    // The log is there, and its root record isn't.
    assert!(LogRef::claims(image.block(head.address), &KEY, &head));

    let mut disk = SimDisk::from_image(image);
    let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
    check(&mut store, &report, std::slice::from_ref(&start));
    let second = plant::read(disk.image(), slot);
    let says = |root: &Root| {
        let fields = root.fields();
        (fields.generation, fields.tree.address, fields.log)
    };
    assert_eq!(says(&first), says(&second), "the test needs them equal");
    assert_ne!(first.checksum(), second.checksum());
    assert!(!LogRef::claims(
        disk.image().block(head.address),
        &KEY,
        &head
    ));
    // Nothing was committed since, so nothing may appear.
    for point in 0..=disk.events() {
        for loss in [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(1)] {
            let image = disk.crash(point, loss);
            let (_, disk) = whole(&mut room, image, std::slice::from_ref(&start));
            whole(
                &mut room,
                disk.image().clone(),
                std::slice::from_ref(&start),
            );
        }
    }
}

/// A log whose root record isn't the one that is there: only the chain
/// tells, since the generation, the address and the index all match.
#[test]
fn a_log_of_another_root_record_doesnt_follow_this_one() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let run = mostly_logged(&mut room, 1, 50);
    let mut image = run.disk.image().clone();
    let newest = (0..2).max_by_key(|s| plant::read(&image, *s).fields().generation);
    let slot = newest.unwrap();
    let log = plant::log(&image, slot);
    assert!(log.len() > 2);
    let (_, report) = mount(SimDisk::from_image(image.clone()), room.memory()).unwrap();
    assert!(report.replayed > 0);
    // Another record of the same generation, with the same log head.
    let mut root = plant::read(&image, slot);
    root.set_genesis(b"another").unwrap();
    plant::write(&mut image, slot, &mut root);
    let (_, report) = mount(SimDisk::from_image(image), room.memory()).unwrap();
    // It looks like a log that a crash cut off, and nothing of it is taken.
    assert_eq!((report.replayed, report.cut), (0, Some(Error::Checksum)));
}

// Case 9: a full volume.

/// A volume full of attributes and pages, whose leaves are nearly as empty
/// as leaves get, since half of the attributes that made them are gone. One
/// more goes from every leaf, in small commits, and then the pages are
/// written again and again, until the log names all that it may. Every leaf
/// changes when the first commits are replayed, and again when they are
/// promoted, and there are fewer free blocks than that takes. So a mount
/// has to make checkpoints to replay the log, and may crash there.
#[test]
fn a_full_volume_is_replayed_with_checkpoints() {
    const EACH: u32 = 140;
    // Leaves are split in halves of four, and two are left in each.
    let kept = |a: &u32| a % 4 < 2;
    let taken = |a: &u32| a % 4 == 1;
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let ids: Vec<ObjectId> = (1..=20).map(|n| object(n, [1; 5])).collect();
    let paged = object(99, [1; 5]);
    for id in &ids {
        store.create(*id, 9, 0).unwrap();
        for a in 0..EACH {
            let value = [a as u8; 512];
            store.set_attribute(*id, 0x100 + a, &value).unwrap();
        }
        // Put in place first, so that they leave holes.
        store.commit(&[*id]).unwrap();
        for a in (0..EACH).filter(|a| !kept(a)) {
            assert_eq!(store.remove_attribute(*id, 0x100 + a), Ok(true));
        }
        store.commit(&[*id]).unwrap();
    }
    store.work(u64::MAX).unwrap();
    store.create(paged, 9, 0).unwrap();
    let count = store.info().available;
    store.resize(paged, count * PAGE).unwrap();
    let mut block = Box::new(Block::ZERO);
    for n in 0..count {
        store.write_page(paged, n, &block).unwrap();
    }
    store.commit(&[paged]).unwrap();
    store.work(u64::MAX).unwrap();
    store.checkpoint().unwrap();
    store.checkpoint().unwrap();
    let (generation, available) = (store.info().generation, store.info().available);
    assert_eq!(available, 0);

    // The largest set there is takes the most room to replay.
    for set in ids.chunks(MAX_SET) {
        for id in set {
            for a in (0..EACH).filter(taken) {
                assert_eq!(store.remove_attribute(*id, 0x100 + a), Ok(true));
            }
        }
        store.commit(set).unwrap();
    }
    assert_eq!(store.info().promoting, 20);
    // The number in each page is of the write that made it.
    let mut wrote = vec![0_u64; count as usize];
    let mut last = None;
    for write in 1.. {
        let n = write % count;
        block.0[..8].copy_from_slice(&write.to_be_bytes());
        store.write_page(paged, n, &block).unwrap();
        wrote[n as usize] = write;
        if write % 5 != 0 {
            continue;
        }
        store.commit(&[paged]).unwrap();
        let info = store.info();
        if info.generation != generation {
            break;
        }
        let image = device(&mut store).image().clone();
        last = Some((image, info.free, wrote.clone()));
    }
    let (image, free, wrote) = last.unwrap();

    let mut right = |store: &mut Store<'_, &mut SimDisk, Seeded>| {
        let mut buffer = [0; 512];
        for id in &ids {
            for a in 0..EACH {
                let value = store.attribute(*id, 0x100 + a, &mut buffer);
                let expected = [a as u8; 512];
                let there = kept(&a) && !taken(&a);
                assert_eq!(value, Ok(there.then_some(&expected[..])));
            }
        }
        for (n, write) in wrote.iter().enumerate() {
            store.read_page(paged, n as u64, &mut block).unwrap();
            assert_eq!(block.0[..8], write.to_be_bytes());
        }
        check_volume(store).totals.nodes
    };
    let mut disk = SimDisk::from_image(image);
    let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
    assert!(report.replayed > 30 && report.cut.is_none(), "{report:?}");
    let made = store.info().generation - report.generation;
    let nodes = right(&mut store);
    let seen = format!("{made} checkpoints, {report:?}, {nodes} nodes, {free} free");
    assert!(made > 2, "{seen}");
    for point in (0..disk.events()).step_by(11).chain([disk.events()]) {
        let image = disk.crash(point, Loss::Random(point as u64));
        let mut disk = SimDisk::from_image(image);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        right(&mut store);
    }
}

/// Objects whose records make the tree larger, and at times higher, come
/// and go within one log, and then a page after the other is written until
/// the log ends. The tree is small again by then, but a mount has to build
/// each tree there was, while it keeps every block of the log and every
/// page that the log names. It can, after each commit that the log took,
/// and after a crash within that mount.
#[test]
fn a_volume_that_grew_and_shrank_within_a_log_is_replayed() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let paged = object(99, [1; 5]);
    // The pages; how many sets of 16 objects, and whether all are there at
    // once; and the attributes that each object has, and their length. A
    // record without octets takes three times as many in the tree as in the
    // log, so these make the tree largest.
    let cases = [
        (300, 2, false, 60, 16),
        (300, 3, false, 60, 16),
        (300, 3, false, 120, 0),
        (300, 1, false, 150, 0),
        (300, 1, false, 225, 0),
        (300, 3, false, 7, 512),
        (200, 2, true, 225, 0),
        (150, 3, true, 150, 0),
        (150, 6, true, 75, 0),
    ];
    let mut shrunk = 0;
    for case in cases {
        let (pages, sets, at_once, attributes, len) = case;
        let mut disk = empty(&mut room);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        let mut block = Box::new(Block::ZERO);
        store.create(paged, 9, pages * PAGE).unwrap();
        for n in 0..pages {
            store.write_page(paged, n, &block).unwrap();
        }
        store.commit(&[paged]).unwrap();
        while store.work(1000).unwrap() {}
        store.checkpoint().unwrap();
        store.checkpoint().unwrap();
        let generation = store.info().generation;

        let mut images = Vec::new();
        let mut wrote = vec![0_u64; pages as usize];
        let ids = |set: u64| (1..=MAX_SET as u64).map(move |n| object(100 * set + n, [2; 5]));
        let gone = |store: &mut Store<'_, &mut SimDisk, Seeded>, set: u64| {
            let ids: Vec<ObjectId> = ids(set).collect();
            for id in &ids {
                store.delete(*id).unwrap();
            }
            store.commit(&ids).unwrap();
            while store.work(1000).unwrap() {}
        };
        for set in 0..sets {
            let ids: Vec<ObjectId> = ids(set).collect();
            for id in &ids {
                store.create(*id, 9, 0).unwrap();
                for a in 0..attributes {
                    let value = &[7; 512][..len];
                    store.set_attribute(*id, 0x100 + a, value).unwrap();
                }
            }
            store.commit(&ids).unwrap();
            while store.work(1000).unwrap() {}
            if !at_once {
                gone(&mut store, set);
            }
        }
        for set in (0..sets).filter(|_| at_once) {
            gone(&mut store, set);
        }
        assert_eq!(store.info().generation, generation, "{case:?}: all logged");
        images.push((device(&mut store).image().clone(), wrote.clone()));
        // Many pages a commit at first, and then few, so that the last ones
        // leave as little space as a commit in the log may, before the log
        // is full.
        let mut left = 0;
        for write in 1..4000 {
            let n = write % pages;
            block.0[..8].copy_from_slice(&write.to_be_bytes());
            store.write_page(paged, n, &block).unwrap();
            wrote[n as usize] = write;
            if left > 0 {
                left -= 1;
                continue;
            }
            left = store.info().free.saturating_sub(470).clamp(4, 120);
            store.commit(&[paged]).unwrap();
            if store.info().generation != generation {
                break;
            }
            images.push((device(&mut store).image().clone(), wrote.clone()));
        }
        assert_ne!(store.info().generation, generation, "the log never ended");
        shrunk += images.len();

        let mut right = |store: &mut Store<'_, &mut SimDisk, Seeded>, wrote: &[u64]| {
            assert_eq!(check_volume(store).totals.objects, 1);
            for (n, write) in wrote.iter().enumerate() {
                store.read_page(paged, n as u64, &mut block).unwrap();
                assert_eq!(block.0[..8], write.to_be_bytes());
            }
        };
        let last = images.len() - 1;
        for (i, (image, wrote)) in images.into_iter().enumerate() {
            // The last ones have the least space.
            if i % 4 > 0 && i + 6 < last {
                continue;
            }
            let mut disk = SimDisk::from_image(image);
            let mounted = mount(&mut disk, room.memory());
            let (mut store, report) = mounted.unwrap_or_else(|e| panic!("{case:?}, {i}: {e}"));
            assert!(report.replayed > 0 && report.cut.is_none(), "{report:?}");
            right(&mut store, &wrote);
            if i < last {
                continue;
            }
            for point in (0..disk.events()).step_by(83) {
                let image = disk.crash(point, Loss::Random(point as u64));
                let mut disk = SimDisk::from_image(image);
                let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
                right(&mut store, &wrote);
            }
        }
    }
    assert!(shrunk > 20, "{shrunk} commits");
}

/// A volume with nothing left to reserve, whose objects are written again
/// and committed in the log, over and over.
#[test]
fn a_full_volume_is_replayed_after_every_page_was_written() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (mut replayed, mut logged) = (0, 0);
    for seed in 0..runs(3) {
        let mut disk = empty(&mut room);
        let mut model = Model::default();
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        let ids: Vec<ObjectId> = (1..=40).map(|n| object(n, [1; 5])).collect();
        for id in &ids {
            let pages = store.info().available.min(4 + 12 * seed);
            let _ = model.apply(&mut store, &Op::Create(*id, 9, pages * PAGE));
        }
        let made: Vec<ObjectId> = model.objects.keys().copied().collect();
        // One that takes the rest.
        let rest = store.info().available;
        let grown = pages(&model, &made[0]) + rest;
        let grow = Op::Resize(made[0], grown * PAGE);
        model.apply(&mut store, &grow).unwrap();
        assert_eq!(store.info().available, 0);
        let mut rng = Rng::new(seed);
        let mut tag = 0;
        let mut images = Vec::new();
        for round in 0..90 {
            let set: BTreeSet<ObjectId> = (0..1 + rng.below(4))
                .map(|_| made[rng.below(made.len() as u64) as usize])
                .collect();
            for id in &set {
                let count = pages(&model, id);
                for page in 0..count.min(60) {
                    tag += 1;
                    let write = Op::Write(*id, page, tag);
                    model.apply(&mut store, &write).unwrap();
                }
            }
            let before = store.info().generation;
            let set = set.into_iter().collect();
            model.apply(&mut store, &Op::Commit(set)).unwrap();
            logged += u64::from(store.info().generation == before);
            if round % 5 == 4 || store.info().free < 700 {
                let image = device(&mut store).image().clone();
                images.push((image, model.committed()));
            }
            device(&mut store).settle();
        }
        for (image, committed) in images {
            let mut disk = SimDisk::from_image(image);
            let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
            check(&mut store, &report, std::slice::from_ref(&committed));
            replayed += report.replayed;
        }
    }
    assert!(replayed > 50 && logged > 50, "{replayed}, {logged}");
}

fn pages(model: &Model, id: &ObjectId) -> u64 {
    model.objects[id].live().unwrap().size / PAGE
}

/// Sets of the most objects, with attributes and pages, on a volume with
/// little room. Whatever the log takes, a mount can replay.
#[test]
fn a_nearly_full_volume_is_replayed_after_any_commit() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 30,
        pages: 60,
        commits: 9,
    };
    let mut logged = 0;
    for seed in 0..runs(3) {
        let mut calls = Workload::new(seed + 5, shape).with_sequences(20);
        let mut disk = empty(&mut room);
        let mut model = Model::default();
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        let mut images = Vec::new();
        for call in 0..1500 {
            let op = calls.next(&model);
            let done = model.apply(&mut store, &op);
            let is_commit = matches!(op, Op::Commit(_)) && done.is_ok();
            if is_commit && call > 400 && store.info().log > 0 {
                logged += 1;
                let image = device(&mut store).image().clone();
                images.push((image, model.committed(), model.issued.clone()));
            }
            device(&mut store).settle();
        }
        for (image, committed, issued) in images.into_iter().step_by(3) {
            let mut disk = SimDisk::from_image(image);
            let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
            assert!(report.replayed > 0);
            check(&mut store, &report, &[committed]);
            check_marks(&store, &issued);
        }
    }
    assert!(logged > 60, "{logged}");
}

// Case 10: errors at every call.

/// Every write and every flush of some calls fails in turn, and reads do.
/// The volume goes offline, or nothing changed, and the next mount has
/// every commit that returned.
#[test]
fn an_error_at_any_call_loses_no_commit() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 8,
        pages: 7,
        commits: 5,
    };
    let mut calls = Workload::new(4, shape);
    let (disk, start) = started(&mut room, &mut calls, 60);
    let image = disk.image().clone();
    let mut ends = [[0; 2]; 3];
    for (sort, ends) in ends.iter_mut().enumerate() {
        for after in 0.. {
            let mut calls = calls.clone().with_sequences(6);
            let mut disk = SimDisk::from_image(image.clone());
            let mut model = Model::mounted(&start);
            let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
            limit_log(&mut store, 5, 2);
            match sort {
                0 => device(&mut store).fail_read(after, false),
                1 => device(&mut store).fail_write(after, false),
                _ => device(&mut store).fail_flush(after, false),
            }
            let mut allowed = vec![start.clone()];
            let mut failed = false;
            for _ in 0..70 {
                let op = calls.next(&model);
                if sort == 0 {
                    // The tree is smaller than its frames.
                    forget_frames(engine(&mut store)).unwrap();
                }
                let result = model.apply(&mut store, &op);
                allowed.clear();
                allowed.push(model.committed());
                if result != Err(Error::Media) {
                    continue;
                }
                failed = true;
                let offline = store.info().offline;
                ends[usize::from(offline)] += 1;
                assert!(offline || sort == 0, "{op:?}");
                if !offline {
                    continue;
                }
                // It may be durable, although nobody was told.
                allowed.push(model.expect(&op, BLOCKS).0.committed());
                let id = object(7, [1; 5]);
                let authority = Uuid::from_octets([1; 16]);
                assert_eq!(store.create(id, 9, 0), Err(Error::Offline));
                assert_eq!(store.commit(&[id]), Err(Error::Offline));
                let reserved = store.reserve_block(&authority, 1);
                assert_eq!(reserved, Err(Error::Offline));
                break;
            }
            let issued = model.issued.clone();
            device(&mut store).mend();
            let crash = disk.crash(disk.events(), Loss::Random(after));
            let mut disk = SimDisk::from_image(crash);
            let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
            check(&mut store, &report, &allowed);
            // A row whose addition failed may be there, or not.
            check_marks(&store, &issued);
            if !failed {
                assert!(after > 0);
                break;
            }
        }
    }
    let [reads, writes, flushes] = ends;
    let seen = (reads, writes, flushes);
    assert!(writes[1] > 40 && flushes[1] > 15, "{seen:?}");
    assert!(reads[0] + reads[1] > 5, "{seen:?}");
}

/// Every read, write and flush of a mount that has a log to replay fails in
/// turn, once and for good. The next mount has the same commits.
#[test]
fn an_error_at_any_call_of_a_recovery_loses_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let run = mostly_logged(&mut room, 4, 60);
    let point = run.disk.events();
    let (allowed, issued) = (run.allowed(point), run.issued(point));
    assert!(!issued.is_empty());
    let image = run.disk.crash(point, Loss::None);
    let forced = Forced::OneIn(9, Rng::new(2));
    let mut mounted = SimDisk::from_image(image.clone());
    let (mut store, report) = mount_forced(&mut mounted, room.memory(), forced.clone()).unwrap();
    assert!(report.replayed > 3, "{report:?}");
    let took = check(&mut store, &report, &allowed);
    let mut clean = SimDisk::from_image(image.clone());
    let _ = mount_forced(&mut clean, room.memory(), forced.clone()).unwrap();
    let (reads, writes, flushes) = clean.calls();
    let mut failed = [0; 3];
    for (sort, count) in [(0, reads), (1, writes), (2, flushes)] {
        for after in 0..count {
            for lasts in [false, true] {
                let mut disk = SimDisk::from_image(image.clone());
                match sort {
                    0 => disk.fail_read(after, lasts),
                    1 => disk.fail_write(after, lasts),
                    _ => disk.fail_flush(after, lasts),
                }
                let result = mount_forced(&mut disk, room.memory(), forced.clone());
                let result = result.map(|_| ());
                if sort > 0 || result.is_err() {
                    assert_eq!(result, Err(Error::Media));
                    failed[sort] += 1;
                }
                let left = disk.crash(disk.events(), Loss::Random(after));
                let mut disk = SimDisk::from_image(left);
                let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
                check(&mut store, &report, std::slice::from_ref(&took));
                check_marks(&store, &issued);
            }
        }
    }
    let enough = failed[0] > 20 && failed[1] > 20 && failed[2] > 6;
    assert!(enough, "{failed:?}");
}

// Case 11: damage to every kind of block.

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Kind {
    Root,
    Interior,
    Leaf,
    Log,
    Page,
}

/// Reads every page of every object of a volume that mounted. Each is what
/// a commit had, or is refused. Returns how many were refused.
fn pages_are_right_or_refused(
    store: &mut Store<'_, &mut SimDisk, Seeded>,
    states: &[Committed],
) -> (Committed, u64) {
    let state = common::holds(store, states);
    let (mut page, mut refused) = (Box::new(Block::ZERO), 0);
    let mut right = Box::new(Block::ZERO);
    for (id, (_, version)) in &state {
        for n in 0..version.size.div_ceil(PAGE) {
            match store.read_page(*id, n, &mut page) {
                Ok(()) => {
                    version.page(n, &mut right);
                    assert!(page.0 == right.0, "wrong data in page {n} of {id:?}");
                    assert_eq!(store.check_page(*id, n), Ok(()));
                }
                Err(e) => {
                    assert_eq!(e, Error::Checksum);
                    assert!(page.is_zero());
                    assert_eq!(store.check_page(*id, n), Err(Error::Checksum));
                    refused += 1;
                }
            }
        }
    }
    (state, refused)
}

#[test]
fn damage_to_any_kind_of_block_is_detected() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    // How often each kind was flipped, swapped and made stale.
    let mut seen: BTreeMap<Kind, [u64; 3]> = BTreeMap::new();
    for seed in 0..runs(3) {
        // A tree of two levels, a log, and objects with pages in both.
        let shape = Shape {
            objects: 24,
            pages: 12,
            commits: 12,
        };
        let mut calls = Workload::new(seed + 30, shape);
        let (disk, start) = started(&mut room, &mut calls, 600);
        let (mut made, mut commits) = (0, 0);
        let mut last = start.clone();
        let run = Run::new(disk, &mut room, &start, Setup::default(), |model| {
            made += 1;
            if model.committed() != last {
                last = model.committed();
                commits += u64::from(made > 100);
            }
            // One checkpoint at least, so that both root records are of
            // this run: a swap may damage the older one's log too. And none
            // later, so that there is a log, of some commits.
            match calls.next(model) {
                _ if commits == 8 || made == 1000 => None,
                _ if made == 100 => Some(Op::Checkpoint),
                Op::Checkpoint if made > 100 => Some(Op::Work(3)),
                op => Some(op),
            }
        });
        let mut states: Vec<Committed> = Vec::new();
        for commit in &run.commits {
            states.push(commit.objects.clone());
        }
        let image = run.disk.image().clone();
        let mut undamaged = SimDisk::from_image(image.clone());
        let (_, whole) = mount(&mut undamaged, room.memory()).unwrap();
        assert!(whole.replayed > 3, "{whole:?}");
        let newest = states.last().unwrap().clone();

        // What the newest root record needs.
        let slot = whole.generation as usize % 2;
        let mut needed: BTreeMap<u64, Kind> = BTreeMap::new();
        for block in SLOTS[slot]..SLOTS[slot] + ROOT_BLOCKS {
            needed.insert(block, Kind::Root);
        }
        let mut engine = open(SimDisk::from_image(image.clone()), room.memory()).unwrap();
        let tree = engine.tree().root();
        let tree = plant::blocks(&image, tree.pointer.address);
        for (block, is_node) in tree {
            let kind = match plant::open_node(&image, block) {
                _ if !is_node => Kind::Page,
                Some(node) if NodeRef::new(&node).is_leaf() => Kind::Leaf,
                _ => Kind::Interior,
            };
            needed.insert(block, kind);
        }
        for (position, block) in plant::log_blocks(&image, slot) {
            needed.insert(position.address, Kind::Log);
            for page in plant::pages(&LogRef::new(&block)) {
                needed.insert(page, Kind::Page);
            }
        }

        let mut rng = Rng::new(seed);
        let blocks: Vec<u64> = needed.keys().copied().collect();
        for (n, (&block, &kind)) in needed.iter().enumerate() {
            // There are many pages, and few of the others.
            if kind == Kind::Page && n % 4 > 0 {
                continue;
            }
            for way in 0..3 {
                let mut damaged = image.clone();
                match way {
                    0 => damaged.flip(block, rng.below(PAGE) as usize, 1 << rng.below(8)),
                    1 => damaged.swap(block, blocks[rng.below(blocks.len() as u64) as usize]),
                    _ => {
                        // The last write to the block was lost.
                        let events = 0..run.disk.events();
                        let mut writes = events.rev();
                        let last = writes.find(|&e| run.disk.written_by(e) == Some(block));
                        let Some(last) = last else { continue };
                        damaged = run.disk.without(run.disk.events(), &[last]);
                    }
                }
                if damaged.block(block) == image.block(block) {
                    continue;
                }
                seen.entry(kind).or_default()[way] += 1;
                let mut disk = SimDisk::from_image(damaged);
                let (mut store, report) = match mount(&mut disk, room.memory()) {
                    Ok(mounted) => mounted,
                    Err(e) => {
                        assert!(matches!(e, Error::Corrupt | Error::Checksum), "{e}");
                        continue;
                    }
                };
                let (state, refused) = pages_are_right_or_refused(&mut store, &states);
                let shows = refused > 0
                    || report.fell_back.is_some()
                    || report.cut.is_some()
                    || report.generation != whole.generation
                    || report.replayed < whole.replayed;
                // A page of the tree that the log replaced is needed only
                // until then.
                let replaced = kind == Kind::Page && state == newest;
                assert!(shows || replaced, "{kind:?} {block}, way {way}");
                if !shows {
                    seen.entry(kind).or_default()[way] -= 1;
                }
            }
        }
    }
    let kinds = [
        Kind::Root,
        Kind::Interior,
        Kind::Leaf,
        Kind::Log,
        Kind::Page,
    ];
    for kind in kinds {
        let counts = seen.get(&kind).copied().unwrap_or_default();
        assert!(counts.iter().all(|&n| n >= 2), "{seen:?}");
    }
}

/// A bit that flips in either root record leaves the other. That goes for
/// the octets that say what version the record is of too: damage there
/// isn't taken for a later version, which would stop every mount.
#[test]
fn damage_to_one_root_record_leaves_the_other() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.checkpoint().unwrap();
    let newest = store.info().generation;
    let image = disk.image().clone();
    for slot in [0, 1] {
        // The head, octet by octet, and some of each block.
        let rest = (64..ROOT_BLOCKS * PAGE).step_by(1021);
        for at in (0..64).chain(rest) {
            let mut damaged = image.clone();
            let block = SLOTS[slot] + at / PAGE;
            damaged.flip(block, (at % PAGE) as usize, 1 << (at % 8));
            let mut disk = SimDisk::from_image(damaged);
            assert_eq!(probe(&mut disk, room.work()), Ok(Probe::Formatted));
            let mounted = mount(&mut disk, room.memory());
            let (_, report) = mounted.unwrap_or_else(|e| panic!("slot {slot}, {at}: {e}"));
            let lost = u64::from(newest as usize % 2 == slot);
            assert_eq!(report.generation, newest - lost, "slot {slot}, {at}");
        }
    }
}

/// A checkpoint makes uncommitted pages part of the tree, and a commit
/// after it names them in the log. A mount drops them and then needs them.
#[test]
fn a_page_in_the_tree_and_the_log_is_kept() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let ids: Vec<ObjectId> = (1..=MAX_SET as u64).map(|n| object(n, [1; 5])).collect();
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    for (n, id) in ids.iter().enumerate() {
        model
            .apply(&mut store, &Op::Create(*id, 9, 3 * PAGE))
            .unwrap();
        for page in 0..3 {
            let write = Op::Write(*id, page, 10 * n as u64 + page);
            model.apply(&mut store, &write).unwrap();
        }
    }
    store.checkpoint().unwrap();
    model.apply(&mut store, &Op::Commit(ids.clone())).unwrap();
    assert!(store.info().log > 0);
    let image = disk.crash(disk.events(), Loss::None);
    for forced in [Forced::Never, Forced::Always, Forced::OneIn(4, Rng::new(1))] {
        let mut disk = SimDisk::from_image(image.clone());
        let (mut store, report) = mount_forced(&mut disk, room.memory(), forced).unwrap();
        assert_eq!((report.dropped, report.replayed), (16, 1));
        check(&mut store, &report, &[model.committed()]);
        // Nothing takes the pages later either.
        let more = object(99, [1; 5]);
        let pages = store.info().available;
        store.create(more, 9, pages * PAGE).unwrap();
        let page = Box::new(Block::ZERO);
        for n in 0..pages {
            store.write_page(more, n, &page).unwrap();
        }
        store.delete(more).unwrap();
        store.commit(&[more]).unwrap();
        store.work(u64::MAX).unwrap();
        Model::mounted(&model.committed()).check(&mut store);
    }
}
