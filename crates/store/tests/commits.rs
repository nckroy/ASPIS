// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Commits (ADR 0077, rule 3): after a crash at any write, a mount gives
//! every object as the last commit that returned left it, or the one under
//! way, whole. And promotion, stopped anywhere.

mod common;

use aspis_object_id::ObjectId;
use aspis_store::{
    BLOCK_SIZE, Block, Error, MAX_PROMOTING, Store,
    format::{
        key::{Key, Part},
        log::MAX_SET,
    },
    memory::MIN_FRAMES,
    testing::{
        Forced, Loss, Model, Op, Rng, Room, Seeded, Shape, SimDisk, Workload, format, mount,
        objects::{check_volume, device, engine, force, unfinished},
        rig::forget_frames,
        runs,
    },
};
use common::{
    history::{BLOCKS, Run, Setup, empty, started, whole},
    object,
};

const PAGE: u64 = BLOCK_SIZE as u64;

#[test]
fn a_crash_at_any_write_leaves_whole_commits() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 7,
        pages: 6,
        commits: 7,
    };
    let (mut commits, mut under_way, mut sets) = (0, 0, 0);
    for seed in 0..runs(4) {
        let mut calls = Workload::new(seed, shape);
        let (disk, start) = started(&mut room, &mut calls, 60);
        let forced = match seed % 2 {
            0 => Forced::Never,
            _ => Forced::OneIn(5, Rng::new(seed)),
        };
        let mut left = 90;
        let run = Run::new(disk, &mut room, &start, Setup::forced(forced), |model| {
            left -= 1;
            let op = (left > 0).then(|| calls.next(model));
            sets += u64::from(matches!(&op, Some(Op::Commit(set)) if set.len() > 1));
            op
        });
        commits += run.commits.len() - 1;
        under_way += run.crash_everywhere(&mut room, seed).1;
    }
    let seen = (commits, under_way, sets);
    assert!(commits > 20 && under_way > 10 && sets > 10, "{seen:?}");
}

/// A crash in the mount after a crash, and in the one after that, with
/// commits to finish and changes to drop.
#[test]
fn a_crash_in_a_mount_leaves_the_same_commits() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 9,
        pages: 8,
        commits: 8,
    };
    let (mut finished, mut dropped, mut replayed, mut again) = (0, 0, 0, 0);
    for seed in 0..runs(5) {
        let mut calls = Workload::new(seed + 50, shape);
        let (disk, start) = started(&mut room, &mut calls, 80);
        let mut left = 100;
        // Nothing is promoted between calls, so mounts have it to do.
        let run = Run::new(disk, &mut room, &start, Setup::default(), |model| {
            left -= 1;
            let op = (left > 0).then(|| calls.next(model));
            op.map(|op| match op {
                Op::Work(_) => Op::Checkpoint,
                op => op,
            })
        });
        for point in (0..=run.disk.events()).step_by(23) {
            let allowed = run.allowed(point);
            let image = run.disk.crash(point, Loss::Random(seed));
            let mut disk = SimDisk::from_image(image.clone());
            let (_, report) = mount(&mut disk, room.memory()).unwrap();
            finished += report.finished;
            dropped += report.dropped;
            replayed += report.replayed;
            let (took, disk) = whole(&mut room, image, &allowed);
            let mut crashes = disk.crashes();
            loop {
                for loss in [Loss::None, Loss::Random(seed + point as u64)] {
                    let image = crashes.image(loss);
                    let (_, disk) = whole(&mut room, image, std::slice::from_ref(&took));
                    if crashes.point() % 5 == 1 {
                        let point = disk.events() / 2;
                        let image = disk.crash(point, loss);
                        whole(&mut room, image, std::slice::from_ref(&took));
                        again += 1;
                    }
                }
                if !crashes.advance() {
                    break;
                }
            }
        }
    }
    let seen = [finished, dropped, replayed, again];
    assert!(seen.iter().all(|&n| n > 20), "{seen:?}");
}

/// One object of every kind of change, to promote.
fn changed(id: ObjectId, tag: u64) -> [Vec<Op>; 2] {
    let value = |n: usize| vec![tag as u8; n];
    let before = vec![
        Op::Create(id, 9, 7 * PAGE),
        Op::Write(id, 0, tag),
        Op::Write(id, 1, tag + 1),
        Op::Write(id, 4, tag + 2),
        Op::Write(id, 6, tag + 3),
        Op::SetAttribute(id, 0x100, value(3)),
        Op::SetAttribute(id, 0x101, value(400)),
        Op::Commit(vec![id]),
    ];
    let after = vec![
        Op::Resize(id, 3 * PAGE),
        Op::Resize(id, 6 * PAGE + 5),
        Op::Write(id, 1, tag + 4),
        Op::Write(id, 2, tag + 5),
        Op::Write(id, 6, tag + 6),
        Op::SetAttribute(id, 0x100, value(500)),
        Op::RemoveAttribute(id, 0x101),
        Op::SetAttribute(id, 0x102, value(1)),
    ];
    [before, after]
}

/// Promotion stops after any number of steps, and the volume goes on from
/// there: with a crash, with a change of the same object, or with another
/// object's commit. The object reads the same throughout.
#[test]
fn promotion_goes_on_from_any_step() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let id = object(1, [1; 5]);
    let other = object(2, [2; 5]);
    let mut most = 0;
    for deleted in [false, true] {
        for forced in [Forced::Never, Forced::Always] {
            for after in 0.. {
                let mut disk = empty(&mut room);
                let mut model = Model::default();
                let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
                let [before, then] = changed(id, 100);
                let mut ops = before;
                ops.push(Op::Work(u64::MAX));
                ops.extend(then);
                ops.push(Op::Create(other, 9, PAGE));
                ops.extend(deleted.then_some(Op::Delete(id)));
                ops.push(Op::Commit(vec![other, id]));
                for op in &ops {
                    model.apply(&mut store, op).unwrap();
                }
                force(&mut store, forced.clone());
                let mut left = true;
                for _ in 0..after {
                    left = store.work(1).unwrap();
                    model.check(&mut store);
                }
                assert_eq!(left, store.info().promoting > 0);
                if !left {
                    most = most.max(after);
                    break;
                }
                store.checkpoint().unwrap();
                let image = device(&mut store).image().clone();

                // The other object changes, and is promoted by that.
                for op in [
                    Op::Write(other, 0, 7),
                    Op::Commit(vec![other]),
                    Op::Work(u64::MAX),
                ] {
                    model.apply(&mut store, &op).unwrap();
                    model.check(&mut store);
                }

                // Or a crash comes.
                let mut disk = SimDisk::from_image(image.clone());
                let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
                assert!(report.finished >= 1);
                let committed = Model::mounted(&{
                    let mut before = model.committed();
                    let object = before.get_mut(&other).unwrap();
                    object.1.pages.clear();
                    object.1.commits = 1;
                    before
                });
                committed.check(&mut store);

                // Or a change of the object itself.
                let mut model = committed;
                for op in [
                    Op::Create(id, 9, 0),
                    Op::Write(id, 0, 9),
                    Op::SetAttribute(id, 0x102, vec![5; 9]),
                    Op::Resize(id, 2 * PAGE),
                    Op::Revert(id),
                ] {
                    let _ = model.apply(&mut store, &op);
                    model.check(&mut store);
                }
            }
        }
    }
    // Three pages past the floor and the floor, six records, the header.
    assert!(most >= 10, "{most} steps at most");
}

#[test]
fn a_wrong_set_changes_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let ids: Vec<ObjectId> = (1..=17).map(|n| object(n, [1; 5])).collect();
    for (i, id) in ids.iter().enumerate() {
        for op in [Op::Create(*id, 9, PAGE), Op::Write(*id, 0, i as u64)] {
            model.apply(&mut store, &op).unwrap();
        }
    }
    let gone = ids[16];
    model.apply(&mut store, &Op::Delete(gone)).unwrap();
    model.apply(&mut store, &Op::Commit(vec![gone])).unwrap();
    let missing = object(99, [9; 5]);
    let before = check_volume(&mut store).records;
    let events = device(&mut store).events();
    let of = |set: &[ObjectId]| set.to_vec();
    let sets = [
        (of(&[]), Error::Invalid),
        (of(&[ids[0], ids[1], ids[0]]), Error::Invalid),
        (of(&[missing, missing]), Error::Invalid),
        (of(&ids), Error::Invalid),
        (of(&[ids[0], ids[1], missing]), Error::NoSuchObject),
        (of(&[missing, ids[1]]), Error::NoSuchObject),
        (of(&[ids[0], gone, ids[1]]), Error::NoSuchObject),
    ];
    for (set, error) in sets {
        let refused = model.apply(&mut store, &Op::Commit(set));
        assert_eq!(refused, Err(error));
        assert!(check_volume(&mut store).records == before);
    }
    assert_eq!(device(&mut store).events(), events);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(store.next_object(None), Ok(None));
}

/// As many objects as a commit takes, of every kind, at every crash.
#[test]
fn the_largest_set_is_all_or_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let ids: Vec<ObjectId> = (1..=MAX_SET as u64).map(|n| object(n, [3; 5])).collect();
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let mut ops = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        // Some are new, some change, and some go.
        let [before, after] = changed(*id, 100 * i as u64);
        match i % 3 {
            0 => ops.extend(before.into_iter().take(7)),
            1 => {
                before
                    .iter()
                    .for_each(|op| model.apply(&mut store, op).map(|_| ()).unwrap());
                ops.extend(after);
            }
            _ => {
                before
                    .iter()
                    .for_each(|op| model.apply(&mut store, op).map(|_| ()).unwrap());
                ops.push(Op::Delete(*id));
            }
        }
    }
    let start = model.committed();
    ops.push(Op::Commit(ids.clone()));
    ops.push(Op::Work(20));
    ops.push(Op::Checkpoint);
    ops.push(Op::Work(u64::MAX));
    ops.push(Op::Checkpoint);
    let mut ops = ops.into_iter();
    let forced = Forced::OneIn(40, Rng::new(1));
    let run = Run::new(disk, &mut room, &start, Setup::forced(forced), |_| {
        ops.next()
    });
    assert_eq!(run.commits.len(), 2);
    assert_eq!((start.len(), run.commits[1].objects.len()), (10, 11));
    let (mounts, under_way) = run.crash_everywhere(&mut room, 3);
    assert!(mounts > 400 && under_way > 0, "{mounts}, {under_way}");
}

#[test]
fn a_commit_without_changes_writes_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let ids = [object(1, [1; 5]), object(2, [1; 5])];
    for id in ids {
        store.create(id, 9, PAGE).unwrap();
    }
    store.commit(&ids).unwrap();
    let events = device(&mut store).events();
    // Before their promotion, and after it.
    for _ in 0..2 {
        store.commit(&ids).unwrap();
        store.commit(&ids[1..]).unwrap();
        // Nor does what changes nothing.
        store.resize(ids[0], PAGE).unwrap();
        assert_eq!(store.remove_attribute(ids[0], 0x100), Ok(false));
        store.revert(ids[0]).unwrap();
        assert_eq!(device(&mut store).events(), events);
        assert_eq!(store.stat(ids[0], 9).unwrap().commits, 1);
        while store.work(10).unwrap() {}
    }
    // Of a set, only what changed counts.
    store.resize(ids[1], 0).unwrap();
    store.commit(&ids).unwrap();
    assert_eq!(store.info().promoting, 1);
    let commits = ids.map(|id| store.stat(id, 9).unwrap().commits);
    assert_eq!(commits, [1, 2]);
}

/// The volume remembers so many objects, and finishes the oldest for more.
#[test]
fn more_objects_than_can_wait_are_committed() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let ids: Vec<ObjectId> = (1..=60).map(|n| object(n, [1; 5])).collect();
    for (i, id) in ids.iter().enumerate() {
        for op in [
            Op::Create(*id, 9, PAGE),
            Op::Write(*id, 0, i as u64),
            Op::Commit(vec![*id]),
        ] {
            model.apply(&mut store, &op).unwrap();
        }
        assert_eq!(store.info().promoting, (i + 1).min(MAX_PROMOTING));
    }
    model.check(&mut store);
    // The oldest two still wait, so a change of one leaves the others.
    let write = Op::Write(ids[59 - 5], 0, 700);
    model.apply(&mut store, &write).unwrap();
    assert_eq!(store.info().promoting, MAX_PROMOTING - 1);
    for id in &ids[..16] {
        let write = Op::Write(*id, 0, 800);
        model.apply(&mut store, &write).unwrap();
    }
    let set = Op::Commit(ids[..16].to_vec());
    model.apply(&mut store, &set).unwrap();
    assert_eq!(store.info().promoting, MAX_PROMOTING);
    model.check(&mut store);
    model.apply(&mut store, &Op::Work(u64::MAX)).unwrap();
    assert_eq!(store.info().promoting, 0);
    model.check(&mut store);
}

/// Every read of a commit fails in turn. The commit then changed nothing,
/// or the volume is offline and none of the set is committed.
#[test]
fn an_error_in_reading_commits_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 24,
        pages: 12,
        commits: 20,
    };
    let mut calls = Workload::new(3, shape);
    let (mut disk, start) = started(&mut room, &mut calls, 500);
    let ids: Vec<ObjectId> = start.keys().copied().take(MAX_SET).collect();
    let (mut online, mut offline) = (0, 0);
    disk.settle();
    for after in 0.. {
        let mut disk = SimDisk::from_image(disk.image().clone());
        let mut model = Model::mounted(&start);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        for id in &ids {
            let op = Op::SetAttribute(*id, 0x100, vec![1; 300]);
            model.apply(&mut store, &op).unwrap();
        }
        forget_frames(engine(&mut store)).unwrap();
        device(&mut store).fail_read(after, false);
        let failed = store.commit(&ids);
        device(&mut store).mend();
        if failed.is_ok() {
            break;
        }
        assert_eq!(failed, Err(Error::Media));
        let allowed = [start.clone()];
        if store.info().offline {
            offline += 1;
        } else {
            online += 1;
            model.check(&mut store);
            model.apply(&mut store, &Op::Commit(ids.clone())).unwrap();
            continue;
        }
        let image = disk.image().clone();
        whole(&mut room, image, &allowed);
    }
    assert!(online > 5, "{online} online, {offline} offline");
}

/// The last read of a promotion's last step fails, in a tree none of which
/// is in a frame. The working header's leaf gets too empty without it for
/// some sizes of the next object, and then that read is the second change's.
#[test]
fn an_error_in_reading_leaves_no_half_promotion() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (id, next) = (object(1, [1; 5]), object(2, [1; 5]));
    let set = |id, a: u32, len| Op::SetAttribute(id, 0x100 + a, vec![6; len]);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    // The two headers are leaves apart.
    let mut ops = vec![Op::Create(id, 9, 0)];
    ops.extend((0..40).map(|a| set(id, a, 500)));
    ops.extend([Op::Commit(vec![id]), Op::Work(u64::MAX), Op::Checkpoint]);
    for op in &ops {
        model.apply(&mut store, op).unwrap();
    }
    let image = disk.image().clone();
    let (mut online, mut offline) = (0, 0);
    for size in 0..56_usize {
        let mut attempt = |fail: Option<u64>| {
            let mut disk = SimDisk::from_image(image.clone());
            let mut model = model.clone();
            let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
            // The leaf has the last attributes of the object, of which up
            // to four go, and the next object, some of which goes once the
            // working header is there. That may leave just enough.
            let mut ops = vec![Op::Create(next, 9, 0), set(next, 0, 36 * (size % 14))];
            ops.extend([Op::Commit(vec![next]), set(next, 1, 100)]);
            ops.extend((0..=size as u32 / 14).map(|n| Op::RemoveAttribute(id, 0x100 + 39 - n)));
            ops.extend([Op::Commit(vec![id]), Op::Work(u64::MAX)]);
            ops.extend([Op::Resize(id, 1), Op::Commit(vec![id]), Op::Revert(next)]);
            for op in &ops {
                model.apply(&mut store, op).unwrap();
            }
            forget_frames(engine(&mut store)).unwrap();
            let before = device(&mut store).calls().0;
            if let Some(after) = fail {
                device(&mut store).fail_read(after, false);
            }
            let worked = store.work(1);
            let reads = device(&mut store).calls().0 - before;
            device(&mut store).mend();
            if fail.is_none() {
                assert_eq!(worked, Ok(false));
                return reads;
            }
            assert_eq!(worked, Err(Error::Media));
            if !store.info().offline {
                online += 1;
                model.check(&mut store);
                return reads;
            }
            offline += 1;
            let image = disk.image().clone();
            whole(&mut room, image, &[model.committed()]);
            reads
        };
        let reads = attempt(None);
        attempt(Some(reads - 1));
    }
    assert!(online > 10 && offline > 1, "{online}, {offline}");
}

/// Reads fail while a commit flags its objects, whose nodes the promotions
/// before it drove out of the frames.
#[test]
fn an_error_in_reading_flags_no_half_set() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    // 24 objects wait for their promotion, which is long. The set of 16 has
    // room for 8 fewer.
    let long: Vec<ObjectId> = (1..=24).map(|n| object(n, [1; 5])).collect();
    let set: Vec<ObjectId> = (100..116).map(|n| object(n, [1; 5])).collect();
    let attribute = |id, a: u32| Op::SetAttribute(id, 0x100 + a, vec![6; 500]);
    let filled = |id| (0..40).map(move |a| attribute(id, a));
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    for id in long.iter().chain(&set) {
        let values = filled(*id).take(if set.contains(id) { 14 } else { 40 });
        for op in [Op::Create(*id, 9, 0)].into_iter().chain(values) {
            model.apply(&mut store, &op).unwrap();
        }
    }
    for some in long.chunks(8).chain([&set[..]]) {
        let commit = Op::Commit(some.to_vec());
        model.apply(&mut store, &commit).unwrap();
    }
    model.apply(&mut store, &Op::Work(u64::MAX)).unwrap();
    store.checkpoint().unwrap();
    let image = disk.image().clone();

    let mut prepared = |fail: Option<u64>| {
        let mut disk = SimDisk::from_image(image.clone());
        let mut model = model.clone();
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        for id in &long {
            // A promotion then goes from one end of its object to the other.
            for a in [0, 20, 39] {
                model.apply(&mut store, &attribute(*id, a)).unwrap();
            }
        }
        for id in &set {
            model.apply(&mut store, &attribute(*id, 0)).unwrap();
        }
        for id in &long {
            let commit = Op::Commit(vec![*id]);
            model.apply(&mut store, &commit).unwrap();
        }
        assert_eq!(store.info().promoting, 24);
        forget_frames(engine(&mut store)).unwrap();
        let before = device(&mut store).calls().0;
        if let Some(after) = fail {
            device(&mut store).fail_read(after, false);
        }
        let done = store.commit(&set);
        let reads = device(&mut store).calls().0 - before;
        device(&mut store).mend();
        let offline = store.info().offline;
        assert!(done == Ok(()) || done == Err(Error::Media));
        assert_eq!(done.is_err(), fail.is_some());
        if done.is_err() && !offline {
            model.check(&mut store);
        }
        if offline {
            let image = device(&mut store).image().clone();
            let mut other = Room::new(BLOCKS, MIN_FRAMES);
            whole(&mut other, image, &[model.committed()]);
        }
        (reads, offline)
    };
    let (reads, _) = prepared(None);
    let offline = (reads.saturating_sub(24)..reads)
        .filter(|after| prepared(Some(*after)).1)
        .count();
    assert!(offline > 3, "{offline} of {reads} reads");
}

/// An object whose nodes can't be read doesn't keep the others waiting.
#[test]
fn an_error_in_one_promotion_lets_the_others_go_on() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let ids = [object(1, [1; 5]), object(2, [1; 5])];
    for id in ids {
        store.create(id, 9, 0).unwrap();
        store.set_attribute(id, 0x100, b"x").unwrap();
        store.commit(&[id]).unwrap();
    }
    let mut promoted = |fails: bool| {
        forget_frames(engine(&mut store)).unwrap();
        if fails {
            device(&mut store).fail_read(0, false);
        }
        let worked = store.work(1);
        assert_eq!(worked, if fails { Err(Error::Media) } else { Ok(true) });
        device(&mut store).mend();
        let records = check_volume(&mut store).records;
        ids.map(|id| {
            let key = Key::new(id, Part::Attribute(0x100), false);
            records.contains_key(&key)
        })
    };
    assert_eq!(promoted(true), [false, false]);
    assert_eq!(promoted(false), [false, true]);
    assert_eq!(promoted(true), [false, true]);
    assert_eq!(promoted(false), [true, true]);
}

/// Every read, write and flush of a mount with commits to finish and
/// changes to drop fails in turn. The mount ends, or did without a read
/// that it didn't need, and the next one has the same objects.
#[test]
fn an_error_in_a_mount_loses_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 12,
        pages: 12,
        commits: 12,
    };
    let mut calls = Workload::new(21, shape);
    let (disk, start) = started(&mut room, &mut calls, 200);
    let mut ops = unfinished(&Model::mounted(&start), 4).into_iter();
    let run = Run::new(disk, &mut room, &start, Setup::default(), |_| ops.next());
    let image = run.disk.crash(run.disk.events(), Loss::None);
    let committed = [run.commits.last().unwrap().objects.clone()];
    let mut mounted = SimDisk::from_image(image.clone());
    let (_, report) = mount(&mut mounted, room.memory()).unwrap();
    assert_eq!((report.finished, report.dropped), (4, 4));
    let (reads, writes, flushes) = mounted.calls();
    let mut failed = [0; 3];
    for (sort, count) in [(0, reads), (1, writes), (2, flushes)] {
        for after in 0..count {
            let mut disk = SimDisk::from_image(image.clone());
            match sort {
                0 => disk.fail_read(after, false),
                1 => disk.fail_write(after, false),
                _ => disk.fail_flush(after, false),
            }
            let result = mount(&mut disk, room.memory()).map(|_| ());
            if sort > 0 || result.is_err() {
                assert_eq!(result, Err(Error::Media));
                failed[sort] += 1;
            }
            let left = disk.crash(disk.events(), Loss::Random(after));
            whole(&mut room, left, &committed);
        }
    }
    assert!(
        failed[0] > 10 && failed[1] > 6 && failed[2] == 2,
        "{failed:?}"
    );
}

/// The state of a volume is only what the disk has: another mount of it,
/// in other memory, gives the same objects.
#[test]
fn memory_of_another_size_mounts_the_same_volume() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 12,
        pages: 12,
        commits: 9,
    };
    let mut calls = Workload::new(8, shape);
    let (disk, start) = started(&mut room, &mut calls, 200);
    let mut large = Room::new(8 * BLOCKS, 500);
    let image = disk.image().clone();
    let mut disk = SimDisk::from_image(image);
    let (mut store, _): (Store<'_, _, _>, _) = mount(&mut disk, large.memory()).unwrap();
    Model::mounted(&start).check(&mut store);
}

/// What a call makes the disk do.
fn cost<T>(
    store: &mut Store<'_, &mut SimDisk, Seeded>,
    call: impl FnOnce(&mut Store<'_, &mut SimDisk, Seeded>) -> T,
) -> (u64, T) {
    let total = |store: &mut Store<'_, &mut SimDisk, Seeded>| {
        let (reads, writes, flushes) = device(store).calls();
        reads + writes + flushes
    };
    let before = total(store);
    let result = call(store);
    (total(store) - before, result)
}

/// The storage server's thread is a pager too, so no call may take long
/// when a fault waits. A large commit is promoted, and a long shrink and a
/// revert are made, in pieces that each take only so many calls of the
/// disk. A page can be read between any two, and the page write that
/// follows is short. The tree has more nodes than there are frames.
#[test]
fn long_changes_can_be_made_in_short_pieces() {
    const LARGE: u64 = 4 * BLOCKS;
    const PAGES: u64 = 2000;
    const PIECE: u64 = 4;
    // A cache full of changes, written once, and what the piece reads.
    const MOST: u64 = MIN_FRAMES as u64;
    let mut room = Room::new(LARGE, MIN_FRAMES);
    let mut disk = SimDisk::new(LARGE);
    format(&mut disk, room.work(), common::UUID).unwrap();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let mut model = Model::default();
    let id = object(1, [1; 5]);
    let create = Op::Create(id, 9, PAGES * PAGE);
    model.apply(&mut store, &create).unwrap();
    let write_all = |store: &mut Store<'_, &mut SimDisk, Seeded>, model: &mut Model, tag| {
        for n in 0..PAGES {
            let op = Op::Write(id, n, tag + n);
            model.apply(store, &op).unwrap();
        }
    };
    let write = Op::Write(id, 3, 1);

    // All at once, as a change does it if nobody did before.
    write_all(&mut store, &mut model, 10_000);
    model.apply(&mut store, &Op::Commit(vec![id])).unwrap();
    let (whole, _) = cost(&mut store, |s| model.apply(s, &write).unwrap());

    write_all(&mut store, &mut model, 20_000);
    model.apply(&mut store, &Op::Commit(vec![id])).unwrap();
    let (mut most, mut pieces) = (0, 0);
    let mut block = Box::new(Block::ZERO);
    assert_eq!(store.work_on(id, 0), Ok(true));
    loop {
        let (calls, left) = cost(&mut store, |s| s.work_on(id, PIECE));
        most = most.max(calls);
        pieces += 1;
        store.read_page(id, pieces % PAGES, &mut block).unwrap();
        if !left.unwrap() {
            break;
        }
    }
    assert_eq!(pieces, PAGES / PIECE + 1);
    assert_eq!(store.info().promoting, 0);
    assert_eq!(store.work_on(id, PIECE), Ok(false));
    assert_eq!(store.work_on(object(2, [2; 5]), PIECE), Ok(false));
    let (calls, _) = cost(&mut store, |s| model.apply(s, &write).unwrap());
    most = most.max(calls);
    model.check(&mut store);

    // A shrink of pages that nobody committed, and then a revert.
    write_all(&mut store, &mut model, 30_000);
    for left in (0..PAGES / PIECE).rev() {
        let op = Op::Resize(id, left * PIECE * PAGE);
        let (calls, _) = cost(&mut store, |s| model.apply(s, &op).unwrap());
        most = most.max(calls);
    }
    let revert = Op::Revert(id);
    let (calls, _) = cost(&mut store, |s| model.apply(s, &revert).unwrap());
    most = most.max(calls);
    model.check(&mut store);

    // A revert of as many, and of attributes. Nothing else has any to drop.
    assert_eq!(store.revert_some(id, PIECE), Ok(false));
    assert_eq!(store.revert_some(object(2, [2; 5]), PIECE), Ok(false));
    write_all(&mut store, &mut model, 40_000);
    let attribute = Op::SetAttribute(id, 0x100, vec![7; 3]);
    model.apply(&mut store, &attribute).unwrap();
    model.apply(&mut store, &Op::Delete(id)).unwrap();
    assert_eq!(store.revert_some(id, 0), Ok(false));
    let mut pieces = 0;
    loop {
        let (calls, some) = cost(&mut store, |s| s.revert_some(id, PIECE));
        most = most.max(calls);
        if !some.unwrap() {
            break;
        }
        pieces += 1;
    }
    assert_eq!(pieces, PAGES / PIECE + 1);
    let (calls, _) = cost(&mut store, |s| model.apply(s, &revert).unwrap());
    most = most.max(calls);
    model.check(&mut store);
    assert!(
        most <= MOST && whole > 3 * MOST,
        "{most} calls, {whole} in one"
    );
}
