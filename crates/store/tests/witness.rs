// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which state of a volume a mount takes (ADR 0077, rule 10). An older one
//! is as well sealed as the newest, so nothing on the disk tells them apart.
//!
//! - After a restart of the storage server alone, the witness says which
//!   state there was. That one or a later one is mounted, and no other.
//! - After a start of the computer there is no witness. Then the end of the
//!   volume's history can be cut off, but never more than back to the
//!   checkpoint before the last, and nothing at all after a quiet time.

mod common;

use aspis_object_id::{ObjectId, Uuid};
use aspis_store::{
    BLOCK_SIZE, Error, Store,
    format::{
        DATA_START,
        root::{ROOT_BLOCKS, SLOTS},
    },
    memory::{MIN_FRAMES, WITNESS_LEN},
    testing::{
        Committed, Forced, Image, Loss, Model, Op, Rng, Room, Seeded, Shape, SimDisk, Workload,
        mount,
        objects::{device, limit_log},
        plant,
        rig::mount_forced,
        runs,
    },
};
use common::history::{BLOCKS, Run, Setup, check, check_marks, empty, started};

const SHAPE: Shape = Shape {
    objects: 6,
    pages: 4,
    commits: 4,
};

/// The slot of the newer root record that opens.
fn newer(image: &Image) -> usize {
    let of = |slot: &usize| {
        let root = plant::read(image, *slot);
        root.check_opened(*slot)
            .map_or(0, |()| root.fields().generation)
    };
    [0, 1].into_iter().max_by_key(of).unwrap()
}

/// The last event that wrote a root record or a block of the newest log.
fn last_step(disk: &SimDisk) -> usize {
    let log = plant::log(disk.image(), newer(disk.image()));
    let is_step = |event: &usize| {
        let written = disk.written_by(*event);
        written.is_some_and(|b| b < DATA_START || log.iter().any(|at| at.address == b))
    };
    (0..disk.events()).rev().find(is_step).unwrap()
}

/// Mounts an image as the store that starts again does, and gives what the
/// mount said, and whether it wrote anything.
fn again(room: &mut Room, image: Image) -> (Result<(), Error>, bool) {
    let mut disk = SimDisk::from_image(image);
    let mounted = mount(&mut disk, room.memory_again()).map(|_| ());
    (mounted, disk.calls().1 > 0 || disk.calls().2 > 0)
}

/// The disk goes back between two runs of the store: to each flush before
/// in turn, or it lost only one of the newest writes. Each is refused, and
/// nothing is written. The newest state is taken, and so is each older one
/// after a start of the computer.
#[test]
fn a_disk_that_went_back_is_refused() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (mut older, mut lost) = (0, [0; 2]);
    for seed in 0..runs(6) {
        let mut calls = Workload::new(seed, SHAPE);
        let (mut disk, start) = started(&mut room, &mut calls, 30);
        let mut calls = calls.with_sequences(7);
        disk.settle();
        let mut model = Model::mounted(&start);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        for _ in 0..40 + seed {
            let op = calls.next(&model);
            let _ = model.apply(&mut store, &op);
        }
        let witness = *room.witness();
        let last = last_step(&disk);
        let flushes = (0..disk.events()).filter(|&e| disk.is_flush(e));
        let points: Vec<usize> = flushes.collect();
        for &event in &points {
            *room.witness() = witness;
            let image = disk.crash(event + 1, Loss::All);
            let (mounted, wrote) = again(&mut room, image.clone());
            if event > last {
                assert_eq!(mounted, Ok(()));
                continue;
            }
            assert_eq!(
                (mounted, wrote),
                (Err(Error::Older), false),
                "event {event}"
            );
            assert!(*room.witness() == witness);
            older += 1;
            if older % 5 == 0 {
                let mut disk = SimDisk::from_image(image);
                mount(&mut disk, room.memory()).unwrap();
            }
        }
        // One of the last record's blocks, or of its log's, went missing.
        let newest = disk.image();
        let slot = newer(newest);
        let log = plant::log(newest, slot);
        let record = SLOTS[slot]..SLOTS[slot] + ROOT_BLOCKS;
        for block in record.clone().chain(log.iter().map(|at| at.address)) {
            let event = (0..disk.events()).rev();
            let event = event.clone().find(|e| disk.written_by(*e) == Some(block));
            let image = disk.without(disk.events(), &[event.unwrap()]);
            // A record's block that says the same as the one before it.
            if image.block(block) == newest.block(block) {
                continue;
            }
            *room.witness() = witness;
            let (mounted, wrote) = again(&mut room, image);
            assert_eq!((mounted, wrote), (Err(Error::Older), false));
            lost[usize::from(!record.contains(&block))] += 1;
        }
        // After all that the disk itself is taken.
        *room.witness() = witness;
        let (mut store, report) = mount(&mut disk, room.memory_again()).unwrap();
        check(&mut store, &report, &[model.committed()]);
    }
    assert!(
        older > 60 && lost[0] > 10 && lost[1] > 10,
        "{older}, {lost:?}"
    );
}

/// A witness of another volume, or one that is none, lets nothing in, and
/// nothing is written.
#[test]
fn a_witness_of_something_else() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let mut other = empty(&mut room);
    mount(&mut other, room.memory()).unwrap();
    let (mounted, wrote) = again(&mut room, disk.image().clone());
    assert_eq!((mounted, wrote), (Err(Error::Older), false));
    for octets in [[0xff; WITNESS_LEN], [4; WITNESS_LEN]] {
        *room.witness() = octets;
        let (mounted, wrote) = again(&mut room, disk.image().clone());
        assert_eq!((mounted, wrote), (Err(Error::Invalid), false));
    }
    mount(&mut disk, room.memory()).unwrap();
}

/// The newest state is there, but the root node of its tree is damaged. A
/// mount with the witness says so, and never goes back to the older record,
/// whose tree is whole. After a start of the computer it does.
#[test]
fn a_damaged_tree_is_no_reason_to_go_back() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let mut model = Model::default();
    for n in 1..=2 {
        let id = common::object(n, [1; 5]);
        for op in [
            Op::Create(id, 9, BLOCK_SIZE as u64),
            Op::Write(id, 0, n),
            Op::Commit(vec![id]),
        ] {
            model.apply(&mut store, &op).unwrap();
        }
        while store.work(99).unwrap() {}
        store.checkpoint().unwrap();
    }
    let generation = store.info().generation;
    let witness = *room.witness();
    let image = disk.image();
    let slot = newer(image);
    let tree = |slot: usize| plant::read(image, slot).fields().tree.address;
    assert_ne!(tree(slot), tree(1 - slot));
    let node = tree(slot);

    let (mut zeros, mut flipped) = (image.clone(), image.clone());
    zeros.set_block(node, &[0; BLOCK_SIZE]);
    flipped.flip(node, 1000, 1);
    for damaged in [zeros, flipped] {
        *room.witness() = witness;
        let (mounted, wrote) = again(&mut room, damaged.clone());
        assert_eq!((mounted, wrote), (Err(Error::Corrupt), false));
        assert!(*room.witness() == witness);
        let mut disk = SimDisk::from_image(damaged);
        let (_, report) = mount(&mut disk, room.memory()).unwrap();
        assert_eq!(report.fell_back, Some(Error::Checksum));
        assert_eq!(report.generation, generation - 1);
    }

    // A block that can't be read says nothing about the tree.
    *room.witness() = witness;
    let mut unread = SimDisk::from_image(image.clone());
    unread.break_block(node);
    let mounted = mount(&mut unread, room.memory_again()).map(|_| ());
    assert_eq!(mounted, Err(Error::Media));
    assert_eq!((unread.calls().1, unread.calls().2), (0, 0));
    assert!(*room.witness() == witness);
}

/// What a run of the store left that an error of the disk ended: the disk,
/// with every write that no flush covered lost, kept or torn, and what may
/// be committed there.
fn restarts(room: &mut Room, disk: &SimDisk, allowed: &[Committed], seed: u64) -> [Committed; 4] {
    let witness = *room.witness();
    let losses = [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(seed)];
    losses.map(|loss| {
        *room.witness() = witness;
        let mut disk = SimDisk::from_image(disk.crash(disk.events(), loss));
        let mounted = mount(&mut disk, room.memory_again());
        let (mut store, report) = mounted.unwrap_or_else(|e| panic!("{loss:?}: {e}"));
        check(&mut store, &report, allowed)
    })
}

/// Every write and every flush of a run fails in turn, for good: of a log
/// block, of a root record, and of what a mount writes. The witness is as
/// it was at that moment. The store that starts again takes what is there,
/// and no commit that returned is gone.
#[test]
fn a_store_that_ends_at_any_write_starts_again() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut calls = Workload::new(3, SHAPE);
    let (disk, start) = started(&mut room, &mut calls, 40);
    let image = disk.image().clone();
    let mut ends = [0; 2];
    let mut under_way = 0;
    for flushes in [false, true] {
        for after in 0..1000 {
            let mut calls = calls.clone().with_sequences(8);
            let mut disk = SimDisk::from_image(image.clone());
            match flushes {
                false => disk.fail_write(after, true),
                true => disk.fail_flush(after, true),
            }
            let mut allowed = vec![start.clone()];
            let mut failed = true;
            if let Ok((mut store, _)) = mount(&mut disk, room.memory()) {
                limit_log(&mut store, 6, 2);
                let mut model = Model::mounted(&start);
                failed = false;
                for _ in 0..60 {
                    let op = calls.next(&model);
                    let result = model.apply(&mut store, &op);
                    allowed = vec![model.committed()];
                    if result == Err(Error::Media) {
                        failed = true;
                        // It may be durable, although nobody was told.
                        allowed.push(model.expect(&op, BLOCKS).0.committed());
                        break;
                    }
                }
            }
            let took = restarts(&mut room, &disk, &allowed, after);
            under_way += usize::from(allowed.len() > 1 && took.contains(&allowed[1]));
            ends[usize::from(flushes)] += 1;
            if !failed {
                break;
            }
        }
    }
    assert!(ends[0] > 60 && ends[1] > 20 && ends[0] < 1000, "{ends:?}");
    assert!(under_way > 5, "{under_way}");
}

/// The store ends between a root record's write and its flush. The witness
/// has that record as begun. If the disk has it, it is taken, with what it
/// alone has, and if not, the one before it.
#[test]
fn a_root_record_that_was_begun() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.set_genesis(b"old", None).unwrap();
    let generation = store.info().generation;
    // The flush before the record is the first.
    device(&mut store).fail_flush(1, true);
    assert_eq!(store.set_genesis(b"new", None), Err(Error::Media));
    let witness = *room.witness();
    for (loss, taken, genesis) in [
        (Loss::None, generation + 1, &b"new"[..]),
        (Loss::All, generation, b"old"),
        (Loss::AllButLast, generation, b"old"),
    ] {
        *room.witness() = witness;
        let mut disk = SimDisk::from_image(disk.crash(disk.events(), loss));
        let (store, report) = mount(&mut disk, room.memory_again()).unwrap();
        assert_eq!((report.generation, store.genesis()), (taken, genesis));
    }
}

/// The same within a recovery that makes checkpoints while it replays a
/// log, so that a root record keeps the log and says how much of it is
/// replayed. The witness says that the log is durable to its end.
#[test]
fn a_store_that_ends_within_a_recovery_starts_again() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut calls = Workload::new(9, SHAPE);
    let (mut disk, start) = started(&mut room, &mut calls, 40);
    let mut calls = calls.with_sequences(8);
    let mut model = Model::mounted(&start);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let generation = store.info().generation;
    for _ in 0..70 {
        let op = match calls.next(&model) {
            Op::Checkpoint | Op::AddAuthority(_) => continue,
            op => op,
        };
        let _ = model.apply(&mut store, &op);
    }
    assert_eq!(store.info().generation, generation, "all in one log");
    let allowed = [model.committed()];
    let image = disk.image().clone();
    let witness = *room.witness();

    let forced = Forced::OneIn(2, Rng::new(2));
    let mut whole = SimDisk::from_image(image.clone());
    let mounted = mount_forced(&mut whole, room.memory_again(), forced.clone());
    let (_, report) = mounted.unwrap();
    assert!(report.replayed > 5, "{report:?}");
    let (_, writes, flushes) = whole.calls();
    let (mut kept, mut ends) = (0, 0);
    for (count, is_flush) in [(writes, false), (flushes, true)] {
        for after in 0..count {
            let mut disk = SimDisk::from_image(image.clone());
            match is_flush {
                false => disk.fail_write(after, true),
                true => disk.fail_flush(after, true),
            }
            *room.witness() = witness;
            let ended = mount_forced(&mut disk, room.memory_again(), forced.clone());
            assert_eq!(ended.map(|_| ()), Err(Error::Media));
            ends += 1;
            let left = *room.witness();
            restarts(&mut room, &disk, &allowed, after);
            // A record that says its log is partly replayed. If the log's
            // last block goes missing now, the store notices.
            let root = plant::read(disk.image(), newer(disk.image()));
            if root.log().index > 0 {
                kept += 1;
                let mut cut = disk.image().clone();
                let log = plant::log(&cut, newer(&cut));
                cut.set_block(log.last().unwrap().address, &[0; BLOCK_SIZE]);
                *room.witness() = left;
                let (mounted, wrote) = again(&mut room, cut);
                assert_eq!((mounted, wrote), (Err(Error::Older), false));
            }
        }
    }
    assert!(ends > 40 && kept > 10, "{ends}, {kept}");
}

/// The witness as octets: the state, and then the place that counts.
fn witnessed(witness: &[u8; WITNESS_LEN]) -> (u8, &[u8]) {
    let at = match witness[0] & 3 {
        1 => 8,
        2 => 96,
        state => panic!("no place counts: {state}"),
    };
    (witness[0], &witness[at..at + 88])
}

/// Two recoveries of one image, each up to a root record that keeps the
/// log. The two records have one generation and one place in one log, and
/// differ in what they were sealed with. So only the record's checksum tells
/// them apart, and the disk of the one is refused with the witness of the
/// other.
#[test]
fn two_recoveries_of_one_disk_are_two_states() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let generation = store.info().generation;
    let mut model = Model::default();
    for n in 1..=4 {
        let id = common::object(n, [1; 5]);
        for op in [
            Op::Create(id, 9, BLOCK_SIZE as u64),
            Op::Write(id, 0, n),
            Op::Commit(vec![id]),
        ] {
            model.apply(&mut store, &op).unwrap();
        }
    }
    assert_eq!(store.info().generation, generation, "all in one log");
    let image = disk.image().clone();
    let witness = *room.witness();

    // The disk goes at the same write in both.
    let ended = |room: &mut Room, after| {
        let mut disk = SimDisk::from_image(image.clone());
        disk.fail_write(after, true);
        *room.witness() = witness;
        let _ = mount_forced(&mut disk, room.memory_again(), Forced::Always);
        (disk.image().clone(), *room.witness())
    };
    let (mut pairs, mut kept) = (0, 0);
    for after in 0..40 {
        let [first, second] = [ended(&mut room, after), ended(&mut room, after)];
        let root = plant::read(&first.0, newer(&first.0));
        let [a, b] = [&first, &second].map(|(_, witness)| witnessed(witness));
        // That record is flushed and counts, and it says how much of the log
        // is replayed.
        let counts = a.1[..8] == root.fields().generation.to_be_bytes();
        if root.log().index == 0 || a.0 > 2 || !counts {
            continue;
        }
        kept += 1;
        assert_eq!(a.0, b.0);
        assert_eq!(a.1[..8], b.1[..8], "the generation");
        assert_eq!(a.1[40..], b.1[40..], "the place in the log");
        assert_ne!(a.1[8..40], b.1[8..40], "the checksum");
        for (own, other) in [(&first, &second), (&second, &first)] {
            *room.witness() = own.1;
            let (mounted, wrote) = again(&mut room, other.0.clone());
            assert_eq!((mounted, wrote), (Err(Error::Older), false), "{after}");
            assert!(*room.witness() == own.1);
            let (mounted, _) = again(&mut room, own.0.clone());
            assert_eq!(mounted, Ok(()));
            pairs += 1;
        }
        if kept == 3 {
            break;
        }
    }
    assert!(kept == 3 && pairs == 6, "{kept}, {pairs}");
}

// ---- Without a witness -------------------------------------------------

/// Which part of the end is cut off.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cut {
    /// The head of the newest log is zeros.
    Log,
    /// The newer root record is damaged.
    Record,
    /// Both, and the head of the older record's log too.
    Both,
}

/// Cuts the end off, or gives `None` if only one root record is whole, and
/// it would be gone.
fn cut_off(image: &Image, cut: Cut) -> Option<Image> {
    let slot = newer(image);
    let mut out = image.clone();
    let whole = |slot: usize| plant::read(image, slot).check_opened(slot).is_ok();
    for slot in [slot, 1 - slot] {
        if cut == Cut::Both || (cut == Cut::Log && slot == newer(image)) {
            let head = plant::read(image, slot).log().address;
            if whole(slot) {
                out.set_block(head, &[0; BLOCK_SIZE]);
            }
        }
    }
    if cut != Cut::Log {
        out.flip(SLOTS[slot] + 1, 77, 4);
    }
    (cut == Cut::Log || whole(1 - slot)).then_some(out)
}

/// A power cut at any time, and then somebody who has the disk cuts off its
/// end. The mount doesn't notice, which is what the store promises less of
/// than of anything else. What is missing is never older than the
/// checkpoint before the last.
#[test]
fn the_end_can_be_cut_off_and_no_more() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (mut missing, mut whole, mut alone) = ([0; 3], 0, 0);
    for seed in 0..runs(12) {
        let mut calls = Workload::new(seed, SHAPE);
        let (disk, start) = started(&mut room, &mut calls, 30);
        let mut left = 70;
        let setup = Setup {
            limits: (5, 2),
            ..Setup::default()
        };
        let run = Run::new(disk, &mut room, &start, setup, |model| {
            left -= 1;
            (left > 0).then(|| calls.next(model))
        });
        let mut rng = Rng::new(seed);
        for _ in 0..12 {
            let point = rng.below(run.disk.events() as u64 + 1) as usize;
            // Two checkpoints of this run at least, since what was before
            // them isn't known here.
            let made = run.checkpoints.iter().filter(|c| c.1 <= point);
            let Some((_, before)) = made.rev().nth(1).copied() else {
                continue;
            };
            let image = run.disk.crash(point, Loss::Random(rng.draw()));
            // A commit in the log may have made room with a checkpoint first,
            // which it isn't in.
            let since = run
                .commits
                .iter()
                .rposition(|c| c.returned < before || (c.returned == before && !c.logged));
            let newest = run.allowed(point);
            let mut allowed: Vec<Committed> = run.commits[since.unwrap()..]
                .iter()
                .filter(|c| c.returned <= point)
                .map(|c| c.objects.clone())
                .collect();
            allowed.extend(newest.iter().cloned());
            for (n, cut) in [Cut::Log, Cut::Record, Cut::Both].into_iter().enumerate() {
                let Some(image) = cut_off(&image, cut) else {
                    alone += 1;
                    continue;
                };
                let mut disk = SimDisk::from_image(image);
                let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
                let took = check(&mut store, &report, &allowed);
                match newest.contains(&took) {
                    true => whole += 1,
                    false => missing[n] += 1,
                }
            }
        }
    }
    assert!(missing.iter().all(|n| *n > 5), "{missing:?}");
    assert!(whole > 20 && alone < whole, "{whole}, {alone}");
}

/// After a quiet time, in which the server makes the second checkpoint that
/// the store asks for, and after an orderly end, nothing can be cut off:
/// not a commit, and not what the node's own records say.
#[test]
fn nothing_is_missing_after_a_quiet_time() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let authority = Uuid::from_octets([1; 16]);
    for seed in 0..runs(8) {
        let mut calls = Workload::new(seed, SHAPE);
        let (mut disk, start) = started(&mut room, &mut calls, 30);
        let mut model = Model::mounted(&start);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        model
            .apply(&mut store, &Op::AddAuthority(authority))
            .unwrap();
        for _ in 0..30 {
            let op = calls.next(&model);
            let _ = model.apply(&mut store, &op);
        }
        let all: Vec<ObjectId> = model.objects.keys().copied().collect();
        model.apply(&mut store, &Op::Commit(all)).unwrap();
        model.apply(&mut store, &Op::Reserve(authority, 7)).unwrap();
        store.checkpoint().unwrap();
        assert!(store.wants_second());
        store.checkpoint().unwrap();
        assert!(!store.wants_second());
        let disk_now = device(&mut store);
        assert!(disk_now.is_flush(disk_now.events() - 1));
        for cut in [Cut::Log, Cut::Record, Cut::Both] {
            let image = cut_off(disk.image(), cut).unwrap();
            let mut disk = SimDisk::from_image(image);
            let mounted: Result<(Store<'_, _, Seeded>, _), _> = mount(&mut disk, room.memory());
            let (mut store, report) = mounted.unwrap();
            check(&mut store, &report, &[model.committed()]);
            check_marks(&store, &model.issued);
        }
    }
}
