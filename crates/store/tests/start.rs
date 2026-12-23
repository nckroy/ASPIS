// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first start of a node and the starts after it, as the storage server
//! makes them: format, mount with the same numbers, exchange the seed, end,
//! and start again. Every number that a block was sealed with is recorded
//! twice: where it is given, and on the disk.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_store::{
    BLOCK_SIZE, Block, Error, KEY_LEN, LOCK_LEN, Numbers,
    format::Volume,
    memory::MIN_FRAMES,
    mount::{Probe, format, mount, probe, records},
    testing::{
        KEY, LOCK, Room, Seeded, SimDisk,
        ledger::{self, Entry},
        scan::{self, Kind},
    },
};

const BLOCKS: u64 = 2048;
const VOLUME: Volume = Volume {
    uuid: common::UUID,
    blocks: BLOCKS,
};

/// Checks that the ledger and the disk have the same numbers in the same
/// order, and that none is there twice. Gives how many blocks of each kind
/// were written.
fn agree(sealed: &[Entry], disk: &SimDisk) -> BTreeMap<Kind, u64> {
    let written = scan::writes(disk, &KEY, &VOLUME);
    let mut kinds = BTreeMap::new();
    for (i, (kind, entry)) in written.iter().enumerate() {
        assert_eq!(sealed.get(i), Some(entry), "write {i}, {kind:?}");
        *kinds.entry(*kind).or_insert(0) += 1;
    }
    assert_eq!(sealed.len(), written.len());
    let numbers: BTreeSet<_> = sealed.iter().map(|e| e.number).collect();
    assert_eq!(numbers.len(), sealed.len(), "a number was given twice");
    kinds
}

/// How many blocks each prefix sealed, in the order of the first. Each
/// prefix counts from 0 without a gap.
fn prefixes(sealed: &[Entry]) -> Vec<u32> {
    let mut found: Vec<([u8; 12], u32)> = Vec::new();
    for entry in sealed {
        let (prefix, count) = entry.number.split_at(12);
        let count = u32::from_be_bytes(count.try_into().unwrap());
        match found.last_mut() {
            Some((last, next)) if last == prefix => {
                assert_eq!(count, *next);
                *next += 1;
            }
            _ => {
                assert_eq!(count, 0);
                found.push((prefix.try_into().unwrap(), 1));
            }
        }
    }
    found.into_iter().map(|p| p.1).collect()
}

#[test]
fn the_first_start_and_the_ones_after_it() {
    ledger::record();
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    assert_eq!(probe(&mut disk, room.work()), Ok(Probe::Empty));

    // The first start: what formats the disk mounts it.
    let mut numbers = Numbers::new(Seeded::new(1)).unwrap();
    let work = room.work();
    format(&mut disk, work, common::UUID, &KEY, &LOCK, &mut numbers).unwrap();
    let (mut store, report) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
    assert_eq!((report.generation, report.passed_over), (2, None));
    assert_eq!(store.seed(), None);
    store.replace_seed(&[1; 64]).unwrap();

    // The storage server starts again, with the witness that it left.
    let numbers = Numbers::new(Seeded::new(2)).unwrap();
    let (mut store, report) = mount(&mut disk, room.memory_again(), &KEY, numbers).unwrap();
    assert_eq!((report.fell_back, report.passed_over), (None, None));
    assert_eq!(store.seed(), Some(&[1; 64]));
    store.replace_seed(&[2; 64]).unwrap();

    // The computer starts again, without one.
    let numbers = Numbers::new(Seeded::new(3)).unwrap();
    let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
    assert_eq!(store.seed(), Some(&[2; 64]));
    store.replace_seed(&[3; 64]).unwrap();

    let sealed = ledger::take();
    let kinds = agree(&sealed, &disk);
    // Format's leaf and two records. Each mount clears its log's head, and
    // makes one record. Each seed is in two.
    let want = [(Kind::Root, 2 + 3 * 3), (Kind::Node, 1), (Kind::Wiped, 3)];
    assert_eq!(kinds, BTreeMap::from(want));
    // The first mount goes on where format stopped.
    assert_eq!(prefixes(&sealed), [3 + 4, 4, 4]);
    // Nothing on the disk is in the open.
    let kinds = scan::image(disk.image(), &KEY, &VOLUME);
    assert_eq!(kinds.get(&Kind::Unknown), None, "{kinds:?}");
}

/// The same with objects, so that there is a block of every kind.
#[test]
fn starts_with_objects() {
    ledger::record();
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    let mut numbers = Numbers::new(Seeded::new(1)).unwrap();
    let work = room.work();
    format(&mut disk, work, common::UUID, &KEY, &LOCK, &mut numbers).unwrap();
    let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
    store.add_authority(&common::AUTHORITY).unwrap();
    let mut page = Box::new(Block::ZERO);
    for n in 0..40_u64 {
        let id = common::object(0x10000 + n, [n as u8; 5]);
        store.create(id, 9, 2 * BLOCK_SIZE as u64).unwrap();
        page.0.fill(n as u8);
        store.write_page(id, n % 2, &page).unwrap();
        store.commit(&[id]).unwrap();
        store.reserve_block(&common::AUTHORITY, 10).unwrap();
    }
    for start in 2..5 {
        let numbers = Numbers::new(Seeded::new(start)).unwrap();
        let memory = if start == 3 {
            room.memory()
        } else {
            room.memory_again()
        };
        let (mut store, report) = mount(&mut disk, memory, &KEY, numbers).unwrap();
        assert_eq!((report.fell_back, report.cut), (None, None));
        for n in 0..40_u64 {
            let id = common::object(0x10000 + n, [n as u8; 5]);
            store.read_page(id, n % 2, &mut page).unwrap();
            assert!(page.0.iter().all(|&o| o == n as u8));
            store.write_page(id, n % 2, &page).unwrap();
            store.commit(&[id]).unwrap();
        }
    }
    let sealed = ledger::take();
    let kinds = agree(&sealed, &disk);
    for kind in [Kind::Root, Kind::Node, Kind::Log, Kind::Wiped, Kind::Page] {
        assert!(kinds.contains_key(&kind), "no {kind:?} in {kinds:?}");
    }
    assert_eq!(kinds.get(&Kind::Unknown), None, "{kinds:?}");
    assert_eq!(prefixes(&sealed).len(), 4);
}

/// A key that isn't the volume's opens nothing, and nothing is written.
#[test]
fn another_key() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    let mut numbers = Numbers::new(Seeded::new(1)).unwrap();
    let work = room.work();
    format(&mut disk, work, common::UUID, &KEY, &LOCK, &mut numbers).unwrap();
    let writes = disk.calls().1;
    let other = [7; 32];
    let mounted = mount(&mut disk, room.memory(), &other, numbers).map(|_| ());
    assert_eq!(mounted, Err(Error::WrongKey));
    assert_eq!(disk.calls().1, writes);
    assert_eq!(probe(&mut disk, room.work()), Ok(Probe::Formatted));
}

/// A key or a lock of zeros is a mistake of the caller. With such a key
/// anybody could read the volume, and with such a lock nobody could open it
/// again. Nothing is written, and a mount doesn't even read.
#[test]
fn a_key_or_a_lock_of_zeros() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    let mut numbers = Numbers::new(Seeded::new(1)).unwrap();
    let (no_key, no_lock) = ([0; KEY_LEN], [0; LOCK_LEN]);
    for (key, lock) in [(&no_key, &LOCK), (&KEY, &no_lock)] {
        let work = room.work();
        let formatted = format(&mut disk, work, common::UUID, key, lock, &mut numbers);
        assert_eq!(formatted, Err(Error::Invalid));
        assert_eq!((disk.calls().1, disk.calls().2), (0, 0));
        assert_eq!(probe(&mut disk, room.work()), Ok(Probe::Empty));
    }
    let work = room.work();
    format(&mut disk, work, common::UUID, &KEY, &LOCK, &mut numbers).unwrap();
    let calls = disk.calls();
    let mounted = mount(&mut disk, room.memory(), &no_key, numbers).map(|_| ());
    assert_eq!(mounted, Err(Error::Invalid));
    assert_eq!(disk.calls(), calls);
    // One octet that isn't zero makes a key, if a wrong one.
    let mut other = no_key;
    other[KEY_LEN - 1] = 1;
    let numbers = Numbers::new(Seeded::new(2)).unwrap();
    let mounted = mount(&mut disk, room.memory(), &other, numbers).map(|_| ());
    assert_eq!(mounted, Err(Error::WrongKey));
}

/// What both root records say to whoever has no key, as the boot stub reads
/// it before it opens the lock. Nothing is written, and nothing is taken
/// from a record that is damaged.
#[test]
fn what_the_disk_says_without_a_key() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut small = SimDisk::new(aspis_store::format::MIN_BLOCKS - 1);
    assert_eq!(records(&mut small, room.work()), Err(Error::Invalid));
    let mut disk = SimDisk::new(BLOCKS);
    assert_eq!(records(&mut disk, room.work()), Ok([None, None]));
    aspis_store::testing::format(&mut disk, room.work(), common::UUID).unwrap();

    let other: [u8; LOCK_LEN] = std::array::from_fn(|i| i as u8);
    let (mut store, _) = mount(
        &mut disk,
        room.memory(),
        &KEY,
        Numbers::new(Seeded::new(1)).unwrap(),
    )
    .unwrap();
    assert_eq!(store.lock(), LOCK);
    store.set_genesis(b"a slot", Some(&other)).unwrap();
    assert_eq!(store.lock(), other);
    // One write of the next change, so that the records have two locks.
    let generation = store.info().generation;
    aspis_store::testing::objects::device(&mut store).fail_flush(2, true);
    assert_eq!(store.set_genesis(b"", Some(&LOCK)), Err(Error::Media));

    let image = disk.image().clone();
    let show = |room: &mut Room, image: &aspis_store::testing::Image| {
        let mut disk = SimDisk::from_image(image.clone());
        let shown = records(&mut disk, room.work());
        assert_eq!((disk.calls().1, disk.calls().2), (0, 0));
        shown
    };
    let [newer, older] = show(&mut room, &image).unwrap().map(Option::unwrap);
    assert_eq!((newer.generation, newer.lock), (generation + 1, LOCK));
    assert_eq!((older.generation, older.lock), (generation, other));
    for shown in [newer, older] {
        assert_eq!(shown.uuid, common::UUID);
        assert!(shown.is_of(&KEY));
        for octet in 0..KEY_LEN {
            let mut wrong = KEY;
            wrong[octet] ^= 1;
            assert!(!shown.is_of(&wrong));
        }
    }

    // One is damaged, then both, then one can't be read, and one is newer
    // than this code.
    let slot = |generation: u64| aspis_store::format::root::slot_of(generation);
    let start = |shown: &aspis_store::mount::Shown| {
        aspis_store::format::root::SLOTS[slot(shown.generation)]
    };
    let mut damaged = image.clone();
    damaged.flip(start(&newer), 200, 1);
    assert_eq!(show(&mut room, &damaged), Ok([Some(older), None]));
    damaged.flip(start(&older), 200, 1);
    assert_eq!(show(&mut room, &damaged), Ok([None, None]));
    let mut unread = SimDisk::from_image(image.clone());
    unread.break_block(start(&older));
    assert_eq!(records(&mut unread, room.work()), Err(Error::Media));
    let mut later = image.clone();
    aspis_store::testing::plant::forge(&mut later, slot(older.generation), |o| o[23] = 1);
    assert_eq!(show(&mut room, &later), Err(Error::Unsupported));
}
