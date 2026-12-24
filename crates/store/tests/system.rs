// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's own records (ADR 0077, rule 4): the counter table, the
//! persisted seed and the genesis record.

mod common;

use std::collections::BTreeMap;

use aspis_object_id::Uuid;
use aspis_store::{
    BLOCK_SIZE, Error, LOCK_LEN, MAX_SEQUENCE_BLOCK, Store,
    format::root::{MAX_COUNTERS, MAX_GENESIS, ROOT_BLOCKS, SEED_LEN, SLOTS},
    memory::MIN_FRAMES,
    testing::{
        Image, Loss, Room, Seeded, SimDisk, mount,
        objects::{device, marks},
        plant,
    },
};
use common::{
    AUTHORITY, UUID,
    history::{BLOCKS, empty},
};

/// What a mount adds to every mark.
const RAISE: u64 = 1 << 24;
const FIRST: u64 = 1 << 16;

fn authority(n: u8) -> Uuid {
    Uuid::from_octets([n; 16])
}

#[test]
fn sequence_blocks_follow_each_other() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(store.reserve_block(&AUTHORITY, 1), Err(Error::NoAuthority));
    store.add_authority(&AUTHORITY).unwrap();
    store.add_authority(&UUID).unwrap();
    // The numbers below 2^16 are nobody's.
    assert_eq!(store.reserve_block(&AUTHORITY, 1), Ok((FIRST, FIRST)));
    let most = MAX_SEQUENCE_BLOCK;
    let block = (FIRST + 1, 2 * FIRST);
    assert_eq!(store.reserve_block(&AUTHORITY, most), Ok(block));
    for count in [0, most + 1, u32::MAX] {
        assert_eq!(store.reserve_block(&AUTHORITY, count), Err(Error::Invalid));
    }
    // Another authority's are its own.
    assert_eq!(store.reserve_block(&UUID, 5), Ok((FIRST, FIRST + 4)));
    let next = 2 * FIRST + 1;
    assert_eq!(store.reserve_block(&AUTHORITY, 2), Ok((next, next + 1)));
    // A block costs one write and one flush.
    let before = device(&mut store).calls();
    store.reserve_block(&UUID, 5).unwrap();
    let after = device(&mut store).calls();
    let made = (after.0 - before.0, after.1 - before.1, after.2 - before.2);
    assert_eq!(made, (0, 1, 1));

    // Every mount raises every mark, also of one that has issued nothing.
    store.add_authority(&authority(7)).unwrap();
    let marks_before = marks(&store);
    assert_eq!(marks_before[&authority(7)], 0);
    let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(report.cut, None);
    let next = marks_before[&AUTHORITY] + RAISE + 1;
    assert_eq!(store.reserve_block(&AUTHORITY, 1), Ok((next, next)));
    let next = FIRST + RAISE;
    assert_eq!(store.reserve_block(&authority(7), 1), Ok((next, next)));
}

#[test]
fn the_counter_table_has_its_limits() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let events = device(&mut store).events();
    for nobody in [Uuid::NIL, Uuid::MAX] {
        assert_eq!(store.add_authority(&nobody), Err(Error::Invalid));
    }
    assert_eq!(device(&mut store).events(), events);
    for n in 1..=MAX_COUNTERS as u8 {
        store.add_authority(&authority(n)).unwrap();
        assert_eq!(store.add_authority(&authority(n)), Err(Error::Exists));
    }
    assert_eq!(store.add_authority(&authority(200)), Err(Error::Full));
    assert_eq!(store.add_authority(&authority(3)), Err(Error::Exists));
    for n in 1..=MAX_COUNTERS as u8 {
        store.reserve_block(&authority(n), 1).unwrap();
    }
    let (store, report) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(report.replayed, MAX_COUNTERS as u64);
    let marks = marks(&store);
    assert_eq!(marks.len(), MAX_COUNTERS);
    assert!(marks.values().all(|&m| m == FIRST + RAISE), "{marks:?}");
}

/// A counter ends at 2^64 - 1 and never wraps, not by a mount either.
#[test]
fn a_counter_ends() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.add_authority(&AUTHORITY).unwrap();
    let slot = store.info().generation as usize % 2;
    let whole = disk.image().clone();
    let with_mark = |mark| {
        let mut image = whole.clone();
        let mut root = plant::read(&image, slot);
        root.set_mark(&AUTHORITY, mark).unwrap();
        plant::write(&mut image, slot, &mut root);
        SimDisk::from_image(image)
    };
    // Three numbers are left once the mount has raised the mark.
    let mut disk = with_mark(u64::MAX - RAISE - 3);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let block = store.reserve_block(&AUTHORITY, 10);
    assert_eq!(block, Ok((u64::MAX - 2, u64::MAX)));
    assert_eq!(store.reserve_block(&AUTHORITY, 1), Err(Error::Exhausted));
    assert!(!store.info().offline);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(store.reserve_block(&AUTHORITY, 1), Err(Error::Exhausted));
    let mut disk = with_mark(u64::MAX - 5);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(store.reserve_block(&AUTHORITY, 1), Err(Error::Exhausted));
}

/// How many of a disk's blocks have these octets somewhere.
fn blocks_with(image: &Image, octets: &[u8]) -> Vec<u64> {
    let all = image.written();
    let has = |b: &u64| image.block(*b).windows(octets.len()).any(|w| w == octets);
    all.filter(has).collect()
}

/// The seed and the genesis record are in the two root records and nowhere
/// else, and the seed isn't to be seen there without the key. Once a call
/// that replaces one returns, the old one is in neither.
#[test]
fn a_replaced_seed_is_gone_from_the_disk() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!((store.seed(), store.genesis()), (None, &b""[..]));
    let seeds: [[u8; SEED_LEN]; 3] = [[0xa1; 64], [0xb2; 64], [0xc3; 64]];
    let records = [vec![0xd4; 2766], vec![0xe5; MAX_GENESIS], vec![0xf6; 40]];
    store.add_authority(&AUTHORITY).unwrap();
    for (n, (seed, record)) in seeds.iter().zip(&records).enumerate() {
        store.replace_seed(seed).unwrap();
        store.set_genesis(record, None).unwrap();
        assert_eq!((store.seed(), store.genesis()), (Some(seed), &record[..]));
        // What comes after is written over neither.
        store.reserve_block(&AUTHORITY, 3).unwrap();
        store.create(common::a(), 9, 5).unwrap();
        store.commit(&[common::a()]).unwrap();
        store.checkpoint().unwrap();
        store.delete(common::a()).unwrap();
        store.commit(&[common::a()]).unwrap();
        let image = device(&mut store).image();
        assert!(blocks_with(image, &seed[..8]).is_empty());
        let inside = plant::inside(image);
        assert_eq!(blocks_with(&inside, seed), [SLOTS[0], SLOTS[1]]);
        assert!(!blocks_with(image, &record[..40]).is_empty());
        for old in 0..n {
            assert!(blocks_with(&inside, &seeds[old][..16]).is_empty());
            assert!(blocks_with(&inside, &records[old][..16]).is_empty());
        }
    }
    let long = vec![1; MAX_GENESIS + 1];
    assert_eq!(store.set_genesis(&long, None), Err(Error::Invalid));
    assert_eq!(store.genesis(), records[2]);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(store.seed(), Some(&seeds[2]));
    assert_eq!(store.genesis(), records[2]);
    store.set_genesis(b"", None).unwrap();
    assert_eq!(store.genesis(), b"");
    // What a mount works in has the seed still, and prints none of it. One
    // octet may be in a checksum by chance, and four of them aren't.
    let shown = format!("{:?}", room.work());
    assert!(shown.contains("seed: present"), "{shown}");
    assert!(!shown.contains("195, 195, 195, 195"), "{shown}");
}

/// A crash at any write of each change of the root's records, and a root
/// record lost after it. The old value or the new one is there, whole, and
/// the new one if the call returned.
#[test]
fn a_crash_within_a_change_of_the_nodes_records() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.replace_seed(&[1; SEED_LEN]).unwrap();
    store.set_genesis(&[2; 5000], None).unwrap();
    let image = disk.image().clone();
    type State = (Option<[u8; SEED_LEN]>, Vec<u8>, usize);
    let state = |store: &Store<'_, &mut SimDisk, Seeded>| -> State {
        let rows = marks(store).len();
        (store.seed().copied(), store.genesis().to_vec(), rows)
    };
    for change in 0..3 {
        let mut disk = SimDisk::from_image(image.clone());
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        let old = state(&store);
        let begun = device(&mut store).events();
        match change {
            0 => store.replace_seed(&[3; SEED_LEN]).unwrap(),
            1 => store.set_genesis(&[4; MAX_GENESIS], None).unwrap(),
            _ => store.add_authority(&AUTHORITY).unwrap(),
        }
        let new = state(&store);
        assert!(old != new);
        let end = disk.events();
        let (mut seen, mut crashes) = ([0; 2], disk.crashes());
        loop {
            let point = crashes.point();
            for loss in [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(5)] {
                let mut disk = SimDisk::from_image(crashes.image(loss));
                let (store, _) = mount(&mut disk, room.memory()).unwrap();
                let found = state(&store);
                assert!(found == new || (found == old && point < end));
                assert!(point >= begun || found == old);
                seen[usize::from(found == new)] += 1;
            }
            if !crashes.advance() {
                break;
            }
        }
        assert!(seen[0] > 10 && seen[1] > 10, "{seen:?}");
        // The disk loses either root record that has the new value.
        for slot in SLOTS {
            let mut image = disk.image().clone();
            for block in slot..slot + ROOT_BLOCKS {
                image.set_block(block, &[0; BLOCK_SIZE]);
            }
            let mut disk = SimDisk::from_image(image);
            let (store, _) = mount(&mut disk, room.memory()).unwrap();
            assert!(state(&store) == new);
        }
    }
}

type Volume<'a, 'b> = Store<'a, &'b mut SimDisk, Seeded>;

/// What a renewal changes: the genesis record, the lock and the marks.
type Identity = (Vec<u8>, [u8; LOCK_LEN], BTreeMap<Uuid, u64>);

fn identity(store: &Volume<'_, '_>) -> Identity {
    (store.genesis().to_vec(), store.lock(), marks(store))
}

/// A renewal writes the genesis record, the new authority's row and the lock
/// at once. A crash at any write leaves all that was there or all that is
/// new, and no mark ever goes back.
#[test]
fn a_crash_within_a_renewal() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.set_genesis(&[2; 5000], None).unwrap();
    store.add_authority(&UUID).unwrap();
    store.reserve_block(&UUID, 40).unwrap();
    let image = disk.image().clone();
    for relock in [None, Some([7; LOCK_LEN])] {
        let mut disk = SimDisk::from_image(image.clone());
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        // The last thing before it is only in the log.
        store.reserve_block(&UUID, 3).unwrap();
        let old = identity(&store);
        let begun = device(&mut store).events();
        store
            .renew_genesis(&[4; MAX_GENESIS], &AUTHORITY, relock.as_ref())
            .unwrap();
        let new = identity(&store);
        assert_eq!(new.0, [4; MAX_GENESIS]);
        assert_eq!(new.1, relock.unwrap_or(old.1));
        assert_eq!((new.2[&AUTHORITY], new.2.len()), (0, 2));
        assert_eq!(new.2[&UUID], old.2[&UUID]);
        assert!(!store.wants_second(), "both root records have it");
        let end = disk.events();
        let (mut seen, mut crashes) = ([0; 2], disk.crashes());
        loop {
            let point = crashes.point();
            for loss in [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(5)] {
                let mut disk = SimDisk::from_image(crashes.image(loss));
                let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
                let found = identity(&store);
                let took = found.0 == new.0;
                let whole = if took { &new } else { &old };
                assert!((&found.0, found.1) == (&whole.0, whole.1));
                assert!(found.2.keys().eq(whole.2.keys()));
                assert!(took || point < end);
                assert!(!took || point >= begun);
                if point >= begun {
                    // The mount raised it from there.
                    assert!(found.2[&UUID] >= old.2[&UUID] + RAISE);
                    let (first, _) = store.reserve_block(&UUID, 1).unwrap();
                    assert!(first > old.2[&UUID]);
                }
                let of_new = store.reserve_block(&AUTHORITY, 1);
                assert_eq!(of_new.is_ok(), took, "{of_new:?}");
                seen[usize::from(took)] += 1;
            }
            if !crashes.advance() {
                break;
            }
        }
        assert!(seen[0] > 10 && seen[1] > 10, "{seen:?}");
        // The disk loses either root record.
        for slot in SLOTS {
            let mut image = disk.image().clone();
            for block in slot..slot + ROOT_BLOCKS {
                image.set_block(block, &[0; BLOCK_SIZE]);
            }
            let mut disk = SimDisk::from_image(image);
            let (store, _) = mount(&mut disk, room.memory()).unwrap();
            let found = identity(&store);
            assert!((&found.0, found.1) == (&new.0, new.1));
            assert!(found.2.contains_key(&AUTHORITY));
        }
    }
}

/// A renewal checks everything before it changes anything.
#[test]
fn a_refused_renewal_changes_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.set_genesis(b"old", None).unwrap();
    store.add_authority(&UUID).unwrap();
    store.reserve_block(&UUID, 9).unwrap();
    let refused = |store: &mut Volume<'_, '_>, record: &[u8], uuid: &Uuid, lock, why| {
        let (old, events) = (identity(store), device(store).events());
        assert_eq!(store.renew_genesis(record, uuid, lock), Err(why));
        assert!(identity(store) == old, "{why:?}");
        assert_eq!(device(store).events(), events);
        // Nor does the next checkpoint write any of it.
        let generation = store.info().generation;
        store.checkpoint().unwrap();
        assert!(store.info().generation > generation);
        assert!(identity(store) == old, "{why:?}");
    };
    let long = [1; MAX_GENESIS + 1];
    let lock = [7; LOCK_LEN];
    refused(&mut store, &long, &AUTHORITY, Some(&lock), Error::Invalid);
    let zeros = [0; LOCK_LEN];
    refused(&mut store, b"new", &AUTHORITY, Some(&zeros), Error::Invalid);
    for nobody in [Uuid::NIL, Uuid::MAX] {
        refused(&mut store, b"new", &nobody, Some(&lock), Error::Invalid);
    }
    refused(&mut store, b"new", &UUID, Some(&lock), Error::Exists);
    for n in 2..=MAX_COUNTERS as u8 {
        store.add_authority(&authority(n)).unwrap();
    }
    refused(&mut store, b"new", &AUTHORITY, Some(&lock), Error::Full);
    refused(&mut store, b"new", &UUID, Some(&lock), Error::Exists);

    // A volume that is offline takes none, and says so before all else.
    device(&mut store).fail_write(0, true);
    assert_eq!(store.set_genesis(b"x", None), Err(Error::Media));
    for (record, uuid) in [(&b"new"[..], AUTHORITY), (&long, UUID)] {
        let events = device(&mut store).events();
        let refused = store.renew_genesis(record, &uuid, None);
        assert_eq!(refused, Err(Error::Offline));
        assert_eq!(device(&mut store).events(), events);
    }
}

/// The older root record lacks something exactly if something was made
/// durable between the two. Then one more checkpoint gives it everything,
/// and after that nothing asks for another.
#[test]
fn one_more_checkpoint_after_the_last_change() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert!(!store.wants_second());
    type Volume<'a, 'b> = Store<'a, &'b mut SimDisk, Seeded>;
    let settle = |store: &mut Volume<'_, '_>, what: &str| {
        // What is only in the log waits for a checkpoint of its own.
        store.checkpoint().unwrap();
        assert!(store.wants_second(), "{what}");
        store.checkpoint().unwrap();
        assert!(!store.wants_second(), "{what}");
        store.checkpoint().unwrap();
        assert!(!store.wants_second(), "{what}");
    };
    store.create(common::a(), 9, 5).unwrap();
    settle(&mut store, "a change");
    store.commit(&[common::a()]).unwrap();
    settle(&mut store, "a commit");
    while store.work(9).unwrap() {}
    settle(&mut store, "a promotion");
    // These write both records themselves.
    store.add_authority(&AUTHORITY).unwrap();
    assert!(!store.wants_second());
    store.replace_seed(&[1; SEED_LEN]).unwrap();
    assert!(!store.wants_second());
    store.set_genesis(b"g", None).unwrap();
    assert!(!store.wants_second());
    store.reserve_block(&AUTHORITY, 3).unwrap();
    settle(&mut store, "a counter in the log");

    // A mount that replays something says so too, and one that has nothing
    // to do doesn't.
    store.delete(common::a()).unwrap();
    store.commit(&[common::a()]).unwrap();
    let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(report.replayed, 1);
    // The marks were raised, which took two checkpoints.
    assert!(!store.wants_second());
    store.create(common::a(), 9, 5).unwrap();
    store.checkpoint().unwrap();
    assert!(store.wants_second());
    device(&mut store).fail_write(0, true);
    assert_eq!(store.checkpoint(), Err(Error::Media));
    assert!(!store.wants_second(), "a volume that takes no changes");
}
