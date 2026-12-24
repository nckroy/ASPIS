// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Objects, their pages and attributes, and their two versions (ADR 0077,
//! rules 1 and 3), against a model and one rule at a time.

mod common;

use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_store::{
    BLOCK_SIZE, Block, Error, Stat, Store,
    format::{
        key::{FIRST_ATTRIBUTE, LAST_ATTRIBUTE, MAX_SIZE},
        record::MAX_ATTRIBUTE,
    },
    memory::MIN_FRAMES,
    testing::{
        Forced, Held, Loss, Model, Op, Rng, Room, Seeded, Shape, SimDisk, Workload, format, mount,
        objects::{check_volume, device, engine, fill, force},
        rig::forget_frames,
        runs,
    },
};
use common::{a, b};

const BLOCKS: u64 = 2048;
const PAGE: u64 = BLOCK_SIZE as u64;

/// An empty volume.
fn empty(room: &mut Room) -> SimDisk {
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), common::UUID).unwrap();
    disk
}

type Volume<'a> = Store<'a, &'a mut SimDisk, Seeded>;

fn page_of(tag: u64) -> Box<Block> {
    let mut block = Box::new(Block::ZERO);
    fill(tag, &mut block);
    block
}

fn write(store: &mut Volume<'_>, id: ObjectId, page: u64, tag: u64) {
    store.write_page(id, page, &page_of(tag)).unwrap();
}

/// The octets of a page, as a read gives them.
fn read(store: &mut Volume<'_>, id: ObjectId, page: u64) -> Vec<u8> {
    let mut block = Box::new(Block([0x77; BLOCK_SIZE]));
    store.read_page(id, page, &mut block).unwrap();
    assert_eq!(store.check_page(id, page), Ok(()));
    block.0.to_vec()
}

/// A page of `tag` whose octets from `end` on are zeros.
fn cut(tag: u64, end: usize) -> Vec<u8> {
    let mut octets = page_of(tag).0.to_vec();
    octets[end..].fill(0);
    octets
}

fn finish(store: &mut Volume<'_>) {
    while store.work(100).unwrap() {}
}

/// Seeded calls on a volume and its model. Mounts in between drop what
/// nobody committed. Returns how many calls were refused, and after how
/// many a promotion was waiting.
fn matches(seed: u64, frames: usize, forced: impl Fn() -> Forced) -> [u64; 2] {
    matches_with(seed, frames, forced, |_| ())
}

/// The same, with `between` after each call.
fn matches_with(
    seed: u64,
    frames: usize,
    forced: impl Fn() -> Forced,
    mut between: impl FnMut(&mut Volume<'_>),
) -> [u64; 2] {
    let mut room = Room::new(BLOCKS, frames);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let shape = Shape {
        objects: 14,
        pages: 24,
        commits: 9,
    };
    let mut calls = Workload::new(seed, shape);
    let (mut refused, mut promoting) = (0, 0);
    for round in 0..5 {
        let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
        assert_eq!(report.fell_back, None);
        model = Model::mounted(&model.committed());
        assert_eq!(model.check(&mut store).totals.working, 0);
        force(&mut store, forced());
        for call in 0..240 {
            let op = calls.next(&model);
            refused += u64::from(model.apply(&mut store, &op).is_err());
            promoting += u64::from(store.info().promoting > 0);
            between(&mut store);
            if call % 12 == round {
                model.check(&mut store);
            }
        }
        if round % 2 == 0 {
            store.checkpoint().unwrap();
        }
        model.check(&mut store);
        disk.settle();
    }
    [refused, promoting]
}

#[test]
fn matches_the_model_at_the_fewest_frames() {
    let mut seen = [0; 2];
    for seed in 0..runs(6) {
        let [refused, promoting] = matches(seed, MIN_FRAMES, || Forced::Never);
        seen = [seen[0] + refused, seen[1] + promoting];
    }
    assert!(seen[0] > 60 && seen[1] > 600, "{seen:?}");
}

#[test]
fn matches_the_model_with_more_frames() {
    for seed in 100..100 + runs(3) {
        matches(seed, 300, || Forced::Never);
    }
}

#[test]
fn matches_the_model_with_its_nodes_written_ahead() {
    let mut pieces = 0;
    for seed in 200..200 + runs(6) {
        let frames = if seed % 2 == 0 { MIN_FRAMES } else { 300 };
        let mut rng = Rng::new(seed);
        let forced = || Forced::Never;
        matches_with(seed, frames, forced, |store| {
            // The pieces of any size, and not always to the end.
            let (most, all) = (1 + rng.below(8) as usize, rng.below(2) == 0);
            for _ in 0..rng.below(6) {
                pieces += 1;
                if !store.write_ahead(most, all).unwrap() {
                    break;
                }
            }
        });
    }
    assert!(pieces > 1_000, "{pieces} pieces");
}

#[test]
fn matches_the_model_with_a_checkpoint_between_any_steps() {
    for seed in 200..200 + runs(3) {
        matches(seed, MIN_FRAMES, || Forced::OneIn(3, Rng::new(seed)));
    }
    matches(300, MIN_FRAMES, || Forced::Always);
}

#[test]
fn an_object_comes_back_as_it_was_committed() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.create(a(), 9, 3 * PAGE).unwrap();
    store.create(b(), 9, PAGE).unwrap();
    write(&mut store, a(), 0, 1);
    write(&mut store, a(), 1, 2);
    store.set_attribute(a(), 0x100, b"name").unwrap();
    store.commit(&[a()]).unwrap();
    // Everything of it changes, a checkpoint makes that durable as what
    // nobody committed, and b never was.
    write(&mut store, a(), 0, 3);
    write(&mut store, a(), 2, 4);
    store.set_attribute(a(), 0x100, b"another").unwrap();
    store.set_attribute(a(), 0x101, b"new").unwrap();
    store.resize(a(), 9 * PAGE).unwrap();
    store.checkpoint().unwrap();
    assert!(store.stat(a(), 9).unwrap().changed);
    assert!(store.stat(b(), 9).unwrap().changed);

    let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!((report.finished, report.dropped), (0, 2));
    let stat = Stat {
        size: 3 * PAGE,
        manager: 9,
        commits: 1,
        changed: false,
    };
    assert_eq!(store.stat(a(), 9), Ok(stat));
    assert_eq!(store.next_object(None), Ok(Some((a(), stat))));
    assert_eq!(store.next_object(Some(a())), Ok(None));
    assert_eq!(read(&mut store, a(), 0), cut(1, BLOCK_SIZE));
    assert_eq!(read(&mut store, a(), 1), cut(2, BLOCK_SIZE));
    assert_eq!(read(&mut store, a(), 2), cut(0, 0));
    let mut buffer = [0; MAX_ATTRIBUTE];
    let value = store.attribute(a(), 0x100, &mut buffer);
    assert_eq!(value, Ok(Some(&b"name"[..])));
    assert_eq!(store.attribute(a(), 0x101, &mut buffer), Ok(None));
    assert_eq!(check_volume(&mut store).totals.pages, 2);
}

/// What an object loses when it shrinks is zeros when it grows again: the
/// rest of its last page too, committed or not, and with a commit or a
/// mount between any of it or not.
#[test]
fn what_was_cut_off_reads_zeros() {
    // The size to shrink to, in octets.
    let sizes = [0, 1, 700, PAGE, PAGE + 1, 2 * PAGE + 4095, 3 * PAGE];
    let last = 5 * PAGE;
    for size in sizes {
        for commits in 0..16 {
            let commit = |store: &mut Volume<'_>, bit: u32| {
                if commits >> bit & 1 != 0 {
                    store.commit(&[a()]).unwrap();
                }
            };
            let mut room = Room::new(BLOCKS, MIN_FRAMES);
            let mut disk = empty(&mut room);
            let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
            if commits % 3 == 0 {
                force(&mut store, Forced::Always);
            }
            store.create(a(), 9, last).unwrap();
            for page in 0..5 {
                write(&mut store, a(), page, page + 1);
            }
            commit(&mut store, 0);
            write(&mut store, a(), 1, 12);
            write(&mut store, a(), 4, 15);
            commit(&mut store, 1);
            store.resize(a(), size).unwrap();
            assert_eq!(
                store.check_page(a(), size.div_ceil(PAGE)),
                Err(Error::PastEnd)
            );
            let tags = [1, 12, 3, 4, 15];
            let expected = |page: u64| {
                let end = size.saturating_sub(page * PAGE).min(PAGE);
                cut(tags[page as usize], end as usize)
            };
            for page in 0..size.div_ceil(PAGE) {
                assert_eq!(read(&mut store, a(), page), expected(page));
            }
            commit(&mut store, 2);
            store.resize(a(), last).unwrap();
            commit(&mut store, 3);
            for page in 0..5 {
                assert_eq!(
                    read(&mut store, a(), page),
                    expected(page),
                    "{size} {commits}"
                );
            }
            finish(&mut store);
            store.commit(&[a()]).unwrap();
            for page in 0..5 {
                assert_eq!(read(&mut store, a(), page), expected(page));
            }
            check_volume(&mut store);
            let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
            for page in 0..5 {
                assert_eq!(read(&mut store, a(), page), expected(page));
            }
        }
    }
}

/// Octets that a caller wrote past the size never show.
#[test]
fn what_was_written_past_the_end_reads_zeros() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.create(a(), 9, 100).unwrap();
    write(&mut store, a(), 0, 1);
    assert_eq!(read(&mut store, a(), 0), cut(1, 100));
    // Within the page, and to another one.
    store.resize(a(), 200).unwrap();
    assert_eq!(read(&mut store, a(), 0), cut(1, 100));
    write(&mut store, a(), 0, 2);
    store.commit(&[a()]).unwrap();
    store.resize(a(), 2 * PAGE).unwrap();
    assert_eq!(read(&mut store, a(), 0), cut(2, 200));
    // A revert goes back to the size and the page of the commit.
    store.revert(a()).unwrap();
    assert_eq!(store.stat(a(), 9).unwrap().size, 200);
    assert_eq!(read(&mut store, a(), 0), cut(2, 200));
    check_volume(&mut store);
}

#[test]
fn a_revert_drops_every_change() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.create(a(), 9, 4 * PAGE).unwrap();
    write(&mut store, a(), 0, 1);
    store.set_attribute(a(), 0x100, b"one").unwrap();
    store.commit(&[a()]).unwrap();
    let before = store.stat(a(), 9).unwrap();
    // One that is committed, and may not be promoted yet, has no change.
    store.revert(a()).unwrap();
    assert_eq!(store.stat(a(), 9), Ok(before));

    write(&mut store, a(), 0, 2);
    write(&mut store, a(), 3, 3);
    store.set_attribute(a(), 0x101, b"two").unwrap();
    assert_eq!(store.remove_attribute(a(), 0x100), Ok(true));
    store.resize(a(), PAGE).unwrap();
    store.delete(a()).unwrap();
    assert_eq!(store.stat(a(), 9), Err(Error::NoSuchObject));
    store.revert(a()).unwrap();
    assert_eq!(store.stat(a(), 9), Ok(before));
    assert_eq!(read(&mut store, a(), 0), cut(1, BLOCK_SIZE));
    assert_eq!(read(&mut store, a(), 3), cut(0, 0));
    let mut buffer = [0; MAX_ATTRIBUTE];
    let value = store.attribute(a(), 0x100, &mut buffer);
    assert_eq!(value, Ok(Some(&b"one"[..])));
    assert_eq!(store.attribute(a(), 0x101, &mut buffer), Ok(None));

    // One that was never committed is gone, and its ID is free again.
    store.create(b(), 9, PAGE).unwrap();
    write(&mut store, b(), 0, 4);
    store.revert(b()).unwrap();
    assert_eq!(store.stat(b(), 9), Err(Error::NoSuchObject));
    assert_eq!(store.revert(b()), Err(Error::NoSuchObject));
    store.create(b(), 9, PAGE).unwrap();
    assert_eq!(read(&mut store, b(), 0), cut(0, 0));
    assert_eq!(check_volume(&mut store).totals.objects, 2);
}

#[test]
fn a_deleted_object_is_gone_for_every_call() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.create(a(), 9, 4 * PAGE).unwrap();
    write(&mut store, a(), 0, 1);
    store.set_attribute(a(), 0x100, b"one").unwrap();
    store.commit(&[a()]).unwrap();
    store.delete(a()).unwrap();

    let gone = Err(Error::NoSuchObject);
    let mut buffer = [0; MAX_ATTRIBUTE];
    let mut block = Box::new(Block::ZERO);
    for committed in [false, true] {
        assert_eq!(store.stat(a(), 9).map(|_| ()), gone);
        assert_eq!(store.next_object(None), Ok(None));
        assert_eq!(store.read_page(a(), 0, &mut block), gone);
        assert_eq!(store.check_page(a(), 0), gone);
        assert_eq!(store.write_page(a(), 0, &block), gone);
        assert_eq!(store.resize(a(), 1), gone);
        assert_eq!(store.delete(a()), gone);
        assert_eq!(store.attribute(a(), 0x100, &mut buffer).map(|_| ()), gone);
        assert_eq!(store.set_attribute(a(), 0x100, b""), gone);
        assert_eq!(store.remove_attribute(a(), 0x100).map(|_| ()), gone);
        if committed {
            assert_eq!(store.info().promoting, 1);
            assert_eq!(store.revert(a()), gone);
            assert_eq!(store.commit(&[a()]), gone);
        } else {
            // Until the deletion is committed, the ID is taken.
            assert_eq!(store.create(a(), 9, 0), Err(Error::Exists));
            store.commit(&[a()]).unwrap();
        }
    }
    // Another object may have the ID, before the promotion is done too.
    store.create(a(), 8, PAGE).unwrap();
    assert_eq!(store.info().promoting, 0);
    assert_eq!(read(&mut store, a(), 0), cut(0, 0));
    let stat = store.stat(a(), 8).unwrap();
    assert_eq!((stat.commits, stat.size), (0, PAGE));
    assert_eq!(check_volume(&mut store).records.len(), 1);
}

/// A look at one object says whose it is, and goes no further: a deletion that
/// nobody committed still has its manager, and one that is committed has none.
#[test]
fn a_look_at_one_object_goes_no_further() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(store.next_owner(None), Ok(None));
    let [first, second] = [a().min(b()), a().max(b())];
    store.create(first, 8, PAGE).unwrap();
    store.create(second, 9, 0).unwrap();
    assert_eq!(store.next_owner(None), Ok(Some((first, Some(8)))));
    store.commit(&[first]).unwrap();
    store.delete(first).unwrap();
    // A search for what calls can use passes it, and this doesn't.
    let next = store.next_object(None).unwrap();
    assert_eq!(next.map(|(id, _)| id), Some(second));
    assert_eq!(store.next_owner(None), Ok(Some((first, Some(8)))));
    store.commit(&[first]).unwrap();
    assert_eq!(store.info().promoting, 1);
    assert_eq!(store.next_owner(None), Ok(Some((first, None))));
    assert_eq!(store.next_owner(Some(first)), Ok(Some((second, Some(9)))));
    assert_eq!(store.next_owner(Some(second)), Ok(None));
    finish(&mut store);
    assert_eq!(store.next_owner(None), Ok(Some((second, Some(9)))));
}

#[test]
fn another_managers_number_gets_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.create(a(), 9, 0).unwrap();
    for committed in [false, true] {
        assert_eq!(store.stat(a(), 9).unwrap().manager, 9);
        for other in [0, 8, 10, u32::MAX] {
            assert_eq!(store.stat(a(), other), Err(Error::NoSuchObject));
        }
        // It learns that the ID is taken when it makes one, and no more.
        assert_eq!(store.create(a(), 8, 0), Err(Error::Exists));
        if !committed {
            store.commit(&[a()]).unwrap();
        }
    }
}

/// Whose object it is: an uncommitted deletion hides an object from `stat`,
/// and a commit and a revert still take it.
#[test]
fn an_uncommitted_deletion_has_an_owner() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(store.owner(a()), Ok(None));
    store.create(a(), 9, 2 * PAGE).unwrap();
    assert_eq!(store.owner(a()), Ok(Some(9)));
    assert_eq!(store.owner(b()), Ok(None));

    // One that was never committed, and is deleted.
    store.delete(a()).unwrap();
    assert_eq!(store.owner(a()), Ok(Some(9)));
    store.commit(&[a()]).unwrap();
    assert_eq!(store.owner(a()), Ok(None));
    assert_eq!(store.commit(&[a()]), Err(Error::NoSuchObject));

    // The ID is free, and its next object is another manager's.
    store.create(a(), 8, 2 * PAGE).unwrap();
    write(&mut store, a(), 0, 1);
    store.commit(&[a()]).unwrap();
    // Before the promotion, and after it.
    assert_eq!(store.info().promoting, 1);
    assert_eq!(store.owner(a()), Ok(Some(8)));
    finish(&mut store);
    assert_eq!(store.owner(a()), Ok(Some(8)));

    // A deletion of a committed one: a revert undoes it.
    store.delete(a()).unwrap();
    assert_eq!(store.stat(a(), 8), Err(Error::NoSuchObject));
    assert_eq!(store.owner(a()), Ok(Some(8)));
    store.revert(a()).unwrap();
    assert_eq!(store.owner(a()), Ok(Some(8)));
    assert_eq!(store.stat(a(), 8).unwrap().size, 2 * PAGE);

    // Once a commit has it, nobody owns it: not while it waits for its
    // promotion, nor after.
    store.delete(a()).unwrap();
    store.commit(&[a()]).unwrap();
    assert_eq!(store.info().promoting, 1);
    assert_eq!(store.owner(a()), Ok(None));
    assert_eq!(store.revert(a()), Err(Error::NoSuchObject));
    finish(&mut store);
    assert_eq!(store.owner(a()), Ok(None));

    // An uncommitted deletion is gone after a mount.
    store.create(b(), 7, PAGE).unwrap();
    store.commit(&[b()]).unwrap();
    store.delete(b()).unwrap();
    store.checkpoint().unwrap();
    assert_eq!(store.owner(b()), Ok(Some(7)));
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(store.owner(b()), Ok(Some(7)));
    assert_eq!(store.stat(b(), 7).unwrap().size, PAGE);
    assert_eq!(store.owner(a()), Ok(None));
}

#[test]
fn arguments_out_of_range_change_nothing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let id = |authority, version| {
        let random = Random::from_octets([1; 5]);
        ObjectId::from_parts(authority, 70_000, version, Class(1), random)
    };
    for bad in [
        id(Uuid::NIL, 1),
        id(Uuid::MAX, 1),
        id(common::AUTHORITY, 2),
        id(common::AUTHORITY, 0),
        ObjectId::from_octets([0; 32]),
        ObjectId::from_octets([0xff; 32]),
    ] {
        assert_eq!(store.create(bad, 9, 0), Err(Error::Invalid));
        assert_eq!(store.stat(bad, 9), Err(Error::NoSuchObject));
        assert_eq!(store.delete(bad), Err(Error::NoSuchObject));
        assert_eq!(store.commit(&[bad]), Err(Error::NoSuchObject));
        assert_eq!(store.next_object(Some(bad)), Ok(None));
    }
    for size in [MAX_SIZE + 1, u64::MAX] {
        assert_eq!(store.create(a(), 9, size), Err(Error::Invalid));
    }
    // That large an object could be, on a larger volume.
    assert_eq!(store.create(a(), 9, MAX_SIZE), Err(Error::NoSpace));
    store.create(a(), 9, PAGE).unwrap();
    assert_eq!(store.resize(a(), MAX_SIZE + 1), Err(Error::Invalid));
    assert_eq!(store.resize(a(), MAX_SIZE), Err(Error::NoSpace));

    let mut buffer = [0; MAX_ATTRIBUTE];
    for number in [0, 1, FIRST_ATTRIBUTE - 1, LAST_ATTRIBUTE + 1, u32::MAX] {
        let invalid = Err(Error::Invalid);
        assert_eq!(store.set_attribute(a(), number, b""), invalid);
        assert_eq!(store.remove_attribute(a(), number).map(|_| ()), invalid);
        let got = store.attribute(a(), number, &mut buffer);
        assert_eq!(got.map(|_| ()), invalid);
    }
    let long = [1; MAX_ATTRIBUTE + 1];
    assert_eq!(store.set_attribute(a(), 0x100, &long), Err(Error::Invalid));
    for number in [FIRST_ATTRIBUTE, LAST_ATTRIBUTE] {
        let longest = &long[..MAX_ATTRIBUTE];
        store.set_attribute(a(), number, longest).unwrap();
        let got = store.attribute(a(), number, &mut buffer);
        assert_eq!(got, Ok(Some(longest)));
        assert_eq!(store.remove_attribute(a(), number), Ok(true));
        assert_eq!(store.remove_attribute(a(), number), Ok(false));
    }
    for page in [1, 2, u64::MAX / PAGE, u64::MAX] {
        let mut block = page_of(1);
        let end = Err(Error::PastEnd);
        assert_eq!(store.write_page(a(), page, &block), end);
        assert_eq!(store.read_page(a(), page, &mut block), end);
        assert!(block.is_zero());
        assert_eq!(store.check_page(a(), page), end);
    }
    let found = check_volume(&mut store);
    assert_eq!((found.records.len(), found.totals.pages), (1, 0));
}

/// A page whose block isn't the one that was written is never shown, and
/// neither is one that can't be read.
#[test]
fn a_damaged_page_gives_an_error_and_zeros() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.create(a(), 9, 2 * PAGE).unwrap();
    write(&mut store, a(), 0, 1);
    write(&mut store, a(), 1, 2);
    store.commit(&[a()]).unwrap();
    finish(&mut store);
    store.checkpoint().unwrap();
    let blocks: Vec<u64> = check_volume(&mut store)
        .records
        .values()
        .filter_map(|held| match held {
            Held::Page(p) => Some(p.address),
            _ => None,
        })
        .collect();
    let whole = disk.image().clone();
    let mut damaged = whole.clone();
    damaged.flip(blocks[0], 4095, 1);
    let mut swapped = whole.clone();
    swapped.swap(blocks[0], blocks[1]);
    for (image, bad) in [(damaged, 1), (swapped, 2)] {
        let mut disk = SimDisk::from_image(image);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        for page in 0..2 {
            let mut block = page_of(7);
            let got = store.read_page(a(), page, &mut block);
            assert_eq!(store.check_page(a(), page), got);
            if page < bad {
                assert_eq!(got, Err(Error::Checksum));
                assert!(block.is_zero());
            } else {
                assert_eq!(got, Ok(()));
            }
        }
        // Writing the page mends it.
        write(&mut store, a(), 0, 3);
        assert_eq!(read(&mut store, a(), 0), cut(3, BLOCK_SIZE));
    }
    let mut disk = SimDisk::from_image(whole);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    device(&mut store).break_block(blocks[0]);
    let mut block = page_of(7);
    assert_eq!(store.read_page(a(), 0, &mut block), Err(Error::Media));
    assert!(block.is_zero());
    assert_eq!(store.check_page(a(), 0), Err(Error::Media));
    assert!(!store.info().offline);
}

/// Calls with a device that fails to read now and then: each changes
/// nothing, or takes the volume offline with the last commit on the disk.
#[test]
fn an_error_in_reading_leaves_no_half_change() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 14,
        pages: 16,
        commits: 9,
    };
    let mut failed = 0;
    for seed in 0..runs(4) {
        let mut disk = empty(&mut room);
        let mut calls = Workload::new(seed, shape);
        let mut rng = Rng::new(seed);
        let mut model = Model::default();
        for _ in 0..40 {
            model = Model::mounted(&model.committed());
            let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
            for _ in 0..60 {
                let op = calls.next(&model);
                if rng.one_in(2) {
                    // Then most calls read.
                    forget_frames(engine(&mut store)).unwrap();
                    let after = rng.below(12);
                    device(&mut store).fail_read(after, false);
                }
                let result = model.apply(&mut store, &op);
                device(&mut store).mend();
                if result == Err(Error::Media) {
                    failed += 1;
                    if store.info().offline {
                        assert_eq!(op_after(&mut store, &op), Err(Error::Offline));
                        break;
                    }
                    model.check(&mut store);
                }
            }
            disk.settle();
        }
    }
    assert!(failed > 200, "{failed}");
}

/// A page's block that a checkpoint may have made durable is held when the
/// page is written again, committed or not. One that is newer is free.
#[test]
fn the_block_of_an_older_page_is_held() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.create(a(), 9, PAGE).unwrap();
    let block_of = |store: &mut Volume<'_>| {
        let records = check_volume(store).records;
        let mut pages = records.values().filter_map(|held| match held {
            Held::Page(p) => Some(p.address),
            _ => None,
        });
        pages.next().unwrap()
    };
    let mut state = |checkpoint: bool| {
        write(&mut store, a(), 0, 1);
        if checkpoint {
            store.checkpoint().unwrap();
        }
        let old = block_of(&mut store);
        write(&mut store, a(), 0, 2);
        assert_ne!(block_of(&mut store), old);
        let space = engine(&mut store).tree().space();
        (space.is_taken(old), space.is_held(old))
    };
    assert_eq!(state(false), (false, false));
    assert_eq!(state(true), (true, true));
}

/// The calls that drop many records fail at each read on the way, in a
/// tree none of which is in a frame. After the first record, that takes the
/// volume offline, so that nobody commits what is left of the change.
#[test]
fn an_error_within_a_long_change_is_never_committed() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let pages = 200;
    let write = |page, tag| Op::Write(a(), page, tag);
    let mut ops = vec![Op::Create(a(), 9, pages * PAGE)];
    ops.extend((0..pages).map(|page| write(page, page)));
    ops.push(Op::Commit(vec![a()]));
    ops.push(Op::Work(u64::MAX));
    for op in &ops {
        model.apply(&mut store, op).unwrap();
    }
    store.checkpoint().unwrap();
    let image = disk.image().clone();
    let start = model;
    for op in [Op::Revert(a()), Op::Resize(a(), 3 * PAGE + 7)] {
        let (mut online, mut offline) = (0, 0);
        for after in 0.. {
            let mut disk = SimDisk::from_image(image.clone());
            let mut model = start.clone();
            let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
            for page in 0..pages {
                let write = write(page, 1000 + page);
                model.apply(&mut store, &write).unwrap();
            }
            forget_frames(engine(&mut store)).unwrap();
            device(&mut store).fail_read(after, false);
            let result = model.apply(&mut store, &op);
            device(&mut store).mend();
            if result.is_ok() {
                model.check(&mut store);
                break;
            }
            assert_eq!(result, Err(Error::Media));
            if !store.info().offline {
                online += 1;
                model.check(&mut store);
                continue;
            }
            offline += 1;
            assert_eq!(store.commit(&[a()]), Err(Error::Offline));
            assert_eq!(store.checkpoint(), Err(Error::Offline));
            let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
            start.check(&mut store);
        }
        assert!(online > 0 && offline > 2, "{online}, {offline}");
    }
}

/// A call on a volume that is offline.
fn op_after(store: &mut Volume<'_>, op: &Op) -> Result<bool, Error> {
    let events = device(store).events();
    let result = op.call(store);
    assert_eq!(device(store).events(), events);
    result
}

/// An error in every write and flush of some calls, one after the other:
/// the volume goes offline, reads go on, and the next mount has the last
/// commit, or the one that failed.
#[test]
fn an_error_in_writing_takes_the_volume_offline() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 14,
        pages: 16,
        commits: 6,
    };
    let mut disk = empty(&mut room);
    let mut calls = Workload::new(5, shape);
    let mut start = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    for _ in 0..200 {
        let op = calls.next(&start);
        let _ = start.apply(&mut store, &op);
    }
    let start = Model::mounted(&start.committed());
    let image = disk.crash(disk.events(), Loss::All);
    for flush in [false, true] {
        for lasts in [false, true] {
            let mut after = 0;
            loop {
                let mut disk = SimDisk::from_image(image.clone());
                let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
                if flush {
                    device(&mut store).fail_flush(after, lasts);
                } else {
                    device(&mut store).fail_write(after, lasts);
                }
                let (mut model, mut calls) = (start.clone(), calls.clone());
                let failed = (0..60).find_map(|_| {
                    let op = calls.next(&model);
                    let media = model.apply(&mut store, &op) == Err(Error::Media);
                    media.then_some(op)
                });
                let Some(op) = failed else {
                    break;
                };
                assert!(store.info().offline && !store.wants_checkpoint());
                assert_eq!(op_after(&mut store, &op), Err(Error::Offline));
                let id = *model.objects.keys().next().unwrap();
                let manager = model.objects[&id].manager;
                let _ = store.stat(id, manager).unwrap_or_else(|e| {
                    assert_eq!(e, Error::NoSuchObject);
                    Stat {
                        size: 0,
                        manager,
                        commits: 0,
                        changed: false,
                    }
                });
                let next = model.expect(&op, BLOCKS).0.committed();
                disk.mend();
                let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
                let took = common::holds(&mut store, &[model.committed(), next]);
                Model::mounted(&took).check(&mut store);
                after += if flush { 1 } else { 3 };
            }
            assert!(after >= 6, "{after} failed");
        }
    }
}
