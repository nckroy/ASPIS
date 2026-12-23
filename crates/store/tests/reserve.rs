// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reserved space (ADR 0077, rule 6): on a full volume, creation and growth
//! are refused, and nothing else ever is.

mod common;

use aspis_object_id::ObjectId;
use aspis_store::{
    BLOCK_SIZE, Error, Store,
    format::record::{MAX_ATTRIBUTE, Value},
    memory::MIN_FRAMES,
    reserve::{Reservation, slop},
    testing::{
        Forced, Model, Op, Rng, Room, Seeded, Shape, SimDisk, Workload, format, mount,
        objects::{check_volume, device, force},
        runs,
    },
};
use common::object;

const BLOCKS: u64 = 2048;
const PAGE: u64 = BLOCK_SIZE as u64;

fn empty(room: &mut Room, blocks: u64) -> SimDisk {
    let mut disk = SimDisk::new(blocks);
    format(&mut disk, room.work(), common::UUID).unwrap();
    disk
}

/// Two checkpoints leave the slop reserve free, whatever the volume holds.
fn keeps_the_slop_reserve(store: &mut Store<'_, &mut SimDisk, Seeded>) {
    store.checkpoint().unwrap();
    store.checkpoint().unwrap();
    let info = store.info();
    assert!(info.free >= slop(info.blocks), "{info:?}");
}

#[test]
fn what_is_available_is_what_fits() {
    let mut rng = Rng::new(1);
    for blocks in [2048, 2049, 4096, 16_512, 16_513, 100_000, 1 << 30, 1 << 40] {
        assert_eq!(slop(blocks), ((blocks - 128) / 32).max(512));
        for _ in 0..200 {
            let reserved = Reservation {
                pages: rng.below(blocks / 2),
                octets: rng.below(blocks * 400),
            };
            let more = reserved.available(blocks);
            let with = |pages| Reservation {
                pages: reserved.pages + pages,
                ..reserved
            };
            if reserved.fits(blocks) {
                assert!(with(more).fits(blocks));
            }
            assert!(!with(more + 1).fits(blocks));
        }
    }
    // The numbers of a small one: 1,920 blocks, 512 of slop, 16 fixed.
    let none = Reservation::NONE;
    assert_eq!(none.available(2048), (1920 - 512 - 16) * 896 / 1984);
    let object = Reservation::object(3);
    assert_eq!((object.pages, object.octets, object.blocks()), (3, 224, 23));
    let attribute = Reservation::attribute(&Value::Attribute(&[0; 10]));
    assert_eq!((attribute.pages, attribute.octets), (0, 106));
    assert_eq!(Reservation::attribute(&Value::Tombstone), none);
    // Nothing wraps.
    let huge = Reservation {
        pages: u64::MAX,
        octets: u64::MAX,
    };
    assert!(!huge.plus(huge).fits(1 << 40));
    assert_eq!(huge.available(1 << 40), 0);
    assert_eq!(none.replace(object, none), None);
    assert_eq!(object.replace(object, attribute), Some(attribute));
}

#[test]
fn growth_ends_at_the_last_page_that_fits() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room, BLOCKS);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let (a, b) = (common::a(), common::b());
    store.create(a, 9, 5 * PAGE).unwrap();
    let left = store.info().available;
    let most = 5 + left;
    assert_eq!(store.resize(a, (most + 1) * PAGE), Err(Error::NoSpace));
    assert_eq!(store.resize(a, most * PAGE + 1), Err(Error::NoSpace));
    assert_eq!(store.stat(a, 9).unwrap().size, 5 * PAGE);
    store.resize(a, most * PAGE).unwrap();
    assert_eq!(store.info().available, 0);
    assert_eq!(store.create(b, 9, 9 * PAGE), Err(Error::NoSpace));
    assert_eq!(store.stat(b, 9), Err(Error::NoSuchObject));
    // Within the last page there is always room.
    store.resize(a, most * PAGE - 9).unwrap();
    store.resize(a, most * PAGE).unwrap();
    // What it gives up is there again at once, if no commit had it.
    store.resize(a, 0).unwrap();
    assert_eq!(store.info().available, most);
    // A committed size is reserved until the smaller one is committed too.
    store.resize(a, most * PAGE).unwrap();
    store.commit(&[a]).unwrap();
    store.resize(a, PAGE).unwrap();
    assert_eq!(store.info().available, 0);
    store.commit(&[a]).unwrap();
    assert_eq!(store.info().available, 0);
    // The creation finishes the promotion, since it needs its space.
    store.create(b, 9, 9 * PAGE).unwrap();
    assert_eq!(store.info().promoting, 0);
    keeps_the_slop_reserve(&mut store);
    check_volume(&mut store);
}

/// Every page of every object of a full volume is written, and written
/// again and committed, over and over.
#[test]
fn a_full_volume_takes_every_write_and_commit() {
    for forced in [Forced::Never, Forced::OneIn(20, Rng::new(4))] {
        let mut room = Room::new(BLOCKS, MIN_FRAMES);
        let mut disk = empty(&mut room, BLOCKS);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        force(&mut store, forced.clone());
        let mut model = Model::default();
        // Objects of 40 pages, one that takes what is left, and then some
        // with no page.
        let ids: Vec<ObjectId> = (1..=40).map(|n| object(n, [1; 5])).collect();
        let mut made = Vec::new();
        for id in ids {
            let available = store.info().available;
            let create = Op::Create(id, 9, available.min(40) * PAGE);
            if model.apply(&mut store, &create).is_ok() {
                made.push(id);
            }
        }
        assert_eq!(store.info().available, 0);
        assert!(made.len() > 12);
        let refuses = |model: &mut Model, store: &mut _| {
            let new = object(1000, [1; 5]);
            for op in [Op::Create(new, 9, PAGE), Op::Resize(made[0], 41 * PAGE)] {
                assert_eq!(model.apply(store, &op), Err(Error::NoSpace));
            }
        };
        refuses(&mut model, &mut store);

        // First the volume makes checkpoints when it must, and later the
        // server when the volume wants one.
        let mut early = 0;
        let mut tag = 0;
        for round in 0..6 {
            for id in &made {
                let pages = model.objects[id].live().unwrap().size / PAGE;
                for page in 0..pages {
                    tag += 1;
                    let write = Op::Write(*id, page, tag);
                    model.apply(&mut store, &write).unwrap();
                    if round >= 3 && store.wants_checkpoint() {
                        early += 1;
                        store.checkpoint().unwrap();
                        store.checkpoint().unwrap();
                        assert!(!store.wants_checkpoint());
                    }
                }
                if round % 2 == 0 {
                    let commit = Op::Commit(vec![*id]);
                    model.apply(&mut store, &commit).unwrap();
                }
            }
            if round % 2 == 1 {
                for set in made.chunks(16) {
                    let commit = Op::Commit(set.to_vec());
                    model.apply(&mut store, &commit).unwrap();
                }
            }
            keeps_the_slop_reserve(&mut store);
            model.check(&mut store);
            refuses(&mut model, &mut store);
            // The journal isn't needed, and grows.
            device(&mut store).settle();
        }

        assert!(early > 0 || matches!(forced, Forced::OneIn(..)));

        // Every page has both versions, and every object goes.
        for id in &made {
            let pages = model.objects[id].live().unwrap().size / PAGE;
            for page in 0..pages {
                tag += 1;
                let write = Op::Write(*id, page, tag);
                model.apply(&mut store, &write).unwrap();
            }
        }
        keeps_the_slop_reserve(&mut store);
        for id in &made {
            model.apply(&mut store, &Op::Delete(*id)).unwrap();
            let commit = Op::Commit(vec![*id]);
            model.apply(&mut store, &commit).unwrap();
        }
        model.apply(&mut store, &Op::Work(u64::MAX)).unwrap();
        let found = model.check(&mut store);
        assert_eq!((found.records.len(), found.totals.nodes), (0, 1));
        let all = Reservation::NONE.available(BLOCKS);
        assert_eq!(store.info().available, all);
        let create = Op::Create(made[0], 9, all / 2 * PAGE);
        model.apply(&mut store, &create).unwrap();
    }
}

/// A volume full of records and no pages: every attribute can still go, and
/// every object can be changed and committed.
#[test]
fn a_volume_full_of_attributes_takes_every_removal() {
    for longest in [0, 90, MAX_ATTRIBUTE] {
        let mut room = Room::new(BLOCKS, MIN_FRAMES);
        let mut disk = empty(&mut room, BLOCKS);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        let ids: Vec<ObjectId> = (1..=3).map(|n| object(n, [1; 5])).collect();
        for id in &ids {
            store.create(*id, 9, 0).unwrap();
        }
        let value = [7; MAX_ATTRIBUTE];
        let value = &value[..longest];
        let mut count = 0;
        let place = |n: u32| (ids[n as usize % 3], 0x100 + n);
        while {
            let (id, a) = place(count);
            let set = store.set_attribute(id, a, value);
            assert!(matches!(set, Ok(()) | Err(Error::NoSpace)));
            set.is_ok()
        } {
            count += 1;
        }
        assert!(count > 1000, "{count}");
        store.commit(&ids).unwrap();
        while store.work(1000).unwrap() {}
        // Another value beside the committed one needs space.
        let (id, a) = place(0);
        let again = store.set_attribute(id, a, value);
        assert_eq!(again, Err(Error::NoSpace));
        keeps_the_slop_reserve(&mut store);
        for n in 0..count {
            let (id, a) = place(n);
            assert_eq!(store.remove_attribute(id, a), Ok(true));
        }
        keeps_the_slop_reserve(&mut store);
        let found = check_volume(&mut store);
        // A value and a removal each, and two headers an object.
        assert_eq!(found.records.len(), 2 * count as usize + 6);
        store.commit(&ids).unwrap();
        while store.work(1000).unwrap() {}
        assert_eq!(check_volume(&mut store).records.len(), 3);
        device(&mut store).settle();
    }
}

/// Seeded calls on a volume that is nearly full all the time. The model
/// says of each whether there is space.
#[test]
fn a_nearly_full_volume_matches_the_model() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 30,
        pages: 60,
        commits: 12,
    };
    let mut no_space = 0;
    for seed in 0..runs(3) {
        let mut disk = empty(&mut room, BLOCKS);
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        let mut model = Model::default();
        let mut calls = Workload::new(seed, shape);
        for call in 0..1800 {
            let op = calls.next(&model);
            let result = model.apply(&mut store, &op);
            no_space += u64::from(result == Err(Error::NoSpace));
            if call % 200 == 199 {
                keeps_the_slop_reserve(&mut store);
                model.check(&mut store);
                device(&mut store).settle();
            }
        }
        let committed = model.committed();
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        Model::mounted(&committed).check(&mut store);
    }
    assert!(no_space > 100, "{no_space}");
}
