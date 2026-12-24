// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What somebody learns and does who has the disk and not the key (ADR
//! 0077, rule 10): nothing on it can be read, no octet can be changed
//! unnoticed, and a lock of his own opens nothing. And what one bad place
//! costs a volume, now that every block must open.

mod common;

use std::collections::{BTreeMap, HashSet};

use aspis_store::{
    BLOCK_SIZE, Block, Error, KEY_LEN, LOCK_LEN, Numbers, Source, Store,
    format::{
        DATA_START, Volume,
        log::LogRef,
        node::NodeRef,
        root::{MAX_GENESIS, ROOT_BLOCKS, ROOT_LEN, SLOTS},
    },
    memory::MIN_FRAMES,
    mount::{self, MountReport, Probe, has_second_lock, probe, records},
    testing::{
        Committed, Image, KEY, LOCK, Loss, Model, Op, Room, Seeded, Shape, SimDisk, Workload,
        ledger, mount, numbers,
        objects::{device, fill},
        plant::{self, forge},
        runs,
        scan::{self, Kind},
    },
};
use common::history::{BLOCKS, check, empty, whole};

const VOLUME: Volume = Volume {
    uuid: common::UUID,
    blocks: BLOCKS,
};
const PAGE: u64 = BLOCK_SIZE as u64;

/// The octets of a root record that are in the open: the head with the
/// volume's UUID, and the genesis record and the lock, which are sealed or
/// wrapped by somebody else.
const OPEN: [std::ops::Range<usize>; 2] = [0..112, 1840..16320];

/// Sixteen octets that every page, attribute and seed here has, at each
/// offset that a multiple of 16 is.
const MARKER: &[u8; 16] = b"find-me-anywhere";

/// Nothing that the store was given can be read from anything that it ever
/// wrote: no page, attribute or seed, no object's ID, no authority, no
/// pointer and no number of a block. No two parts of 16 octets are the same
/// in all of it either, though most of what was written is the same.
#[test]
fn nothing_on_the_disk_can_be_read() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    ledger::record();
    let mut disk = empty(&mut room);
    let mut page = Box::new(Block::ZERO);
    for part in page.0.as_chunks_mut().0 {
        *part = *MARKER;
    }
    let ids: Vec<_> = (0..30).map(|n| common::object(n + 1, *b"objid")).collect();
    for start in 0..4 {
        let memory = match start {
            2 => room.memory(),
            _ => room.memory_again(),
        };
        let (mut store, _) = mount(&mut disk, memory).unwrap();
        if start == 0 {
            store.add_authority(&common::AUTHORITY).unwrap();
        }
        store
            .replace_seed(MARKER.repeat(4).as_slice().try_into().unwrap())
            .unwrap();
        for id in &ids {
            let _ = store.create(*id, 9, 3 * PAGE);
            store.set_attribute(*id, 0x100, &MARKER.repeat(20)).unwrap();
            for n in 0..3 {
                store.write_page(*id, n, &page).unwrap();
            }
            store.commit(&[*id]).unwrap();
            store.reserve_block(&common::AUTHORITY, 3).unwrap();
        }
        while store.work(9).unwrap() {}
        store.checkpoint().unwrap();
    }
    let sealed = ledger::take();
    let written = scan::writes(&disk, &KEY, &VOLUME);
    let kinds: BTreeMap<Kind, usize> = [Kind::Root, Kind::Node, Kind::Log, Kind::Wiped, Kind::Page]
        .into_iter()
        .map(|kind| (kind, written.iter().filter(|w| w.0 == kind).count()))
        .collect();
    assert!(kinds.values().all(|n| *n >= 4), "{kinds:?}");
    assert_eq!(kinds.values().sum::<usize>(), written.len(), "in the open");

    // What must not be there: 12 octets of each secret, so that every
    // alignment is seen.
    let mut secrets: HashSet<[u8; 12]> = HashSet::new();
    let mut add = |octets: &[u8]| {
        secrets.extend(octets.windows(12).map(|w| <[u8; 12]>::try_from(w).unwrap()));
    };
    add(&MARKER.repeat(2));
    add(common::AUTHORITY.as_octets());
    add(common::UUID.as_octets());
    add(&KEY);
    for id in &ids {
        add(id.as_octets());
    }
    for entry in &sealed {
        add(&entry.number);
    }
    for address in 0..BLOCKS {
        // A pointer: an address and a birth that this volume has had.
        for birth in 1..200_u64 {
            let pointer = [address.to_be_bytes(), birth.to_be_bytes()].concat();
            secrets.insert(pointer[4..].try_into().unwrap());
        }
    }
    let mut parts: HashSet<[u8; 16]> = HashSet::new();
    let mut look = |octets: &[u8]| {
        for window in octets.windows(12) {
            assert!(!secrets.contains(window), "{window:02x?}");
        }
        for name in [&b"ASPIS"[..], b"ASTN", b"ASLG"] {
            assert!(!octets.windows(name.len()).any(|w| w == name));
        }
        for part in octets.as_chunks().0 {
            assert!(parts.insert(*part), "the same 16 octets twice");
        }
    };
    let mut record = Vec::new();
    for (address, octets) in disk.written() {
        if address >= DATA_START {
            look(octets);
            continue;
        }
        record.extend_from_slice(octets);
        if record.len() == ROOT_LEN {
            look(&record[OPEN[0].end..OPEN[1].start]);
            look(&record[OPEN[1].end..]);
            record.clear();
        }
    }
    assert!(parts.len() > 60_000, "{}", parts.len());
}

/// What the store keeps and shows of a key: nothing. Its own memory never
/// has one, not after a mount that failed either, and no `Debug` prints a
/// number or a tag.
#[test]
fn no_key_is_left_or_shown() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.create(common::a(), 9, PAGE).unwrap();
    store
        .write_page(common::a(), 0, &Block([1; BLOCK_SIZE]))
        .unwrap();
    store.commit(&[common::a()]).unwrap();
    let numbers = numbers();
    assert_eq!(format!("{numbers:?}"), "Numbers { .. }");
    assert!(
        room.has(&common::UUID.as_octets()[..]),
        "it finds what is there"
    );
    assert!(!room.has(&KEY[16..]));
    let other = [0x77; KEY_LEN];
    let mounted = mount::mount(&mut disk, room.memory(), &other, numbers).map(|_| ());
    assert_eq!(mounted, Err(Error::WrongKey));
    assert!(!room.has(&KEY[16..]) && !room.has(&other[..8]));
    let shown = format!(
        "{:?} {:?}",
        room.work(),
        plant::read(disk.image(), 0).fields()
    );
    assert!(shown.contains("Seal(..)"), "{shown}");
}

// ---- Changes without the key --------------------------------------------

/// Takes one root record's place from another image.
fn put_back(image: &mut Image, from: &Image, slot: usize) {
    for block in SLOTS[slot]..SLOTS[slot] + ROOT_BLOCKS {
        image.set_block(block, from.block(block));
    }
}

fn mounted(image: &Image, room: &mut Room) -> (Result<MountReport, Error>, bool) {
    let mut disk = SimDisk::from_image(image.clone());
    let report = mount(&mut disk, room.memory()).map(|(_, report)| report);
    (report, disk.calls().1 > 0)
}

/// Somebody changes one root record, or both, and makes the checksums
/// right. The other record counts, and if both are wrong, none does, and
/// nothing is written.
#[test]
fn a_root_record_of_somebody_elses_making() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    store.set_genesis(b"genesis", None).unwrap();
    let image = disk.image().clone();
    let newest = plant::read(&image, 0).fields().generation;
    let newer = usize::from(plant::read(&image, 1).fields().generation > newest);
    // A lock that another key was wrapped in, that key's ID, and an octet
    // that only the tag covers.
    let (lock, key_id, other) = (10040..10040 + LOCK_LEN, 80..112, 5000);
    type Change = Box<dyn Fn(&mut [u8; ROOT_LEN])>;
    let changes: [(Change, Error); 5] = [
        (
            Box::new(move |o| o[lock.clone()].fill(0x55)),
            Error::Checksum,
        ),
        (
            Box::new(move |o| o[key_id.clone()].fill(0x55)),
            Error::WrongKey,
        ),
        (Box::new(|o| o[1848] ^= 1), Error::Checksum),
        (Box::new(|o| o[200] ^= 1), Error::Checksum),
        (Box::new(move |o| o[other] = 0), Error::Checksum),
    ];
    for (n, (change, why)) in changes.iter().enumerate() {
        // The last one changes nothing: a sound record made again.
        let same = n == 4;
        for slot in [newer, 1 - newer] {
            let mut one = image.clone();
            forge(&mut one, slot, change);
            let (report, _) = mounted(&one, &mut room);
            let report = report.unwrap();
            assert_eq!(report.passed_over, (!same).then_some(*why));
            let full = plant::read(&image, newer).fields().generation;
            assert_eq!(report.generation, full - u64::from(slot == newer && !same));
        }
        let mut both = image.clone();
        forge(&mut both, 0, change);
        forge(&mut both, 1, change);
        let (report, wrote) = mounted(&both, &mut room);
        let expected = match why {
            _ if same => None,
            Error::WrongKey => Some(Error::WrongKey),
            _ => Some(Error::Corrupt),
        };
        assert_eq!((report.err(), wrote), (expected, same));
        let mut disk = SimDisk::from_image(both);
        assert_eq!(probe(&mut disk, room.work()), Ok(Probe::Formatted));
    }
    // A second lock, another version, another cipher, an unknown feature:
    // even in one record they stop every mount, as they say that a newer
    // store wrote here.
    for (at, octet) in [(10168, 1), (9, 2), (13, 1), (23, 1)] {
        for slot in [0, 1] {
            let mut one = image.clone();
            forge(&mut one, slot, |o| o[at] = octet);
            let (report, wrote) = mounted(&one, &mut room);
            assert_eq!((report.err(), wrote), (Some(Error::Unsupported), false));
            let mut disk = SimDisk::from_image(one.clone());
            assert_eq!(
                records(&mut disk, room.work()),
                Err(Error::Unsupported),
                "{at}"
            );
            let second = has_second_lock(&mut disk, room.work());
            assert_eq!(second, Ok(at == 10168), "{at}");
            // One that is torn as well says nothing.
            one.flip(SLOTS[slot], 60, 1);
            let second = has_second_lock(&mut SimDisk::from_image(one), room.work());
            assert_eq!(second, Ok(false), "{at}");
        }
    }
    let mut disk = SimDisk::from_image(image);
    assert_eq!(has_second_lock(&mut disk, room.work()), Ok(false));
    disk.break_block(SLOTS[1]);
    assert_eq!(has_second_lock(&mut disk, room.work()), Err(Error::Media));
    let events = disk.events();
    assert_eq!(events, 0);
}

/// Somebody who can write the disk takes a whole genesis slot, with its
/// length and with or without the lock beside it, from an older state of this
/// volume or from another one that has the same key. The checksum is right.
/// Such a record isn't used. With both changed nothing mounts, and nothing is
/// written. So nobody without the disk's key puts a slot of his own making
/// there, or moves one into another root record.
///
/// **An older slot can be put back all the same,** in its own root records or
/// with its whole volume, and the first mount after a start doesn't say so.
#[test]
fn a_whole_slot_from_elsewhere() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let keep = |disk: &mut SimDisk, room: &mut Room, slots: &[&[u8]]| -> Vec<Image> {
        let (mut store, _) = mount(&mut *disk, room.memory()).unwrap();
        let mut images = Vec::new();
        for slot in slots {
            store.set_genesis(slot, None).unwrap();
            images.push(device(&mut store).image().clone());
        }
        images
    };
    let (older, own) = ([0x31; 5172], [0x32; 5179]);
    let mut disk = empty(&mut room);
    let images = keep(&mut disk, &mut room, &[&older, &own]);
    let [older_state, image] = images.try_into().unwrap();

    let mut uuid = *common::UUID.as_octets();
    uuid[15] ^= 1;
    let mut disk = SimDisk::new(BLOCKS);
    let uuid = aspis_object_id::Uuid::from_octets(uuid);
    aspis_store::testing::format(&mut disk, room.work(), uuid).unwrap();
    let theirs = keep(&mut disk, &mut room, &[&[0x33; MAX_GENESIS]]).remove(0);

    let generation = |slot| plant::read(&image, slot).fields().generation;
    let newer = usize::from(generation(1) > generation(0));
    // The length, six zeros and the slot, and then the lock too.
    let (slot_alone, with_lock) = (1840..10040, 1840..10040 + LOCK_LEN);
    for (from, what) in [(&older_state, "older"), (&theirs, "another volume's")] {
        for part in [slot_alone.clone(), with_lock.clone()] {
            let put = |image: &mut Image, slot: usize| {
                let other = plant::raw(from, slot);
                forge(image, slot, |o| {
                    assert_ne!(o[part.clone()], other.octets()[part.clone()]);
                    o[part.clone()].copy_from_slice(&other.octets()[part.clone()]);
                });
                // It is whole: only the tag says that something is wrong.
                assert_eq!(plant::raw(image, slot).check(slot), Ok(()), "{what}");
            };
            for slot in [newer, 1 - newer] {
                let mut one = image.clone();
                put(&mut one, slot);
                let mut disk = SimDisk::from_image(one);
                let (store, report) = mount(&mut disk, room.memory()).unwrap();
                assert_eq!(report.passed_over, Some(Error::Checksum), "{what}");
                assert_eq!(report.generation, generation(1 - slot), "{what}");
                assert_eq!(store.genesis(), own, "{what}: the slot of this volume");
            }
            let mut both = image.clone();
            put(&mut both, 0);
            put(&mut both, 1);
            let (report, wrote) = mounted(&both, &mut room);
            assert_eq!(
                (report.err(), wrote),
                (Some(Error::Corrupt), false),
                "{what}"
            );
        }
    }

    // The limit: these are records that the store itself wrote, so their
    // tags are right.
    let mut records_alone = image.clone();
    put_back(&mut records_alone, &older_state, 0);
    put_back(&mut records_alone, &older_state, 1);
    for (what, back) in [("records", records_alone), ("whole volume", older_state)] {
        let mut disk = SimDisk::from_image(back);
        let (store, report) = mount(&mut disk, room.memory()).unwrap();
        assert_eq!((report.passed_over, report.fell_back), (None, None));
        assert_eq!(store.genesis(), older, "{what}");
    }
}

/// Somebody puts old blocks back. An old root record beside a newer one
/// doesn't count. Both old ones with the tree of today don't open, unless
/// every block that they need is there still: then the whole volume went
/// back, which only a witness notices.
#[test]
fn old_root_records_put_back() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let shape = Shape {
        objects: 6,
        pages: 5,
        commits: 4,
    };
    let mut calls = Workload::new(1, shape);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    // Every state that was committed, and how many there were at each image.
    let mut states: Vec<Committed> = vec![model.committed()];
    let mut images: Vec<(Image, usize)> = Vec::new();
    for _ in 0..runs(25) {
        for _ in 0..300 {
            let _ = model.apply(&mut store, &calls.next(&model));
            if states.last() != Some(&model.committed()) {
                states.push(model.committed());
            }
        }
        store.checkpoint().unwrap();
        store.checkpoint().unwrap();
        images.push((device(&mut store).image().clone(), states.len()));
    }
    let (now, _) = images.pop().unwrap();
    let newest = states.last().unwrap().clone();
    let (mut back, mut refused) = (0, 0);
    for (old, count) in &images {
        for slot in [0, 1] {
            let mut one = now.clone();
            put_back(&mut one, old, slot);
            whole(&mut room, one, std::slice::from_ref(&newest));
        }
        let mut both = now.clone();
        put_back(&mut both, old, 0);
        put_back(&mut both, old, 1);
        let mut disk = SimDisk::from_image(both);
        match mount(&mut disk, room.memory()) {
            Ok((mut store, report)) => {
                // The log that followed the newer of the two may be there,
                // and pages of objects may be gone, and say so.
                back += 1;
                let took = common::holds(&mut store, &states[count - 1..]);
                assert_eq!(report.fell_back, None);
                let mut page = Box::new(Block::ZERO);
                let mut right = Box::new(Block::ZERO);
                for (id, (_, version)) in &took {
                    for n in 0..version.size.div_ceil(PAGE) {
                        match store.read_page(*id, n, &mut page) {
                            Ok(()) => {
                                version.page(n, &mut right);
                                assert!(page.0 == right.0);
                            }
                            Err(e) => assert_eq!((e, page.is_zero()), (Error::Checksum, true)),
                        }
                    }
                }
            }
            Err(e) => {
                refused += 1;
                assert_eq!((e, disk.calls().1), (Error::Corrupt, 0));
            }
        }
    }
    assert!(
        refused > 10 && back + refused == images.len(),
        "{back}, {refused}"
    );
}

// ---- A new lock ---------------------------------------------------------

/// A power cut at any write of a change of the lock and the genesis record.
/// Each root record that is whole has both old ones or both new ones, so
/// that one passphrase opens both, and so has what a mount takes.
#[test]
fn a_new_lock_and_its_genesis_record_change_together() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let old = (vec![1; 5000], LOCK);
    store.set_genesis(&old.0, None).unwrap();
    store.checkpoint().unwrap();
    device(&mut store).settle();
    let new = (vec![2; MAX_GENESIS], [0x5a; LOCK_LEN]);
    store.set_genesis(&new.0, Some(&new.1)).unwrap();
    let returned = device(&mut store).events();
    // A lock of zeros would be none, and nothing changes.
    let refused = store.set_genesis(b"x", Some(&[0; LOCK_LEN]));
    assert_eq!(
        (refused, store.genesis()),
        (Err(Error::Invalid), &new.0[..])
    );
    // What comes after keeps the lock.
    store.checkpoint().unwrap();
    let says = |image: &Image, slot: usize| {
        let root = plant::read(image, slot);
        let sound = root.check_opened(slot).is_ok();
        sound.then(|| (root.genesis().to_vec(), root.lock()))
    };
    let mut seen = [0; 2];
    let mut crashes = disk.crashes();
    loop {
        for loss in [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(3)] {
            let image = crashes.image(loss);
            let both = [says(&image, 0), says(&image, 1)];
            assert!(both.iter().any(Option::is_some));
            for one in both.iter().flatten() {
                assert!(*one == old || *one == new, "a lock without its record");
            }
            let mut disk = SimDisk::from_image(image);
            let (store, _) = mount(&mut disk, room.memory()).unwrap();
            let genesis = store.genesis().to_vec();
            let now = says(disk.image(), usize::from(both[1].is_some()));
            assert!(now.is_some());
            let took = usize::from(genesis == new.0);
            assert!(took == 1 || crashes.point() < returned);
            seen[took] += 1;
            for one in [says(disk.image(), 0), says(disk.image(), 1)] {
                let one = one.expect("a mount leaves two");
                assert!(one == old || one == new);
            }
        }
        if !crashes.advance() {
            break;
        }
    }
    assert!(seen[0] > 10 && seen[1] > 10, "{seen:?}");
}

// ---- One bad place ------------------------------------------------------

/// What is at a bad place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Bad {
    /// It can't be read.
    Unread,
    /// One of its bits flipped.
    Flipped,
    /// It is zeros, as in a copy that was made to get around it.
    Zeros,
}

/// How a volume does with it.
#[derive(PartialEq, Eq, Debug)]
enum Does {
    /// It has everything.
    All,
    /// It has what the last checkpoint had.
    Checkpoint,
    /// It has everything but the first page of the object `a`.
    AllButAPage(Error),
    /// It doesn't start.
    Refused(Error),
}

/// One bad place of each kind, in a volume with a tree of two levels, which
/// both root records lead to, and with a log. A place that can't be read
/// stops the volume, unless it is a page that a mount doesn't need. The way
/// around is a copy with zeros there. That helps with a root record and
/// with the log, and not with a node of the tree.
#[test]
fn one_bad_place() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    // No block of a root record is zeros.
    store.set_genesis(&[6; MAX_GENESIS], None).unwrap();
    let ids: Vec<_> = (1..=12).map(|n| common::object(n, [1; 5])).collect();
    for id in &ids {
        let mut calls = vec![Op::Create(*id, 9, 2 * PAGE), Op::Write(*id, 0, 1)];
        calls.extend((0x100..0x104).map(|a| Op::SetAttribute(*id, a, vec![7; 500])));
        calls.push(Op::Commit(vec![*id]));
        for op in calls {
            model.apply(&mut store, &op).unwrap();
        }
    }
    while store.work(99).unwrap() {}
    store.checkpoint().unwrap();
    store.checkpoint().unwrap();
    let at_checkpoint = model.committed();
    for op in [Op::Write(ids[3], 1, 2), Op::Commit(vec![ids[3]])] {
        model.apply(&mut store, &op).unwrap();
    }
    let all = model.committed();
    let image = disk.image().clone();

    let of = |slot| plant::read(&image, slot).fields();
    let newer = usize::from(of(1).generation > of(0).generation);
    assert_eq!(of(0).tree, of(1).tree);
    let tree = of(newer).tree.address;
    let nodes = plant::blocks(&image, tree);
    let leaf = nodes
        .iter()
        .find(|(b, node)| *node && *b != tree)
        .unwrap()
        .0;
    assert!(!NodeRef::new(&plant::open_node(&image, tree).unwrap()).is_leaf());
    // The page of the first object, which its leaf names.
    let page = nodes.iter().filter(|(_, node)| !node).find_map(|(b, _)| {
        let mut disk = SimDisk::from_image(image.clone());
        disk.break_block(*b);
        let (mut store, _) = mount(&mut disk, room.memory()).ok()?;
        let read = store.read_page(ids[0], 0, &mut Box::new(Block::ZERO));
        read.is_err().then_some(*b)
    });
    let log = plant::log_blocks(&image, newer);
    let [(first, block)] = &log[..] else {
        panic!("{} blocks", log.len());
    };
    let logged = LogRef::new(block);
    let next = logged.next_address();
    let [logged_page] = plant::pages(&logged)[..] else {
        panic!("one page");
    };

    use Bad::{Flipped, Unread, Zeros};
    use Does::{All, AllButAPage, Checkpoint, Refused};
    let media = || Refused(Error::Media);
    let damaged = || Refused(Error::Corrupt);
    let mut cases = vec![
        ("a node", tree, [media(), damaged(), damaged()]),
        ("a leaf", leaf, [media(), damaged(), damaged()]),
        ("the log", first.address, [media(), Checkpoint, Checkpoint]),
        (
            "a page of the log",
            logged_page,
            [media(), Checkpoint, Checkpoint],
        ),
        ("the log's next block", next, [media(), All, All]),
        (
            "a page of the tree",
            page.unwrap(),
            [
                AllButAPage(Error::Media),
                AllButAPage(Error::Checksum),
                AllButAPage(Error::Checksum),
            ],
        ),
    ];
    for i in 0..ROOT_BLOCKS {
        let block = SLOTS[newer] + i;
        cases.push(("the newer record", block, [media(), Checkpoint, Checkpoint]));
        let block = SLOTS[1 - newer] + i;
        cases.push(("the older record", block, [media(), All, All]));
    }
    for (what, block, does) in cases {
        for (bad, does) in [Unread, Flipped, Zeros].into_iter().zip(does) {
            let mut image = image.clone();
            match bad {
                Unread => {}
                Flipped => image.flip(block, 2000, 0x10),
                Zeros => image.set_block(block, &[0; BLOCK_SIZE]),
            }
            let mut disk = SimDisk::from_image(image);
            if bad == Unread {
                disk.break_block(block);
            }
            let mounted = mount(&mut disk, room.memory());
            let what = format!("{what}, {bad:?}");
            let (mut store, report) = match (mounted, &does) {
                (Ok(mounted), _) => mounted,
                (Err(e), Refused(why)) => {
                    assert_eq!((e, disk.calls().1), (*why, 0), "{what}");
                    continue;
                }
                (Err(e), _) => panic!("{what}: {e}"),
            };
            match does {
                All => drop(check(&mut store, &report, std::slice::from_ref(&all))),
                Checkpoint => {
                    let states = std::slice::from_ref(&at_checkpoint);
                    check(&mut store, &report, states);
                }
                AllButAPage(why) => one_page_is_gone(&mut store, &ids, why),
                Refused(_) => panic!("{what}: it mounted"),
            }
        }
    }
}

/// The first page of the first object says why it can't be read, and
/// nothing of it is given. Every other page is there, and so is that one
/// once it is written again.
fn one_page_is_gone<S: Source>(
    store: &mut Store<'_, &mut SimDisk, S>,
    ids: &[aspis_object_id::ObjectId],
    why: Error,
) {
    let mut page = Box::new(Block([0xee; BLOCK_SIZE]));
    let mut right = Box::new(Block::ZERO);
    assert_eq!(store.read_page(ids[0], 0, &mut page), Err(why));
    assert!(page.is_zero());
    fill(1, &mut right);
    for id in &ids[1..] {
        store.read_page(*id, 0, &mut page).unwrap();
        assert!(page.0 == right.0);
    }
    store.write_page(ids[0], 0, &right).unwrap();
    store.commit(&[ids[0]]).unwrap();
    store.read_page(ids[0], 0, &mut page).unwrap();
    assert!(page.0 == right.0);
}

/// Every page, node, log block and private part of a root record that a
/// store ever writes is sealed: in the histories of the other tests' kinds
/// too, with crashes and errors between.
#[test]
fn everything_that_was_written_is_sealed() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let shape = Shape {
        objects: 8,
        pages: 6,
        commits: 5,
    };
    let mut kinds: BTreeMap<Kind, u64> = BTreeMap::new();
    for seed in 0..runs(20) {
        let mut disk = empty(&mut room);
        let mut calls = Workload::new(seed, shape).with_sequences(12);
        let mut model = Model::default();
        ledger::record();
        let numbers = Numbers::new(Seeded::renewing(1 << 40 | seed, 20)).unwrap();
        disk.settle();
        let (mut store, _) = mount::mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
        for _ in 0..60 {
            let _ = model.apply(&mut store, &calls.next(&model));
        }
        let sealed = ledger::take();
        let written: Vec<_> = disk.written().collect();
        // One tag for each block that was written, of what was written: a
        // root record's four blocks have one.
        let found = scan::writes(&disk, &KEY, &VOLUME);
        assert_eq!(found.len(), sealed.len());
        let records = found.iter().filter(|(kind, _)| *kind == Kind::Root);
        assert_eq!(found.len() + 3 * records.count(), written.len());
        for ((kind, found), entry) in found.iter().zip(&sealed) {
            *kinds.entry(*kind).or_insert(0) += 1;
            assert!(*kind == Kind::Unknown || found == entry);
        }
    }
    // Pages that were written and changed again before anything named them.
    let unknown = kinds.remove(&Kind::Unknown).unwrap_or(0);
    assert!(
        kinds.len() == 5 && kinds.values().all(|n| *n >= 20),
        "{kinds:?}"
    );
    assert!(unknown < kinds[&Kind::Page], "{unknown}, {kinds:?}");
}
