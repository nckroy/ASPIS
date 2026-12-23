// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Volumes that open with their key and whose contents aren't what a store
//! writes. Mount refuses them without a panic, and reads no block of a tree
//! twice.

mod common;

use aspis_object_id::Uuid;
use aspis_store::{
    BLOCK_SIZE, Block, Error, Store,
    format::{
        Volume,
        key::{Key, MAX_SIZE, Part},
        log::{MAX_LOG_BLOCKS, Position},
        node::{CHILD_LEN, HEADER_LEN, NodeMut, NodeRef},
        pointer::Pointer,
        record::{COMMITTED, DELETED, NO_FLOOR, Value},
        root::{ROOT_LEN, SLOTS},
    },
    memory::MIN_FRAMES,
    mount::MountReport,
    reserve::Reservation,
    testing::{
        Image, Model, Op, Rng, Room, Seeded, Shape, SimDisk, TreeModel, Workload, audit, format,
        mount,
        objects::{check_volume, unfinished},
        plant,
        rig::mount_tree,
        runs,
    },
};

const BLOCKS: u64 = 2048;
const VOLUME: Volume = Volume {
    uuid: common::UUID,
    blocks: BLOCKS,
};
/// The head of every planted volume's log.
const LOG: u64 = 1000;

fn mounted(image: Image) -> Result<(), Error> {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::from_image(image);
    let result = mount(&mut disk, room.memory()).map(|_| ());
    let (reads, _, _) = disk.calls();
    assert!(reads <= 8 + BLOCKS, "{reads} reads");
    result
}

/// A volume whose only root record names what `tree` plants.
fn planted(tree: impl FnOnce(&mut Image) -> (Pointer, u8)) -> Image {
    let mut image = Image::new(BLOCKS);
    let root = tree(&mut image);
    plant::root(&mut image, VOLUME, 9, root, LOG, |_| {});
    image
}

fn key(i: u32) -> Key {
    Key::new(common::a(), Part::Attribute(0x100 + i), false)
}

/// A leaf of attributes, `each` octets a value, of generation 5. The first
/// leaf of a tree has the object's header.
fn leaf(image: &mut Image, address: u64, first: u32, count: u32, each: usize) -> Pointer {
    leaf_with(image, address, first, count, each, |_| {})
}

fn leaf_with(
    image: &mut Image,
    address: u64,
    first: u32,
    count: u32,
    each: usize,
    spoil: impl FnOnce(&mut [u8; BLOCK_SIZE]),
) -> Pointer {
    let fill = |node: &mut NodeMut<'_>| {
        if first == 0 {
            put_header(node, 0);
        }
        for i in first..first + count {
            node.put_record(&key(i), &Value::Attribute(&vec![1; each]))
                .unwrap();
        }
    };
    plant::node(image, &common::UUID, (0, address, 5), fill, spoil)
}

fn put_header(node: &mut NodeMut<'_>, size: u64) {
    let header = Value::Header(common::header(size, NO_FLOOR, 1, 0));
    let key = Key::new(common::a(), Part::Header, false);
    node.put_record(&key, &header).unwrap();
}

fn interior(
    image: &mut Image,
    level: u8,
    address: u64,
    children: &[(Key, Pointer)],
    spoil: impl FnOnce(&mut [u8; BLOCK_SIZE]),
) -> Pointer {
    let fill = |node: &mut NodeMut<'_>| {
        for (key, pointer) in children {
            node.put_child(key, pointer).unwrap();
        }
    };
    plant::node(image, &common::UUID, (level, address, 5), fill, spoil)
}

/// Two leaves of 10 values of 100 octets, at 200 and 201.
fn two_leaves(image: &mut Image) -> [(Key, Pointer); 2] {
    [
        (Key::MIN, leaf(image, 200, 0, 10, 100)),
        (key(10), leaf(image, 201, 10, 10, 100)),
    ]
}

/// A tree of two leaves whose root's octets `spoil` changes.
fn spoiled_root(spoil: impl FnOnce(&mut [u8; BLOCK_SIZE])) -> Image {
    planted(|image| {
        let children = two_leaves(image);
        (interior(image, 1, 202, &children, spoil), 1)
    })
}

#[track_caller]
fn refused(image: Image) {
    assert_eq!(mounted(image), Err(Error::Corrupt));
}

/// The octets of the pointer of a node's entry.
const fn child_at(index: usize) -> usize {
    HEADER_LEN + index * CHILD_LEN + Key::LEN
}

#[test]
fn an_honest_volume_mounts() {
    assert_eq!(mounted(spoiled_root(|_| {})), Ok(()));
}

#[test]
fn cycles_and_shared_blocks() {
    // A node that names itself, and one that names its parent.
    refused(spoiled_root(|o| {
        o[child_at(1)..child_at(1) + 8].copy_from_slice(&202_u64.to_be_bytes());
    }));
    refused(planted(|image| {
        let fill = |up: u64| {
            let mut children = vec![(Key::MIN, Pointer::unwritten(up, 5))];
            children.extend((1..12).map(|i| (key(i), Pointer::unwritten(300 + u64::from(i), 5))));
            children
        };
        let below = interior(image, 1, 201, &fill(200), |_| {});
        let children = [(Key::MIN, below), (key(50), Pointer::unwritten(400, 5))];
        (interior(image, 2, 200, &children, |_| {}), 2)
    }));
    // One child under two bounds.
    refused(planted(|image| {
        let [(low, first), _] = two_leaves(image);
        let children = [(low, first), (key(10), first)];
        (interior(image, 1, 202, &children, |_| {}), 1)
    }));
}

/// A volume with one leaf that has a header and these pages.
fn pages(size: u64, pages: &[(u64, u64)]) -> Image {
    planted(|image| {
        let fill = |node: &mut NodeMut<'_>| {
            put_header(node, size);
            for &(page, address) in pages {
                let key = Key::new(common::a(), Part::Page(page), false);
                let value = Value::Page(common::pointer(address, 5, 1));
                node.put_record(&key, &value).unwrap();
            }
        };
        let place = (0, 200, 5);
        let p = plant::node(image, &common::UUID, place, fill, |_| {});
        (p, 0)
    })
}

#[test]
fn pages_that_are_something_else() {
    assert_eq!(mounted(pages(8192, &[(0, 300), (1, 301)])), Ok(()));
    // The same block twice, the leaf itself, the log, and past the end.
    refused(pages(8192, &[(0, 300), (1, 300)]));
    refused(pages(8192, &[(0, 200)]));
    refused(pages(8192, &[(0, LOG)]));
    refused(pages(8192, &[(0, BLOCKS)]));
    refused(pages(8192, &[(0, (1 << 40) - 1)]));
    // Past the object's end.
    refused(pages(8192, &[(2, 300)]));
    assert_eq!(mounted(pages(8193, &[(2, 300)])), Ok(()));
}

#[test]
fn addresses_and_sizes_near_the_end_of_u64() {
    for address in [0, 1, 127, BLOCKS, 1 << 40, 1 << 63, u64::MAX - 1, u64::MAX] {
        refused(spoiled_root(|o| {
            o[child_at(0)..child_at(0) + 8].copy_from_slice(&address.to_be_bytes());
        }));
        // The root record's tree, log, and number of blocks.
        for at in [112, 176, 64] {
            if at == 64 && address == BLOCKS {
                continue;
            }
            let mut image = spoiled_root(|_| {});
            patch_root(&mut image, 1, |o| {
                o[at..at + 8].copy_from_slice(&address.to_be_bytes());
            });
            refused(image);
        }
    }
    for size in [(1 << 48) + 1, 1 << 63, u64::MAX] {
        for at in [0, 8] {
            // The size and the floor of the leaf's header.
            let at = HEADER_LEN + Key::LEN + 4 + at;
            let image = planted(|image| {
                let p = leaf_with(image, 200, 0, 10, 100, |o| {
                    o[at..at + 8].copy_from_slice(&size.to_be_bytes());
                });
                (p, 0)
            });
            // No floor is what a committed header must have.
            let no_floor = at == HEADER_LEN + Key::LEN + 12 && size == NO_FLOOR;
            assert_eq!(
                mounted(image),
                if no_floor {
                    Ok(())
                } else {
                    Err(Error::Corrupt)
                }
            );
        }
    }
    for generation in [1_u64 << 63, u64::MAX] {
        let mut image = spoiled_root(|_| {});
        patch_root(&mut image, 1, |o| {
            o[56..64].copy_from_slice(&(generation | 1).to_be_bytes());
            o[168..176].copy_from_slice(&(generation | 1).to_be_bytes());
        });
        refused(image);
    }
}

fn patch_root(image: &mut Image, slot: usize, patch: impl FnOnce(&mut [u8; ROOT_LEN])) {
    let mut root = plant::read(image, slot);
    patch(root.octets_mut());
    plant::write(image, slot, &mut root);
}

#[test]
fn a_volume_larger_than_its_device() {
    let mut image = spoiled_root(|_| {});
    let more = BLOCKS + 1;
    patch_root(&mut image, 1, |o| {
        o[64..72].copy_from_slice(&more.to_be_bytes());
    });
    refused(image);
}

#[test]
fn wrong_levels() {
    // A leaf two levels below its parent, and one that is the root of a
    // tree said to be higher.
    refused(planted(|image| {
        let children = two_leaves(image);
        (interior(image, 2, 202, &children, |_| {}), 2)
    }));
    for level in [0, 2, 11, 12, 255] {
        let mut image = spoiled_root(|_| {});
        patch_root(&mut image, 1, |o| o[160] = level);
        refused(image);
    }
    refused(planted(|image| (leaf(image, 200, 0, 10, 100), 1)));
}

#[test]
fn wrong_orders_ranges_and_counts() {
    // The second and third record of a leaf, swapped.
    let len = 48 + 100;
    let second = HEADER_LEN + 48 + 64;
    refused(planted(|image| {
        let p = leaf_with(image, 200, 0, 10, 100, |o| {
            let third: [u8; 148] = o[second + len..second + 2 * len].try_into().unwrap();
            o.copy_within(second..second + len, second + len);
            o[second..second + len].copy_from_slice(&third);
        });
        (p, 0)
    }));
    // A count and a length that the entries don't have.
    for (at, value) in [(34, 10_u16), (34, 12), (34, 0xffff), (36, 1), (36, 4033)] {
        refused(planted(|image| {
            let p = leaf_with(image, 200, 0, 10, 100, |o| {
                o[at..at + 2].copy_from_slice(&value.to_be_bytes());
            });
            (p, 0)
        }));
    }
    // A child with a key below its bound, and one with a key past the next
    // child's.
    for bound in [11, 9] {
        refused(planted(|image| {
            let [first, (_, second)] = two_leaves(image);
            let children = [first, (key(bound), second)];
            (interior(image, 1, 202, &children, |_| {}), 1)
        }));
    }
    // A root that doesn't start at the least key.
    refused(planted(|image| {
        let [(_, first), second] = two_leaves(image);
        let low = Key::new(common::a(), Part::Header, false);
        (interior(image, 1, 202, &[(low, first), second], |_| {}), 1)
    }));
}

#[test]
fn nodes_that_are_too_empty() {
    // 6 values of 100 octets are 888, less than a quarter.
    refused(planted(|image| {
        let children = [
            (Key::MIN, leaf(image, 200, 0, 10, 100)),
            (key(10), leaf(image, 201, 10, 6, 100)),
        ];
        (interior(image, 1, 202, &children, |_| {}), 1)
    }));
    refused(planted(|image| {
        let [first, _] = two_leaves(image);
        (interior(image, 1, 202, &[first], |_| {}), 1)
    }));
    refused(planted(|image| {
        let children = two_leaves(image);
        let below = interior(image, 1, 202, &children, |_| {});
        let other = interior(image, 1, 203, &children, |_| {});
        let children = [(Key::MIN, below), (key(90), other)];
        (interior(image, 2, 204, &children, |_| {}), 2)
    }));
}

#[test]
fn nodes_of_elsewhere() {
    // Another address and another generation.
    for at in [63, 47] {
        refused(planted(|image| {
            let children = [
                (Key::MIN, leaf(image, 200, 0, 10, 100)),
                (key(10), leaf_with(image, 201, 10, 10, 100, |o| o[at] ^= 1)),
            ];
            (interior(image, 1, 202, &children, |_| {}), 1)
        }));
    }
    // Another volume, which no octet of the node says.
    refused(planted(|image| {
        let fill = |node: &mut NodeMut<'_>| put_header(node, 0);
        let other = Uuid::from_octets([9; 16]);
        (plant::node(image, &other, (0, 200, 5), fill, |_| {}), 0)
    }));
    // A node younger than its parent, and one younger than the root record.
    for birth in [6_u64, 9, 10, u64::MAX] {
        refused(spoiled_root(|o| {
            o[child_at(1) + 8..child_at(1) + 16].copy_from_slice(&birth.to_be_bytes());
        }));
    }
    refused(planted(|image| {
        let fill = |node: &mut NodeMut<'_>| put_header(node, 0);
        let place = (0, 200, 10);
        let mut p = plant::node(image, &common::UUID, place, fill, |_| {});
        p.birth = 9;
        (p, 0)
    }));
}

/// Records without the headers they belong to.
#[test]
fn records_of_no_object() {
    let volume = |records: &[(Part, bool, Value<'_>)]| {
        planted(|image| {
            let fill = |node: &mut NodeMut<'_>| {
                for (part, working, value) in records {
                    let key = Key::new(common::b(), *part, *working);
                    node.put_record(&key, value).unwrap();
                }
            };
            let p = plant::node(image, &common::UUID, (0, 200, 5), fill, |_| {});
            (p, 0)
        })
    };
    let header = |pages: u64, flags| {
        let size = pages * BLOCK_SIZE as u64;
        (
            Part::Header,
            flags != u32::MAX,
            Value::Header(common::header(
                size,
                NO_FLOOR,
                1,
                flags * u32::from(flags < 4),
            )),
        )
    };
    let committed = |pages| header(pages, u32::MAX);
    let page = |n, working| {
        (
            Part::Page(n),
            working,
            Value::Page(common::pointer(300, 5, 1)),
        )
    };
    let name = |working| (Part::Attribute(0x100), working, Value::Attribute(b"x"));

    refused(volume(&[name(false)]));
    refused(volume(&[page(0, false)]));
    refused(volume(&[name(true)]));
    refused(volume(&[committed(1), name(true)]));
    refused(volume(&[committed(1), header(1, 0), page(1, true)]));
    refused(volume(&[page(0, false), header(1, 0)]));
    refused(volume(&[committed(1), page(1, false), header(2, 0)]));
    // A new object that nobody committed, and one that is being promoted.
    for whole in [
        &[header(1, 0), page(0, true), name(true)][..],
        &[page(1, false), name(false), header(2, COMMITTED)],
        &[committed(1), page(1, false), header(2, COMMITTED)],
        &[page(9, false), header(0, COMMITTED | DELETED)],
    ] {
        assert_eq!(mounted(volume(whole)), Ok(()));
    }
}

/// Objects that reserve more than the volume has: no honest writer made
/// them, and nothing could keep a promise to them.
#[test]
fn objects_larger_than_the_volume() {
    let volume = |sizes: &[u64], flags: u32| {
        planted(|image| {
            let fill = |node: &mut NodeMut<'_>| {
                for (i, size) in sizes.iter().enumerate() {
                    let id = common::object(1 + i as u64, [1; 5]);
                    let key = Key::new(id, Part::Header, flags != 0);
                    let header = common::header(*size, NO_FLOOR, 1, flags);
                    node.put_record(&key, &Value::Header(header)).unwrap();
                }
            };
            let p = plant::node(image, &common::UUID, (0, 200, 5), fill, |_| {});
            (p, 0)
        })
    };
    let page = BLOCK_SIZE as u64;
    for flags in [0, COMMITTED, COMMITTED | DELETED] {
        let most = Reservation::object(0).available(BLOCKS);
        assert_eq!(mounted(volume(&[most * page], flags)), Ok(()));
        refused(volume(&[(most + 1) * page], flags));
        refused(volume(&[most * page / 2, most * page], flags));
        refused(volume(&[MAX_SIZE], flags));
        refused(volume(&[MAX_SIZE; 30], flags));
    }
}

/// What a mount makes of working versions that no honest writer left.
#[test]
fn working_versions_of_a_hostile_volume() {
    let id = common::b();
    let page = |n, working, address| {
        let pointer = Value::Page(common::pointer(address, 5, 1));
        (Key::new(id, Part::Page(n), working), pointer)
    };
    let header = |working, pages: u64, floor, commits, flags| {
        let size = pages * BLOCK_SIZE as u64;
        let header = Value::Header(common::header(size, floor, commits, flags));
        (Key::new(id, Part::Header, working), header)
    };
    let gone = |working| {
        let key = Key::new(id, Part::Attribute(0x100), working);
        (key, Value::Tombstone)
    };
    let promoted = |records: &[(Key, Value<'_>)]| {
        let image = planted(|image| {
            let fill = |node: &mut NodeMut<'_>| {
                for (key, value) in records {
                    node.put_record(key, value).unwrap();
                }
            };
            let p = plant::node(image, &common::UUID, (0, 200, 5), fill, |_| {});
            (p, 0)
        });
        let mut room = Room::new(BLOCKS, MIN_FRAMES);
        let mut disk = SimDisk::from_image(image);
        let (mut store, _) = mount(&mut disk, room.memory())?;
        let found = check_volume(&mut store);
        let stat = store.stat(id, 9).ok();
        mounts_again(&mut room, disk);
        Ok((stat.map(|s| s.commits), found.records.len()))
    };
    // A count of commits at its end stays there.
    let last = [header(true, 1, NO_FLOOR, u64::MAX, COMMITTED)];
    assert_eq!(promoted(&last), Ok((Some(u64::MAX), 1)));
    // The removal of an attribute that isn't there.
    let nothing = [header(true, 1, NO_FLOOR, 0, COMMITTED), gone(true)];
    assert_eq!(promoted(&nothing), Ok((Some(1), 1)));
    // A floor past every page, and one below some that are there.
    let far = [header(false, 2, NO_FLOOR, 1, 0), page(1, false, 300)];
    for (floor, records) in [(1 << 36, 2), (2, 2), (1, 1), (0, 1)] {
        let mut all = far.to_vec();
        all.push(header(true, 2, floor, 1, COMMITTED));
        assert_eq!(promoted(&all), Ok((Some(2), records)));
    }
    // A shrink whose floor is missing, or past the new end: a promotion
    // would leave the committed pages there. That takes no page to be
    // there: only the sizes count in a log.
    let long = [header(false, 10, NO_FLOOR, 1, 0), page(9, false, 300)];
    for flags in [0, COMMITTED] {
        for floor in [NO_FLOOR, 2, 9, 10] {
            let mut all = long.to_vec();
            all.push(header(true, 1, floor, 1, flags));
            assert_eq!(promoted(&all), Err(Error::Corrupt), "{floor}, {flags}");
        }
        for floor in [0, 1] {
            let mut all = long.to_vec();
            all.push(header(true, 1, floor, 1, flags));
            let (commits, records) = [(1, 2), (2, 1)][flags as usize];
            let want = Ok((Some(commits), records));
            assert_eq!(promoted(&all), want, "{floor}, {flags}");
        }
    }
    // Once the pages are gone, so is the floor, before the header is.
    let gone_already = [
        header(false, 10, NO_FLOOR, 1, 0),
        page(0, false, 300),
        header(true, 1, NO_FLOOR, 1, COMMITTED),
    ];
    assert_eq!(promoted(&gone_already), Ok((Some(2), 2)));
    // A deletion with pages past every size.
    let deleted = [
        page(9, false, 300),
        header(true, 0, 0, 1, COMMITTED | DELETED),
        page(70, true, 301),
    ];
    // One past the end of a working version is refused, deleted or not.
    assert_eq!(promoted(&deleted), Err(Error::Corrupt));
    assert_eq!(promoted(&deleted[..2]), Ok((None, 0)));
    // The same of what nobody committed.
    let new = [header(true, 3, 1, 0, 0), page(2, true, 300), gone(true)];
    assert_eq!(promoted(&new), Ok((None, 0)));
    let new = [header(true, 3, 1, 0, DELETED), page(2, true, 300)];
    assert_eq!(promoted(&new), Ok((None, 0)));
}

/// Mounts a volume that a mount took, as that left it and after two more
/// checkpoints, when neither root record is the damaged one's.
fn mounts_again(room: &mut Room, disk: SimDisk) {
    let mut disk = disk;
    for _ in 0..2 {
        disk.settle();
        let (mut store, report) = mount(&mut disk, room.memory()).expect("another mount");
        assert_eq!((report.fell_back, report.finished), (None, 0));
        check_volume(&mut store);
        store.checkpoint().unwrap();
        store.checkpoint().unwrap();
    }
}

/// Reads, changes, commits and deletes the objects of a volume that a mount
/// took. Returns how many pages were refused.
fn every_object_works(store: &mut Store<'_, &mut SimDisk, Seeded>, rng: &mut Rng) -> u64 {
    let mut wrong = 0;
    check_volume(store);
    let (mut after, mut block) = (None, Box::new(Block::ZERO));
    while let Some((id, stat)) = store.next_object(after).unwrap() {
        after = Some(id);
        for page in 0..(stat.size / BLOCK_SIZE as u64).min(30) {
            let read = store.read_page(id, page, &mut block);
            assert!(matches!(read, Ok(()) | Err(Error::Checksum)));
            wrong += u64::from(read.is_err());
        }
        if stat.size > 0 {
            store.write_page(id, 0, &block).unwrap();
        }
        // Growing may have to read a damaged page.
        let grown = store.resize(id, stat.size.saturating_add(5));
        let grown = grown.err();
        let known = [Error::Checksum, Error::NoSpace, Error::Invalid];
        assert!(grown.is_none_or(|e| known.contains(&e)), "{grown:?}");
        store.resize(id, stat.size / 2).unwrap();
        store.commit(&[id]).unwrap();
        if rng.one_in(2) {
            store.delete(id).unwrap();
            store.commit(&[id]).unwrap();
        }
    }
    while store.work(1000).unwrap() {}
    check_volume(store);
    wrong
}

/// Any damage to what is inside a real volume of objects, some with working
/// versions, which is sealed again after: whatever a mount takes, every object
/// can be read, changed, committed and deleted, or says why not.
#[test]
fn any_damage_inside_objects() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), common::UUID).unwrap();
    let shape = Shape {
        objects: 25,
        pages: 20,
        commits: 12,
    };
    let (mut model, mut calls) = (Model::default(), Workload::new(6, shape));
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    for _ in 0..1200 {
        let op = match calls.next(&model) {
            Op::Work(_) => Op::Checkpoint,
            op => op,
        };
        let _ = model.apply(&mut store, &op);
    }
    for op in unfinished(&model, 6) {
        model.apply(&mut store, &op).unwrap();
    }
    let found = check_volume(&mut store);
    let working = found.totals.working;
    let promoting = store.info().promoting;
    assert!(working >= 12 && promoting >= 6, "{working}, {promoting}");
    let slot = (store.info().generation & 1) as usize;
    let whole = disk.image().clone();
    // The live tree's: damage to any other changes nothing.
    let leaves: Vec<u64> = found
        .blocks
        .iter()
        .copied()
        .filter(|&b| {
            let node = plant::open_node(&whole, b);
            node.is_some_and(|n| NodeRef::new(&n).is_leaf() && NodeRef::new(&n).count() > 0)
        })
        .collect();

    let (mut taken, mut refused, mut wrong) = (0, 0, 0);
    for seed in 0..runs(1500) {
        let mut rng = Rng::new(seed);
        let mut image = whole.clone();
        image.set_block((1 - slot as u64) * 64, &[0; BLOCK_SIZE]);
        let leaf = leaves[rng.below(leaves.len() as u64) as usize];
        let mut block = *plant::open_node(&image, leaf).unwrap();
        let records: Vec<(usize, usize)> = {
            // Where each record's value is.
            let mut at = HEADER_LEN;
            let node = NodeRef::new(&block);
            let lens = (0..node.count()).map(|i| NodeRef::record_len(&node.record(i).unwrap().1));
            lens.map(|len| {
                at += len;
                (at - len, len)
            })
            .collect()
        };
        for _ in 0..1 + rng.below(2) {
            let (start, len) = records[rng.below(records.len() as u64) as usize];
            let part = if rng.one_in(2) { 32..44 } else { 48..len };
            let at = start + part.start + rng.below(part.len().max(1) as u64) as usize;
            let new = [rng.draw() as u8, rng.below(4) as u8, block[at] ^ 1];
            block[at.min(BLOCK_SIZE - 1)] = new[rng.below(3) as usize];
        }
        plant::change(&mut image, |inside| inside.set_block(leaf, &block));
        let mut disk = SimDisk::from_image(image);
        let Ok((store, _)) = mount(&mut disk, room.memory()) else {
            refused += 1;
            continue;
        };
        taken += 1;
        // As the mount left it: the calls below may promote what is wrong.
        let after = store.into_device().image().clone();
        mounts_again(&mut room, SimDisk::from_image(after));
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        wrong += every_object_works(&mut store, &mut rng);
        mounts_again(&mut room, disk);
    }
    assert!(
        taken > 200 && refused > 200 && wrong > 60,
        "{taken} taken, {refused} refused, {wrong} wrong pages"
    );
}

/// A volume of one object, with its page at 300, whose log is what `write`
/// makes of it. What a mount says of it.
fn logged(
    records: &[(Key, Value<'_>)],
    write: impl FnOnce(&mut Image, Position),
) -> Result<MountReport, Error> {
    let mut image = planted(|image| {
        let fill = |node: &mut NodeMut<'_>| {
            for (key, value) in records {
                node.put_record(key, value).unwrap();
            }
        };
        let p = plant::node(image, &common::UUID, (0, 200, 5), fill, |_| {});
        (p, 0)
    });
    // Generation 9 is slot 1's.
    let head = plant::read(&image, 1).log();
    write(&mut image, head);
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::from_image(image);
    let (mut store, report) = mount(&mut disk, room.memory())?;
    check_volume(&mut store);
    let after = store.into_device().image().clone();
    mounts_again(&mut room, SimDisk::from_image(after));
    let (mut store, _) = mount(&mut disk, room.memory())?;
    every_object_works(&mut store, &mut Rng::new(1));
    mounts_again(&mut room, disk);
    Ok(report)
}

/// Writes a transaction of one block, and gives the next one's position.
fn transaction(
    image: &mut Image,
    at: &Position,
    next: u64,
    records: &[(Key, Value<'_>)],
) -> Position {
    plant::log_block(image, &common::UUID, at, next, |writer| {
        for (key, value) in records {
            writer.record(key, value).unwrap();
        }
    })
}

/// Logs that no honest writer makes, sealed as they should be. A transaction
/// that takes a block which something else has isn't taken, and one that
/// can't be true ends the mount.
#[test]
fn logs_that_no_commit_wrote() {
    let id = common::a();
    let header = |pages: u64, flags| {
        let size = pages * BLOCK_SIZE as u64;
        let key = Key::new(id, Part::Header, flags != 0);
        let header = common::header(size, NO_FLOOR, 1, flags);
        (key, Value::Header(header))
    };
    // Writes a page of zeros, and names it.
    let page = |image: &mut Image, n: u64, address: u64, birth: u64, working| {
        let key = Key::new(id, Part::Page(n), working);
        let zeros = [0; BLOCK_SIZE];
        let pointer = plant::page(image, &common::UUID, &key, (address, birth), &zeros);
        (key, Value::Page(pointer))
    };
    // Names a block without a change to it.
    let named = |n: u64, address: u64| {
        let key = Key::new(id, Part::Page(n), true);
        (key, Value::Page(common::pointer(address, 5, 1)))
    };
    // The one page that every volume here has.
    let mut written = Image::new(BLOCKS);
    let (_, first) = page(&mut written, 0, 300, 5, true);
    let first = |working| (Key::new(id, Part::Page(0), working), first);
    let tree = [header(2, 0), first(false)];
    let logged = |tree: &[(Key, Value<'_>)], write: &dyn Fn(&mut Image, Position)| {
        logged(tree, |image, head| {
            image.set_block(300, written.block(300));
            write(image, head);
        })
    };
    let commit = header(2, COMMITTED);
    let of = |report: Result<MountReport, Error>| report.map(|r| (r.replayed, r.cut));

    // An honest one.
    let honest = logged(&tree, &|image, head| {
        let page = page(image, 0, 301, 10, true);
        transaction(image, &head, 1001, &[commit, page]);
    });
    assert_eq!(of(honest), Ok((1, None)));

    // The second's next block is the first, and then a node of the tree.
    for next in [LOG, 200] {
        let bad = logged(&tree, &|image, head| {
            let second = transaction(image, &head, 1001, &[commit]);
            transaction(image, &second, next, &[commit]);
        });
        assert_eq!(of(bad), Ok((1, Some(Error::Corrupt))), "{next}");
    }
    // A page that is a node, one that the object has, and the log's head.
    for taken in [200, 300, 1000] {
        let bad = logged(&tree, &|image, head| {
            let page = named(0, taken);
            transaction(image, &head, 1001, &[commit, page]);
        });
        assert_eq!(of(bad), Ok((0, Some(Error::Corrupt))), "{taken}");
    }
    // Two pages in one block, and one that a transaction before it has.
    let twice = logged(&tree, &|image, head| {
        let pages = [page(image, 0, 301, 10, true), named(1, 301)];
        transaction(image, &head, 1001, &[commit, pages[0], pages[1]]);
    });
    assert_eq!(of(twice), Ok((0, Some(Error::Corrupt))));
    let again = logged(&tree, &|image, head| {
        let page = page(image, 0, 301, 10, true);
        let second = transaction(image, &head, 1001, &[commit, page]);
        transaction(image, &second, 1002, &[commit, page]);
    });
    assert_eq!(of(again), Ok((1, Some(Error::Corrupt))));
    // The same through the tree's working version, which is promoted first.
    let promoting = [header(2, 0), header(2, COMMITTED), first(true)];
    let again = logged(&promoting, &|image, head| {
        let page = first(true);
        transaction(image, &head, 1001, &[commit, page]);
    });
    assert_eq!(of(again), Err(Error::Corrupt));
    // Dropped, and then needed after all: a commit does that.
    let changed = [
        header(2, 0),
        (
            commit.0,
            Value::Header(common::header(8192, NO_FLOOR, 1, 0)),
        ),
        first(true),
    ];
    let honest = logged(&changed, &|image, head| {
        let page = first(true);
        transaction(image, &head, 1001, &[commit, page]);
    });
    assert_eq!(of(honest), Ok((1, None)));

    // A shrink without a floor, or with one past the new end, whether the
    // pages that it would leave are there or not.
    for floor in [NO_FLOOR, 2] {
        let short = common::header(BLOCK_SIZE as u64, floor, 1, COMMITTED);
        let bad = logged(&tree, &|image, head| {
            transaction(image, &head, 1001, &[(commit.0, Value::Header(short))]);
        });
        assert_eq!(of(bad), Err(Error::Corrupt), "{floor}");
    }
    let short = common::header(BLOCK_SIZE as u64, 1, 1, COMMITTED);
    let honest = logged(&tree, &|image, head| {
        transaction(image, &head, 1001, &[(commit.0, Value::Header(short))]);
    });
    assert_eq!(of(honest), Ok((1, None)));

    // An object larger than the volume.
    let large = logged(&tree, &|image, head| {
        transaction(image, &head, 1001, &[header(1 << 30, COMMITTED)]);
    });
    assert_eq!(of(large), Err(Error::Corrupt));
    // A mark for nobody.
    let nobody = logged(&tree, &|image, head| {
        plant::log_block(image, &common::UUID, &head, 1001, |writer| {
            writer.counter(&common::AUTHORITY, 5).unwrap();
        });
    });
    assert_eq!(of(nobody), Err(Error::Corrupt));
    // A mark that is lower than the one before it doesn't bring numbers
    // back.
    let mut image = planted(|image| (leaf(image, 200, 0, 0, 0), 0));
    let mut root = plant::read(&image, 1);
    root.set_mark(&common::AUTHORITY, 1 << 40).unwrap();
    plant::write(&mut image, 1, &mut root);
    plant::log_block(&mut image, &common::UUID, &root.log(), 1001, |writer| {
        writer.counter(&common::AUTHORITY, 70_000).unwrap();
    });
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::from_image(image);
    let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!((report.replayed, report.cut), (1, None));
    let (first, _) = store.reserve_block(&common::AUTHORITY, 1).unwrap();
    assert!(first > 1 << 40, "{first}");

    // As many blocks as a log has, and then nothing more is read.
    let full = logged(&tree, &|image, head| {
        let mut at = head;
        for n in 1..=MAX_LOG_BLOCKS {
            at = transaction(image, &at, LOG + n, &[commit]);
        }
    });
    assert_eq!(of(full), Ok((MAX_LOG_BLOCKS, None)));
}

/// Any damage to what is inside a real log, which is sealed again after: whatever
/// a mount takes, every object works, or says why not.
#[test]
fn any_damage_inside_a_log() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), common::UUID).unwrap();
    let shape = Shape {
        objects: 8,
        pages: 8,
        commits: 5,
    };
    let (mut model, mut calls) = (Model::default(), Workload::new(6, shape));
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    let authority = Uuid::from_octets([1; 16]);
    store.add_authority(&authority).unwrap();
    model.issued.insert(authority, 0);
    for n in 0..160 {
        let op = match calls.next(&model) {
            Op::Checkpoint if n > 40 => Op::Reserve(authority, 9),
            Op::Work(_) if n > 40 => Op::Work(1),
            op => op,
        };
        let _ = model.apply(&mut store, &op);
    }
    let slot = (store.info().generation & 1) as usize;
    let whole = disk.image().clone();
    let whole_inside = plant::inside(&whole);
    let log: Vec<u64> = plant::log(&whole, slot).iter().map(|p| p.address).collect();
    assert!(log.len() > 10, "{} blocks", log.len());

    let (mut taken, mut cut, mut refused, mut wrong) = (0, 0, 0, 0);
    for seed in 0..runs(1500) {
        let mut rng = Rng::new(seed);
        let mut image = whole.clone();
        for block in SLOTS[1 - slot]..SLOTS[1 - slot] + 4 {
            image.set_block(block, &[0; BLOCK_SIZE]);
        }
        plant::change(&mut image, |inside| {
            for _ in 0..1 + rng.below(2) {
                let address = log[rng.below(log.len() as u64) as usize];
                let mut block = *inside.block(address);
                // The length before any damage, which may already be another.
                let length = &whole_inside.block(address)[20..22];
                let used = usize::from(u16::from_be_bytes([length[0], length[1]]));
                let at = match rng.below(8) {
                    // The flags, the counts, and the next block's address.
                    0 => 16 + rng.below(6) as usize,
                    1 => 48 + rng.below(8) as usize,
                    _ => 64 + rng.below(used as u64) as usize,
                };
                let near = log[rng.below(log.len() as u64) as usize] as u8;
                let new = [rng.draw() as u8, rng.below(4) as u8, block[at] ^ 1, near];
                block[at] = new[rng.below(4) as usize];
                inside.set_block(address, &block);
            }
        });
        let mut disk = SimDisk::from_image(image);
        let Ok((store, report)) = mount(&mut disk, room.memory()) else {
            refused += 1;
            continue;
        };
        taken += 1;
        cut += u64::from(report.cut.is_some());
        let after = store.into_device().image().clone();
        mounts_again(&mut room, SimDisk::from_image(after));
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        wrong += every_object_works(&mut store, &mut rng);
        mounts_again(&mut room, disk);
    }
    let seen = (taken, cut, refused, wrong);
    assert!(taken > 700 && cut > 400 && refused > 3, "{seen:?}");
    // Mount read each page that it took from the log.
    assert_eq!(wrong, 0);
}

/// Any damage to what is inside the nodes of a real volume, which are sealed
/// again after: a mount that takes it leaves a volume that works.
#[test]
fn any_damage_inside_nodes() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), common::UUID).unwrap();
    let mut model = TreeModel::new(4);
    let (mut engine, _) = mount_tree(&mut disk, room.memory()).unwrap();
    for _ in 0..1200 {
        engine.ensure(65).unwrap();
        model.step(&mut engine, 15).unwrap();
    }
    engine.checkpoint().unwrap();
    let slot = (engine.generation() & 1) as usize;
    let whole = disk.image().clone();
    let nodes: Vec<u64> = whole
        .written()
        .filter(|&b| b >= 128 && plant::open_node(&whole, b).is_some())
        .collect();
    assert!(nodes.len() > 20);

    let (mut taken, mut refused) = (0, 0);
    for seed in 0..runs(1500) {
        let mut rng = Rng::new(seed);
        let mut image = whole.clone();
        // Without the other root record, there is nothing to go back to.
        image.set_block((1 - slot as u64) * 64, &[0; BLOCK_SIZE]);
        plant::change(&mut image, |inside| {
            for _ in 0..1 + rng.below(3) {
                let node = nodes[rng.below(nodes.len() as u64) as usize];
                let mut block = *inside.block(node);
                let start = if rng.one_in(3) { 64 } else { BLOCK_SIZE as u64 };
                let at = rng.below(start) as usize;
                match rng.below(4) {
                    0 => block[at] = rng.draw() as u8,
                    1 => block[at] ^= 1 << rng.below(8),
                    2 => {
                        // An integer that is one in this volume, or near the end.
                        let n = [rng.below(BLOCKS), rng.draw(), u64::MAX, 1 << 40];
                        let n = n[rng.below(4) as usize].to_be_bytes();
                        let at = at.min(BLOCK_SIZE - 8);
                        block[at..at + 8].copy_from_slice(&n);
                    }
                    _ => {
                        let from = *inside.block(nodes[rng.below(nodes.len() as u64) as usize]);
                        block[at..].copy_from_slice(&from[at..]);
                    }
                }
                inside.set_block(node, &block);
            }
        });
        if rng.one_in(8) {
            let at = rng.below(200) as usize;
            let octet = rng.draw() as u8;
            patch_root(&mut image, slot, |o| o[at] = octet);
        }
        let mut disk = SimDisk::from_image(image);
        let mut ok = false;
        if let Ok((mut engine, _)) = mount_tree(&mut disk, room.memory()) {
            audit(&mut engine).unwrap();
            for i in 0..20 {
                let key = Key::new(common::b(), Part::Attribute(0x100 + i), true);
                let tree = engine.tree();
                tree.insert_or_replace(&key, &Value::Attribute(&[3; 400]))
                    .unwrap();
            }
            engine.checkpoint().unwrap();
            audit(&mut engine).unwrap();
            ok = true;
        }
        assert!(disk.calls().0 <= 3 * BLOCKS);
        *(if ok { &mut taken } else { &mut refused }) += 1;
    }
    assert!(
        taken > 50 && refused > 500,
        "{taken} taken, {refused} refused"
    );
}

/// A node that was right in the newer root record's tree isn't taken for
/// one that the older record names wrongly.
#[test]
fn a_fallback_checks_every_node_again() {
    let image = |birth: u64| {
        let mut image = Image::new(BLOCKS);
        let [first, (bound, mut second)] = two_leaves(&mut image);
        second.seal.tag[0] ^= 1;
        let newer = interior(&mut image, 1, 202, &[first, (bound, second)], |_| {});
        plant::root(&mut image, VOLUME, 9, (newer, 1), LOG, |_| {});
        let older = Pointer { birth, ..first.1 };
        plant::root(&mut image, VOLUME, 8, (older, 0), LOG + 1, |_| {});
        image
    };
    assert_eq!(mounted(image(5)), Ok(()));
    refused(image(4));
}

#[test]
fn another_volumes_older_record_is_left_alone() {
    // The older slot has a volume of another UUID: nothing of it is held.
    let mut image = spoiled_root(|_| {});
    let other = Volume {
        uuid: Uuid::from_octets([9; 16]),
        blocks: BLOCKS,
    };
    let p = Pointer::unwritten(500, 5);
    plant::root(&mut image, other, 8, (p, 0), 501, |_| {});
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::from_image(image);
    let (mut engine, report) = mount_tree(&mut disk, room.memory()).unwrap();
    assert_eq!(report.generation, 9);
    assert!(!engine.tree().space().is_taken(500));
    audit(&mut engine).unwrap();
}
