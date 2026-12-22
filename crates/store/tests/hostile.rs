// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Volumes whose checksums are right and whose contents aren't. Mount
//! refuses them without a panic, and reads no block of a tree twice.

mod common;

use aspis_object_id::Uuid;
use aspis_store::{
    BLOCK_SIZE, Error,
    format::{
        Volume,
        key::{Key, Part},
        node::{CHILD_LEN, HEADER_LEN, NodeMut, NodeRef},
        pointer::Pointer,
        record::{COMMITTED, DELETED, NO_FLOOR, Value},
        root::ROOT_LEN,
    },
    memory::MIN_FRAMES,
    mount::{format, mount},
    testing::{Image, Model, Rng, Room, SimDisk, audit, plant, runs},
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
    root.seal();
    for (i, part) in root.octets().as_chunks().0.iter().enumerate() {
        image.set_block(slot as u64 * 64 + i as u64, part);
    }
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
    for (at, value) in [(6, 10_u16), (6, 12), (6, 0xffff), (8, 1), (8, 4033)] {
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
    // Another address, another generation, and another volume.
    for at in [39, 47, 31] {
        refused(planted(|image| {
            let children = [
                (Key::MIN, leaf(image, 200, 0, 10, 100)),
                (key(10), leaf_with(image, 201, 10, 10, 100, |o| o[at] ^= 1)),
            ];
            (interior(image, 1, 202, &children, |_| {}), 1)
        }));
    }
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

/// Any damage to a real volume, with every checksum made right again: a
/// mount that takes it leaves a volume that works.
#[test]
fn any_damage_with_right_checksums() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), common::UUID).unwrap();
    let mut model = Model::new(4);
    let (mut engine, _) = mount(&mut disk, room.memory()).unwrap();
    for _ in 0..1200 {
        engine.ensure(65).unwrap();
        model.step(&mut engine, 15).unwrap();
    }
    engine.checkpoint().unwrap();
    let slot = (engine.generation() & 1) as usize;
    let whole = disk.image().clone();
    let nodes: Vec<u64> = whole
        .written()
        .filter(|&b| b >= 128 && NodeRef::check(whole.block(b)).is_ok())
        .collect();
    assert!(nodes.len() > 20);

    let (mut taken, mut refused) = (0, 0);
    for seed in 0..runs(1500) {
        let mut rng = Rng::new(seed);
        let mut image = whole.clone();
        // Without the other root record, there is nothing to go back to.
        image.set_block((1 - slot as u64) * 64, &[0; BLOCK_SIZE]);
        for _ in 0..1 + rng.below(3) {
            let node = nodes[rng.below(nodes.len() as u64) as usize];
            let mut block = *image.block(node);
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
                    let from = *image.block(nodes[rng.below(nodes.len() as u64) as usize]);
                    block[at..].copy_from_slice(&from[at..]);
                }
            }
            image.set_block(node, &block);
        }
        if rng.one_in(8) {
            let at = rng.below(200) as usize;
            let octet = rng.draw() as u8;
            patch_root(&mut image, slot, |o| o[at] = octet);
        }
        plant::reseal(&mut image, slot);
        let mut disk = SimDisk::from_image(image);
        let mut ok = false;
        if let Ok((mut engine, _)) = mount(&mut disk, room.memory()) {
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
        second.checksum[0] ^= 1;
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
    let (mut engine, report) = mount(&mut disk, room.memory()).unwrap();
    assert_eq!(report.generation, 9);
    assert!(!engine.tree().space().is_taken(500));
    audit(&mut engine).unwrap();
}
