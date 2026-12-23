// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sound blocks of every kind, for the format's tests and the fuzz gate's
//! seeds. The golden octets in `tests/golden.rs` are these blocks'.
//!
//! The blocks are open, as they are in memory. The `seal_` functions give
//! them as they are on the disk, with the test key and a number of their
//! own, so the same block is always the same octets.

use std::boxed::Box;

use aspis_object_id::{Class, ObjectId, Random, Uuid};

use crate::{
    BLOCK_SIZE, Block, Numbers,
    format::{
        Volume,
        key::{Key, Part},
        log::{self, LogRef, LogWriter, Position},
        node::{self, NodeMut},
        pointer::{self, Pointer},
        record::{COMMITTED, DELETED, NO_FLOOR, ObjectHeader, Value},
        root::{Fields, LogStart, ROOT_LEN, Root, SEED_LEN},
    },
    seal::{Seal, Sealer, numbers::NUMBER_LEN},
};

use super::{KEY, LOCK, Seeded};

/// A block's octets.
pub type Octets = Box<[u8; BLOCK_SIZE]>;

/// The volume's UUID.
pub const UUID: Uuid = Uuid::from_octets([
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x46, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
]);
/// The authority of every object, and of a counter.
pub const AUTHORITY: Uuid = Uuid::from_octets([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x87, 0x08, 0x89, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
]);
/// The volume that every block is of.
pub const VOLUME: Volume = Volume {
    uuid: UUID,
    blocks: 4096,
};

/// An object ID of [`AUTHORITY`].
pub fn object(sequence: u64, random: [u8; 5]) -> ObjectId {
    ObjectId::from_parts(
        AUTHORITY,
        sequence,
        1,
        Class(1),
        Random::from_octets(random),
    )
}

/// The first of the two objects of the sample blocks.
pub fn a() -> ObjectId {
    object(0x10000, [0xa1, 0xa2, 0xa3, 0xa4, 0xa5])
}

/// The second.
pub fn b() -> ObjectId {
    object(0x10001, [0xb1, 0xb2, 0xb3, 0xb4, 0xb5])
}

/// A pointer, with this octet all over its number and its tag.
pub fn pointer(address: u64, birth: u64, seal: u8) -> Pointer {
    Pointer {
        address,
        birth,
        seal: Seal::from_octets(&[seal; 32]),
    }
}

/// A header of manager 9.
pub fn header(size: u64, floor: u64, commits: u64, flags: u32) -> ObjectHeader {
    ObjectHeader {
        size,
        floor,
        commits,
        manager: 9,
        flags,
    }
}

/// A block of zeros.
pub fn blank() -> Octets {
    Box::new([0; BLOCK_SIZE])
}

/// A leaf with every kind of record.
pub fn leaf() -> Octets {
    let records = [
        (
            a(),
            Part::Header,
            false,
            Value::Header(header(8192, NO_FLOOR, 3, 0)),
        ),
        (
            a(),
            Part::Page(0),
            false,
            Value::Page(pointer(300, 5, 0x31)),
        ),
        (
            a(),
            Part::Page(1),
            false,
            Value::Page(pointer(301, 6, 0x32)),
        ),
        (
            a(),
            Part::Attribute(0x100),
            false,
            Value::Attribute(b"name"),
        ),
        (
            a(),
            Part::Header,
            true,
            Value::Header(header(5000, 1, 3, COMMITTED)),
        ),
        (a(), Part::Page(1), true, Value::Page(pointer(302, 7, 0x33))),
        (a(), Part::Attribute(0x100), true, Value::Tombstone),
        (
            b(),
            Part::Header,
            false,
            Value::Header(header(0, NO_FLOOR, 1, 0)),
        ),
    ];
    let mut block = blank();
    let mut node = NodeMut::init(&mut block, 0, 200, 7);
    for (i, (object, part, working, value)) in records.iter().enumerate() {
        let key = Key::new(*object, *part, *working);
        assert_eq!(node.put_record(&key, value), Ok(i));
    }
    block
}

/// An interior node at the tree's left edge.
pub fn interior() -> Octets {
    let mut block = blank();
    let mut node = NodeMut::init(&mut block, 1, 201, 8);
    let children = [
        (Key::MIN, pointer(200, 7, 0x41)),
        (Key::new(a(), Part::Page(1), false), pointer(202, 8, 0x42)),
        (Key::new(b(), Part::Header, false), pointer(203, 2, 0x43)),
    ];
    for (i, (key, pointer)) in children.iter().enumerate() {
        assert_eq!(node.put_child(key, pointer), Ok(i));
    }
    block
}

/// The fields of the root records, of generation 9.
pub fn fields(log: LogStart) -> Fields {
    Fields {
        minor: 0,
        compatible: 0,
        volume: VOLUME,
        generation: 9,
        tree: pointer(201, 8, 0x51),
        tree_level: 1,
        log,
    }
}

/// The persisted seed of [`root`].
pub fn seed() -> [u8; SEED_LEN] {
    std::array::from_fn(|i| i as u8)
}

/// A root record with everything in it, of slot 1.
pub fn root() -> Box<Root> {
    let mut root = Box::new(Root::ZERO);
    root.init(&KEY, &LOCK);
    root.set_fields(&fields(LogStart::Here(400))).unwrap();
    root.set_mark(&AUTHORITY, 0x1ffff).unwrap();
    root.set_mark(&UUID, 0).unwrap();
    root.set_seed(Some(&seed()));
    root.set_genesis(b"opaqu").unwrap();
    seal_root(&mut root, 3);
    root
}

/// A root record of recovery's, which keeps an earlier record's log.
pub fn root_kept() -> Box<Root> {
    let mut root = Box::new(Root::ZERO);
    root.init(&KEY, &LOCK);
    let log = Position {
        base: 8,
        address: 400,
        index: 3,
        chain: [0x61; 32],
    };
    root.set_fields(&fields(LogStart::Kept(log))).unwrap();
    seal_root(&mut root, 4);
    root
}

/// A log of a transaction in two blocks and a counter's, after
/// [`root`], each with its position. They are as they are once they were
/// opened: with their claims and their seals.
pub fn logs() -> [(Octets, Position); 3] {
    let mut out = [blank(), blank(), blank()];
    let first = root().log();
    let mut w = LogWriter::new(&mut out[0], &first, true);
    let key = |object, part| Key::new(object, part, true);
    w.record(
        &key(a(), Part::Header),
        &Value::Header(header(5000, 1, 3, COMMITTED)),
    )
    .unwrap();
    w.record(
        &key(a(), Part::Page(1)),
        &Value::Page(pointer(302, 10, 0x33)),
    )
    .unwrap();
    w.record(&key(a(), Part::Attribute(0x100)), &Value::Tombstone)
        .unwrap();
    w.finish(401, false).unwrap();
    let second = settle_log(&mut out[0], &first, 5);
    let mut w = LogWriter::new(&mut out[1], &second, false);
    w.record(&key(a(), Part::Attribute(0x101)), &Value::Attribute(b"v"))
        .unwrap();
    w.record(
        &key(b(), Part::Header),
        &Value::Header(header(0, NO_FLOOR, 1, COMMITTED | DELETED)),
    )
    .unwrap();
    w.finish(402, true).unwrap();
    let third = settle_log(&mut out[1], &second, 6);
    let mut w = LogWriter::new(&mut out[2], &third, true);
    w.counter(&AUTHORITY, 0x2ffff).unwrap();
    w.finish(403, true).unwrap();
    settle_log(&mut out[2], &third, 7);
    let [x, y, z] = out;
    [(x, first), (y, second), (z, third)]
}

/// The number that a sample is sealed with: a leaf with 1, an interior node
/// with 2, [`root`] with 3, [`root_kept`] with 4, and [`logs`] with 5 to 7.
pub fn number(n: u32) -> [u8; NUMBER_LEN] {
    let mut number = *b"sampleprefix\0\0\0\0";
    number[12..].copy_from_slice(&n.to_be_bytes());
    number
}

/// Calls `seal` with a sealer whose next number is this one.
pub(crate) fn sealing<T>(n: u32, seal: impl FnOnce(&mut Sealer<'_, Seeded>) -> T) -> T {
    let mut numbers = Numbers::at(Seeded::new(0), &number(n));
    seal(&mut Sealer {
        key: &KEY,
        numbers: &mut numbers,
    })
}

/// An open node as it is on the disk, and the pointer to it.
pub fn seal_node(open: &[u8; BLOCK_SIZE], address: u64, n: u32) -> (Octets, Pointer) {
    let mut block = Box::new(*open);
    let sealed = sealing(n, |s| node::seal(s, &UUID, address, &mut block));
    (block, sealed.expect("a number"))
}

/// A page of [`a`] as it is on the disk, and the pointer to it.
pub fn seal_page(page: &Block, offset: u64, place: (u64, u64), n: u32) -> (Octets, Pointer) {
    let mut block = Box::new(page.0);
    let of = (&a(), offset);
    let sealed = sealing(n, |s| pointer::seal_page(s, &UUID, of, place, &mut block));
    (block, sealed.expect("a number"))
}

/// Seals a root record, whatever it says, and gives it as it is on the disk.
/// The record has its seal and its checksum then.
pub fn seal_root(root: &mut Root, n: u32) -> Box<[u8; ROOT_LEN]> {
    let mut first = blank();
    sealing(n, |s| root.seal(s, &mut first)).expect("a number");
    let mut out = Box::new(*root.octets());
    out[..BLOCK_SIZE].copy_from_slice(&*first);
    out
}

/// An open log block as it is on the disk at `position`, and the position
/// after it. The block's own claim and seal don't matter.
pub fn seal_log(open: &[u8; BLOCK_SIZE], position: &Position, n: u32) -> (Octets, Position) {
    let mut block = Box::new(*open);
    let next = sealing(n, |s| log::seal(s, &UUID, position, &mut block));
    (block, next.expect("a number"))
}

/// Gives an open log block the claim and the seal that it has at `position`.
fn settle_log(open: &mut Octets, position: &Position, n: u32) -> Position {
    let (mut sealed, next) = seal_log(open, position, n);
    LogRef::open(&mut sealed, &KEY, &VOLUME, position).expect("a sound block");
    *open = sealed;
    next
}

/// What the head of a new log is after a mount, on the disk.
pub fn wiped(address: u64, n: u32) -> Octets {
    let mut block = blank();
    sealing(n, |s| log::seal_wiped(s, &UUID, address, &mut block)).expect("a number");
    block
}
