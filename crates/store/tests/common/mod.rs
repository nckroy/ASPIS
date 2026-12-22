// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Blocks and values that the format's tests share. The golden octets in
//! `golden.rs` are these blocks'.

#![allow(dead_code)]

pub mod history;

use aspis_crypto::hash::Sha3_256;
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_store::{
    BLOCK_SIZE, BlockDevice, Store,
    format::{
        Volume,
        key::{Key, Part},
        log::{LogWriter, Position},
        node::NodeMut,
        pointer::Pointer,
        record::{COMMITTED, DELETED, NO_FLOOR, ObjectHeader, Value},
        root::{Fields, LogStart, ROOT_LEN, Root, SEED_LEN},
    },
    testing::Committed,
};

pub type Octets = Box<[u8; BLOCK_SIZE]>;

pub const UUID: Uuid = Uuid::from_octets([
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x46, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
]);
pub const AUTHORITY: Uuid = Uuid::from_octets([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x87, 0x08, 0x89, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
]);
pub const VOLUME: Volume = Volume {
    uuid: UUID,
    blocks: 4096,
};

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

pub fn pointer(address: u64, birth: u64, checksum: u8) -> Pointer {
    Pointer {
        address,
        birth,
        checksum: [checksum; 32],
    }
}

pub fn header(size: u64, floor: u64, commits: u64, flags: u32) -> ObjectHeader {
    ObjectHeader {
        size,
        floor,
        commits,
        manager: 9,
        flags,
    }
}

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
    let mut node = NodeMut::init(&mut block, &UUID, 0, 200, 7);
    for (i, (object, part, working, value)) in records.iter().enumerate() {
        let key = Key::new(*object, *part, *working);
        assert_eq!(node.put_record(&key, value), Ok(i));
    }
    block
}

/// An interior node at the tree's left edge.
pub fn interior() -> Octets {
    let mut block = blank();
    let mut node = NodeMut::init(&mut block, &UUID, 1, 201, 8);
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

pub fn seed() -> [u8; SEED_LEN] {
    std::array::from_fn(|i| i as u8)
}

/// A root record with everything in it, of slot 1.
pub fn root() -> Box<Root> {
    let mut root = Box::new(Root::ZERO);
    root.init();
    root.set_fields(&fields(LogStart::Here(400))).unwrap();
    root.set_mark(&AUTHORITY, 0x1ffff).unwrap();
    root.set_mark(&UUID, 0).unwrap();
    root.set_seed(Some(&seed()));
    root.set_genesis(b"opaqu").unwrap();
    root.seal();
    root
}

/// A root record of recovery's, which keeps an earlier record's log.
pub fn root_kept() -> Box<Root> {
    let mut root = Box::new(Root::ZERO);
    root.init();
    let log = Position {
        base: 8,
        address: 400,
        index: 3,
        chain: [0x61; 32],
    };
    root.set_fields(&fields(LogStart::Kept(log))).unwrap();
    root.seal();
    root
}

/// A log of a transaction in two blocks and a counter's, after
/// [`root`], each with its position.
pub fn logs() -> [(Octets, Position); 3] {
    let mut out = [blank(), blank(), blank()];
    let first = root().log();
    let mut w = LogWriter::new(&mut out[0], &UUID, &first, true);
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
    let second = w.finish(401, false).unwrap();
    let mut w = LogWriter::new(&mut out[1], &UUID, &second, false);
    w.record(&key(a(), Part::Attribute(0x101)), &Value::Attribute(b"v"))
        .unwrap();
    w.record(
        &key(b(), Part::Header),
        &Value::Header(header(0, NO_FLOOR, 1, COMMITTED | DELETED)),
    )
    .unwrap();
    let third = w.finish(402, true).unwrap();
    let mut w = LogWriter::new(&mut out[2], &UUID, &third, true);
    w.counter(&AUTHORITY, 0x2ffff).unwrap();
    w.finish(403, true).unwrap();
    let [x, y, z] = out;
    [(x, first), (y, second), (z, third)]
}

/// Makes a root record's checksum right again.
pub fn reseal_root(octets: &mut [u8; ROOT_LEN]) {
    let sum = aspis_crypto::hash::sha3_256(&octets[..16352]);
    octets[16352..].copy_from_slice(&sum);
}

/// Makes a log block's checksum right again.
pub fn reseal_log(octets: &mut [u8; BLOCK_SIZE], position: &Position) {
    let mut h = Sha3_256::new();
    h.update(&position.chain);
    h.update(&octets[..4064]);
    octets[4064..].copy_from_slice(&h.finalize());
}

/// Which of these a volume's objects are, by their commits and sizes. The
/// caller compares the rest.
pub fn holds<D: BlockDevice>(store: &mut Store<'_, D>, states: &[Committed]) -> Committed {
    let found = summary(store);
    let of = |state: &Committed| -> Vec<(ObjectId, u64, u64)> {
        let objects = state.iter();
        objects
            .map(|(id, (_, v))| (*id, v.commits, v.size))
            .collect()
    };
    let state = states.iter().find(|s| of(s) == found);
    state.expect("not what was committed").clone()
}

/// Every object's ID, commits and size.
fn summary<D: BlockDevice>(store: &mut Store<'_, D>) -> Vec<(ObjectId, u64, u64)> {
    let mut found = Vec::new();
    while let Some((id, stat)) = store
        .next_object(found.last().map(|f: &(_, _, _)| f.0))
        .unwrap()
    {
        found.push((id, stat.commits, stat.size));
    }
    found
}
