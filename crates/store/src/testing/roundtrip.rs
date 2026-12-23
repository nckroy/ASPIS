// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Decoding and encoding again (ADR 0068, rule 5).
//!
//! Each function takes an open block. It decodes its input, and if it is
//! accepted, builds the block again from the decoded values alone and
//! compares every octet. Then it seals the block, opens it, and compares
//! again. A difference is a panic. Each gives the refusal the input met.

use std::boxed::Box;

use super::{
    KEY, plant,
    samples::{self, seal_log, seal_node, seal_root},
};
use crate::{
    BLOCK_SIZE, LOCK_LEN,
    format::{
        Refusal, Volume,
        log::{Item, LogRef, LogWriter, Position},
        node::{self, Content, NodeMut, NodeRef},
        root::{Fields, LogStart, ROOT_LEN, Root},
    },
    seal::Seal,
};

/// Compares without printing two blocks.
fn same(a: &[u8], b: &[u8]) {
    assert_eq!(a.len(), b.len());
    if let Some(at) = a.iter().zip(b).position(|(a, b)| a != b) {
        panic!(
            "the round trip changed octet {at} from {} to {}",
            a[at], b[at]
        );
    }
}

/// A tree node.
pub fn node(octets: &[u8]) -> Result<(), Refusal> {
    let node = NodeRef::check(octets)?;
    let mut block = Box::new([0; BLOCK_SIZE]);
    let address = node.address();
    let mut again = NodeMut::init(&mut block, node.level(), address, node.generation());
    let mut count = 0;
    for (index, (key, content)) in node.entries().enumerate() {
        let put = match &content {
            Content::Child(p) => again.put_child(&key, p),
            Content::Record(v) => again.put_record(&key, v),
        };
        assert_eq!(put, Ok(index));
        assert_eq!(node.search(&key), Ok(index));
        assert_eq!(node.entry(index), Some((key, content)));
        count += 1;
    }
    assert_eq!(count, node.count());
    same(octets, &*block);

    let (mut sealed, pointer) = seal_node(&block, address, 1);
    let seal = node::scan(&mut sealed, &KEY, &samples::UUID, address);
    assert_eq!(seal, Ok(pointer.seal));
    same(octets, &*sealed);
    Ok(())
}

/// A root record read from `slot`, whose private octets are open. Its
/// number, tag and checksum may be anything.
pub fn root(octets: &[u8], slot: usize) -> Result<(), Refusal> {
    let mut root = Box::new(Root::ZERO);
    *root.octets_mut() = octets.try_into().map_err(|_| Refusal::Length)?;
    root.check_opened(slot)?;
    let mut again = Box::new(Root::ZERO);
    again.init(&KEY, &root.lock());
    again.set_fields(&root.fields()).expect("the fields");
    for (authority, mark) in root.counters() {
        again.set_mark(&authority, mark).expect("the counter");
    }
    again.set_seed(root.seed());
    again.set_genesis(root.genesis()).expect("the genesis");
    // Whose key it is, and what it was sealed with, are nobody's to decode.
    for copied in [80..112, 16320..16384] {
        let (to, from) = (again.octets_mut(), root.octets());
        to[copied.clone()].copy_from_slice(&from[copied]);
    }
    same(octets, again.octets());

    let disk = seal_root(&mut again, 1);
    let mut read = Box::new(Root::ZERO);
    *read.octets_mut() = *disk;
    assert_eq!(read.check(slot), Ok(()));
    assert_eq!(read.open(&KEY), Ok(()));
    same(read.octets(), again.octets());
    assert_eq!(read.log(), again.log());
    Ok(())
}

/// A root record as it is in `slot` on the disk.
pub fn disk_root(octets: &[u8], slot: usize) -> Result<(), Refusal> {
    let mut read = Box::new(Root::ZERO);
    *read.octets_mut() = octets.try_into().map_err(|_| Refusal::Length)?;
    read.check(slot)?;
    read.open(&KEY)?;
    root(read.octets(), slot)
}

/// The octets of a root record that are encrypted, and those that say with
/// what, and are its checksum.
const PRIVATE: std::ops::Range<usize> = 112..1840;
const SEALED_WITH: std::ops::Range<usize> = ROOT_LEN - 64..ROOT_LEN;
/// Its two places for a lock.
const LOCKS: std::ops::Range<usize> = 10040..10040 + 2 * LOCK_LEN;

/// A root record in `slot` as somebody without the key reads it: the outer
/// check alone. With `rehash`, its checksum is made right first.
///
/// Every octet in the open must encode again. The record must then open with
/// the key, or give nothing of what is encrypted.
pub fn outer(octets: &[u8], slot: usize, rehash: bool) -> Result<(), Refusal> {
    let mut root = Box::new(Root::ZERO);
    *root.octets_mut() = octets.try_into().map_err(|_| Refusal::Length)?;
    if rehash {
        plant::rehash(root.octets_mut());
    }
    root.check(slot)?;
    let disk = Box::new(*root.octets());

    let mut again = Box::new(Root::ZERO);
    again.init(&KEY, &root.lock());
    let fields = Fields {
        // What a record of any generation can have.
        tree: samples::pointer(200, 1, 0),
        tree_level: 0,
        log: LogStart::Here(201),
        ..root.fields()
    };
    again.set_fields(&fields).expect("the open fields");
    again.set_genesis(root.genesis()).expect("the genesis");
    for copied in [80..112, PRIVATE, SEALED_WITH] {
        again.octets_mut()[copied.clone()].copy_from_slice(&disk[copied]);
    }
    same(&*disk, again.octets());

    let opened = root.open(&KEY);
    if opened == Err(Refusal::Checksum) {
        assert!(root.octets()[PRIVATE].iter().all(|o| *o == 0));
    }
    same(&disk[..PRIVATE.start], &root.octets()[..PRIVATE.start]);
    same(&disk[PRIVATE.end..], &root.octets()[PRIVATE.end..]);
    Ok(())
}

/// The two places for a lock, in a record that is sealed with them.
///
/// The first may have anything, and comes back as it is. The second must be
/// zeros. No other lock can take their place without the key, though its
/// checksum can be made right.
pub fn locks(octets: &[u8]) -> Result<(), Refusal> {
    let octets: &[u8; 2 * LOCK_LEN] = octets.try_into().map_err(|_| Refusal::Length)?;
    let mut root = samples::root();
    root.octets_mut()[LOCKS].copy_from_slice(octets);
    let disk = seal_root(&mut root, 1);
    let mut read = Box::new(Root::ZERO);
    *read.octets_mut() = *disk;
    let checked = read.check(1);
    let second = octets[LOCK_LEN..].iter().any(|o| *o != 0);
    assert_eq!(
        checked,
        if second {
            Err(Refusal::Unsupported)
        } else {
            Ok(())
        }
    );
    checked?;
    assert_eq!(read.open(&KEY), Ok(()));
    assert_eq!(read.lock()[..], octets[..LOCK_LEN]);
    same(read.octets(), root.octets());

    for at in [LOCKS.start, LOCKS.start + LOCK_LEN - 1] {
        *read.octets_mut() = *disk;
        read.octets_mut()[at] ^= 1;
        plant::rehash(read.octets_mut());
        assert_eq!(read.check(1), Ok(()));
        assert_eq!(read.open(&KEY), Err(Refusal::Checksum));
    }
    Ok(())
}

/// The log block that belongs at `position`. Its claim and its seal may be
/// anything.
pub fn log(octets: &[u8], volume: &Volume, position: &Position) -> Result<(), Refusal> {
    let log = LogRef::check(octets, volume, position)?;
    let mut block = Box::new([0; BLOCK_SIZE]);
    let mut again = LogWriter::new(&mut block, position, log.is_first());
    for item in log.items() {
        match item {
            Item::Record(key, value) => again.record(&key, &value),
            Item::Counter(authority, mark) => again.counter(&authority, mark),
        }
        .expect("the item");
    }
    let done = again.finish(log.next_address(), log.is_last());
    assert_eq!(done, Ok(()));
    let inside = 16..BLOCK_SIZE - Seal::LEN;
    same(&octets[inside.clone()], &block[inside.clone()]);

    let (mut sealed, next) = seal_log(&block, position, 1);
    let volume = Volume {
        uuid: samples::UUID,
        ..*volume
    };
    let opened = LogRef::open(&mut sealed, &KEY, &volume, position).expect("a sealed block");
    assert_eq!(opened.next(), next);
    same(&octets[inside.clone()], &sealed[inside]);
    Ok(())
}
