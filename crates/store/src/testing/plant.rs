// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Volumes that no honest writer makes, with checksums that are right.
//!
//! A checksum only says that a block is the one its parent names, so mount
//! must stand anything whose checksums match. [`node`] and [`root`] write
//! one block each, and [`reseal`] makes the checksums of a volume right
//! after any damage.

use std::{boxed::Box, collections::BTreeSet, vec::Vec};

use aspis_crypto::hash::Sha3_256;
use aspis_object_id::Uuid;

use super::Image;
use crate::{
    BLOCK_SIZE,
    format::{
        Volume,
        key::Key,
        log::{Item, LogRef, Position},
        node::{CHILD_LEN, Content, HEADER_LEN, NodeMut, NodeRef},
        pointer::{Pointer, node_checksum},
        record::Value,
        root::{Fields, LogStart, ROOT_LEN, Root, SLOTS, slot_of},
    },
};

/// Writes a node at `address`: `fill` puts its entries in, and `spoil` then
/// changes its octets. Gives the pointer to it.
pub fn node(
    image: &mut Image,
    volume: &Uuid,
    (level, address, generation): (u8, u64, u64),
    fill: impl FnOnce(&mut NodeMut<'_>),
    spoil: impl FnOnce(&mut [u8; BLOCK_SIZE]),
) -> Pointer {
    let mut block = Box::new([0; BLOCK_SIZE]);
    fill(&mut NodeMut::init(
        &mut block, volume, level, address, generation,
    ));
    spoil(&mut block);
    image.set_block(address, &block);
    Pointer {
        address,
        birth: generation,
        checksum: node_checksum(&block),
    }
}

/// Writes a root record to its slot, after `spoil` changed its octets.
pub fn root(
    image: &mut Image,
    volume: Volume,
    generation: u64,
    (tree, tree_level): (Pointer, u8),
    log: u64,
    spoil: impl FnOnce(&mut [u8; ROOT_LEN]),
) {
    let mut root = Box::new(Root::ZERO);
    root.init();
    root.set_fields(&Fields {
        minor: 0,
        compatible: 0,
        volume,
        generation,
        tree,
        tree_level,
        log: LogStart::Here(log),
    })
    .expect("the fields");
    spoil(root.octets_mut());
    root.seal();
    write(image, slot_of(generation), &root);
}

fn write(image: &mut Image, slot: usize, root: &Root) {
    let (parts, _) = root.octets().as_chunks();
    for (i, part) in parts.iter().enumerate() {
        image.set_block(SLOTS[slot] + i as u64, part);
    }
}

/// The root record of a slot, whatever is there.
pub fn read(image: &Image, slot: usize) -> Box<Root> {
    let mut root = Box::new(Root::ZERO);
    let (parts, _) = root.octets_mut().as_chunks_mut();
    for (i, part) in parts.iter_mut().enumerate() {
        *part = *image.block(SLOTS[slot] + i as u64);
    }
    root
}

/// The positions of the blocks of the log that a slot's root record starts,
/// as far as they are whole by themselves.
pub fn log(image: &Image, slot: usize) -> Vec<Position> {
    let root = read(image, slot);
    let volume = root.fields().volume;
    let mut found = Vec::new();
    let mut at = root.log();
    while at.address < image.blocks()
        && let Ok(log) = LogRef::check(image.block(at.address), &volume, &at)
    {
        found.push(at);
        at = log.next();
    }
    found
}

/// The blocks of the pages that a log block names.
pub fn pages(log: &LogRef<'_>) -> Vec<u64> {
    let items = log.items().filter_map(|item| match item {
        Item::Record(_, Value::Page(page)) => Some(page.address),
        _ => None,
    });
    items.collect()
}

/// Every block of the tree at `address`: its nodes, for which this says
/// true, and its pages.
pub fn blocks(image: &Image, address: u64) -> Vec<(u64, bool)> {
    let mut found = Vec::new();
    let mut left = Vec::from([address]);
    while let Some(address) = left.pop() {
        found.push((address, true));
        for (_, content) in NodeRef::new(image.block(address)).entries() {
            match content {
                Content::Child(child) => left.push(child.address),
                Content::Record(Value::Page(page)) => found.push((page.address, false)),
                Content::Record(_) => {}
            }
        }
    }
    found
}

/// Makes the checksums of the log's blocks at these addresses right, each
/// from the one before it and the first from the root record of a slot.
pub fn reseal_log(image: &mut Image, slot: usize, addresses: &[u64]) {
    let mut chain = read(image, slot).log().chain;
    for &address in addresses {
        let mut block = Box::new(*image.block(address));
        let mut h = Sha3_256::new();
        h.update(&chain);
        h.update(&block[..BLOCK_SIZE - 32]);
        chain = h.finalize();
        block[BLOCK_SIZE - 32..].copy_from_slice(&chain);
        image.set_block(address, &block);
    }
}

/// Makes the checksum of every node that a slot's root record leads to, and
/// the record's own, match what is there now.
pub fn reseal(image: &mut Image, slot: usize) {
    let mut root = read(image, slot);
    let tree = root.fields().tree;
    if let Some(sum) = reseal_node(image, tree.address, &mut BTreeSet::new()) {
        // The tree pointer's checksum.
        root.octets_mut()[128..160].copy_from_slice(&sum);
    }
    root.seal();
    write(image, slot, &root);
}

/// Makes the checksums below a node right, and gives its own.
fn reseal_node(image: &mut Image, address: u64, seen: &mut BTreeSet<u64>) -> Option<[u8; 32]> {
    if address >= image.blocks() || !seen.insert(address) {
        return None;
    }
    let mut block = Box::new(*image.block(address));
    let node = NodeRef::new(&block);
    if !node.is_leaf() {
        let count = node.count().min((BLOCK_SIZE - HEADER_LEN) / CHILD_LEN);
        for i in 0..count {
            let at = HEADER_LEN + i * CHILD_LEN + Key::LEN;
            let there = u64::from_be_bytes(block[at..at + 8].try_into().expect("8 octets"));
            if let Some(sum) = reseal_node(image, there, seen) {
                block[at + 16..at + 48].copy_from_slice(&sum);
            }
        }
        image.set_block(address, &block);
    }
    Some(node_checksum(&block))
}
