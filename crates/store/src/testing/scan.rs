// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What somebody with the key finds in everything that was ever written to a
//! disk: each block's kind, and the number that it was sealed with.
//!
//! It knows nothing of what the store did. A node says itself what it is.
//! Root records say where a log starts, and each log block where the next
//! one is. The pointers in nodes and in the log have the numbers of pages.
//! So it is a second look at the numbers, beside the
//! [`ledger`](super::ledger) that the sealing function fills.

use std::{boxed::Box, collections::BTreeMap, vec::Vec};

use super::{SimDisk, ledger::Entry, plant};
use crate::{
    BLOCK_SIZE, KEY_LEN,
    format::{
        DATA_START, Volume,
        key::Key,
        log::{Item, LogRef, Position, open_wiped},
        node::{Content, NodeRef, scan},
        pointer::Pointer,
        record::Value,
        root::{ROOT_LEN, Root, SLOTS},
    },
    seal::Seal,
};

/// What a write was.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Kind {
    /// All four blocks of a root record.
    Root,
    /// A tree node.
    Node,
    /// A log block.
    Log,
    /// Zeros at the head of a new log.
    Wiped,
    /// A page that a pointer names.
    Page,
    /// A page that nothing names, or something in the open. A crash or an
    /// error may leave one of the first.
    Unknown,
}

/// Every write of a disk's journal, in order, with the number it was sealed
/// with. The four blocks of a root record are one. An unknown one has a
/// number of zeros.
pub fn writes(disk: &SimDisk, key: &[u8; KEY_LEN], volume: &Volume) -> Vec<(Kind, Entry)> {
    let mut found = Vec::new();
    // The logs that may go on, by the address that each goes on at.
    let mut logs: BTreeMap<u64, Vec<Position>> = BTreeMap::new();
    let mut pages: BTreeMap<u64, Vec<(Key, Pointer)>> = BTreeMap::new();
    let mut record = Vec::new();
    for (address, octets) in disk.written() {
        if address < DATA_START {
            record.extend_from_slice(octets);
            if record.len() < ROOT_LEN {
                continue;
            }
            let mut root = Box::new(Root::ZERO);
            root.octets_mut().copy_from_slice(&record);
            record.clear();
            let slot = usize::from(address >= SLOTS[1]);
            assert_eq!(root.check(slot), Ok(()));
            let address = SLOTS[slot];
            let seal = &root.octets()[16320..16352];
            let seal = Seal::unmasked(key, address, seal.try_into().expect("32 octets"));
            assert_eq!(root.open(key), Ok(()), "a root record");
            let log = root.log();
            logs.entry(log.address).or_default().push(log);
            found.push((Kind::Root, entry(address, seal)));
            continue;
        }
        let mut block = Box::new(*octets);
        if let Ok(seal) = scan(&mut block, key, &volume.uuid, address) {
            for (key, content) in NodeRef::new(&block).entries() {
                if let Content::Record(Value::Page(page)) = content {
                    pages.entry(page.address).or_default().push((key, page));
                }
            }
            found.push((Kind::Node, entry(address, seal)));
            continue;
        }
        let seal = octets[BLOCK_SIZE - Seal::LEN..].try_into().expect("32");
        let seal = Seal::unmasked(key, address, seal);
        let next = logs.get(&address).into_iter().flatten().find_map(|at| {
            let mut block = Box::new(*octets);
            let log = LogRef::open(&mut block, key, volume, at).ok()?;
            for item in log.items() {
                if let Item::Record(key, Value::Page(page)) = item {
                    pages.entry(page.address).or_default().push((key, page));
                }
            }
            Some(log.next())
        });
        if let Some(next) = next {
            logs.entry(next.address).or_default().push(next);
            found.push((Kind::Log, entry(address, seal)));
        } else if open_wiped(&mut Box::new(*octets), key, &volume.uuid, address).is_ok() {
            found.push((Kind::Wiped, entry(address, seal)));
        } else {
            found.push((Kind::Unknown, entry(address, Seal::NONE)));
        }
    }
    // A page is written before what names it.
    let data = disk.written().filter(|(address, _)| {
        // One entry for each of the four blocks of a root record.
        *address >= DATA_START
    });
    let blocks = found.iter_mut().filter(|(kind, _)| *kind != Kind::Root);
    for ((address, octets), (kind, found)) in data.zip(blocks) {
        if *kind != Kind::Unknown {
            continue;
        }
        let named = pages
            .get(&address)
            .into_iter()
            .flatten()
            .find(|(at, page)| {
                let mut block = Box::new(*octets);
                let id = &at.object;
                let opened = page.open_page(key, &volume.uuid, id, at.offset, &mut block);
                opened.is_ok()
            });
        if let Some((_, page)) = named {
            (*kind, *found) = (Kind::Page, entry(address, page.seal));
        }
    }
    found
}

fn entry(address: u64, seal: Seal) -> Entry {
    Entry {
        number: seal.number,
        address,
        tag: seal.tag,
    }
}

/// How many blocks of each kind an image has: the blocks that a root record
/// leads to, and what the others say of themselves. An unknown one is a page
/// or a log block that an earlier state left, or something in the open.
pub fn image(image: &super::Image, key: &[u8; KEY_LEN], volume: &Volume) -> BTreeMap<Kind, u64> {
    let mut found = BTreeMap::new();
    let mut count = |kind| *found.entry(kind).or_insert(0) += 1;
    let mut named = BTreeMap::new();
    for slot in [0, 1] {
        let root = plant::read(image, slot);
        if root.check_opened(slot).is_err() {
            continue;
        }
        count(Kind::Root);
        for (address, node) in plant::blocks(image, root.fields().tree.address) {
            named.insert(address, if node { Kind::Node } else { Kind::Page });
        }
        for at in plant::log(image, slot) {
            named.insert(at.address, Kind::Log);
        }
    }
    for address in image.written().filter(|&b| b >= DATA_START) {
        let octets = image.block(address);
        let kind = named.get(&address).copied().unwrap_or_else(|| {
            let mut block = Box::new(*octets);
            if scan(&mut block, key, &volume.uuid, address).is_ok() {
                Kind::Node
            } else if open_wiped(&mut Box::new(*octets), key, &volume.uuid, address).is_ok() {
                Kind::Wiped
            } else {
                Kind::Unknown
            }
        });
        count(kind);
    }
    found
}
