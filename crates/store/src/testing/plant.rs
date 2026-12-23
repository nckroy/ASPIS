// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Volumes that no honest writer makes, sealed with the test key.
//!
//! A tag only says that somebody with the key wrote the block for this
//! place. So mount must stand anything that opens. [`node`] and [`root`]
//! write one block each. [`change`] opens a whole volume, lets a test do
//! any damage to what is inside, and seals it again.

use std::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use aspis_crypto::hash::sha3_256;
use aspis_object_id::Uuid;

use super::{Image, KEY, LOCK, Seeded, numbers, samples::Octets};
use crate::{
    BLOCK_SIZE, Numbers,
    format::{
        DATA_START, Volume,
        key::Key,
        log::{self, Item, LogRef, LogWriter, Position},
        node::{self, CHILD_LEN, Content, HEADER_LEN, NodeMut, NodeRef},
        pointer::{self, Pointer},
        record::Value,
        root::{Fields, LogStart, ROOT_LEN, Root, SLOTS, slot_of},
    },
    seal::{Seal, Sealer},
};

fn sealer(numbers: &mut Numbers<Seeded>) -> Sealer<'_, Seeded> {
    Sealer { key: &KEY, numbers }
}

/// Writes a node at `address`: `fill` puts its entries in, and `spoil` then
/// changes its open octets. Gives the pointer to it.
pub fn node(
    image: &mut Image,
    volume: &Uuid,
    (level, address, generation): (u8, u64, u64),
    fill: impl FnOnce(&mut NodeMut<'_>),
    spoil: impl FnOnce(&mut [u8; BLOCK_SIZE]),
) -> Pointer {
    let mut block = Box::new([0; BLOCK_SIZE]);
    fill(&mut NodeMut::init(&mut block, level, address, generation));
    spoil(&mut block);
    let sealed = node::seal(&mut sealer(&mut numbers()), volume, address, &mut block);
    image.set_block(address, &block);
    Pointer {
        birth: generation,
        ..sealed.expect("a number")
    }
}

/// Writes the page that `key` names, of generation `birth`, at `address`, and
/// gives the pointer to it.
pub fn page(
    image: &mut Image,
    volume: &Uuid,
    key: &Key,
    (address, birth): (u64, u64),
    page: &[u8; BLOCK_SIZE],
) -> Pointer {
    let mut block = Box::new(*page);
    let of = (&key.object, key.offset);
    let place = (address, birth);
    let sealed = pointer::seal_page(&mut sealer(&mut numbers()), volume, of, place, &mut block);
    image.set_block(address, &block);
    sealed.expect("a number")
}

/// Writes the log block at `position` that `fill` makes, and gives the
/// position of the next one, at `next`. It is the last of its transaction,
/// and the first too.
pub fn log_block(
    image: &mut Image,
    volume: &Uuid,
    position: &Position,
    next: u64,
    fill: impl FnOnce(&mut LogWriter<'_>),
) -> Position {
    let mut block = Box::new([0; BLOCK_SIZE]);
    let mut writer = LogWriter::new(&mut block, position, true);
    fill(&mut writer);
    writer.finish(next, true).expect("a sound block");
    let after = log::seal(&mut sealer(&mut numbers()), volume, position, &mut block);
    image.set_block(position.address, &block);
    after.expect("a number")
}

/// Writes a root record to its slot, after `spoil` changed its open octets.
pub fn root(
    image: &mut Image,
    volume: Volume,
    generation: u64,
    (tree, tree_level): (Pointer, u8),
    log: u64,
    spoil: impl FnOnce(&mut [u8; ROOT_LEN]),
) {
    let mut root = Box::new(Root::ZERO);
    root.init(&KEY, &LOCK);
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
    write(image, slot_of(generation), &mut root);
}

/// Seals a root record, whatever it says, and writes it to a slot.
pub fn write(image: &mut Image, slot: usize, root: &mut Root) {
    let mut first = Box::new([0; BLOCK_SIZE]);
    root.seal(&mut sealer(&mut numbers()), &mut first)
        .expect("a number");
    put_root(image, slot, root.octets());
    image.set_block(SLOTS[slot], &first);
}

fn put_root(image: &mut Image, slot: usize, octets: &[u8; ROOT_LEN]) {
    let (parts, _) = octets.as_chunks();
    for (i, part) in parts.iter().enumerate() {
        image.set_block(SLOTS[slot] + i as u64, part);
    }
}

/// Changes the octets of a root record as they are on the disk, and makes
/// its checksum right again. Anybody can: that needs no key.
pub fn forge(image: &mut Image, slot: usize, change: impl FnOnce(&mut [u8; ROOT_LEN])) {
    let mut root = raw(image, slot);
    change(root.octets_mut());
    rehash(root.octets_mut());
    put_root(image, slot, root.octets());
}

/// Makes the checksum of a root record right, as it is on the disk.
pub(crate) fn rehash(octets: &mut [u8; ROOT_LEN]) {
    let (rest, sum) = octets.split_at_mut(ROOT_LEN - 32);
    sum.copy_from_slice(&sha3_256(rest));
}

/// The octets of a slot.
pub fn raw(image: &Image, slot: usize) -> Box<Root> {
    let mut root = Box::new(Root::ZERO);
    let (parts, _) = root.octets_mut().as_chunks_mut();
    for (i, part) in parts.iter_mut().enumerate() {
        *part = *image.block(SLOTS[slot] + i as u64);
    }
    root
}

/// The root record of a slot, open, or whatever is there if it doesn't open.
pub fn read(image: &Image, slot: usize) -> Box<Root> {
    let mut root = raw(image, slot);
    if root.check(slot).is_err() || root.open(&KEY).is_err() {
        return raw(image, slot);
    }
    root
}

/// The blocks of the log that a slot's root record starts, each with its
/// position, open, as far as they are whole by themselves.
pub fn log_blocks(image: &Image, slot: usize) -> Vec<(Position, Octets)> {
    let root = read(image, slot);
    let volume = root.fields().volume;
    let mut found = Vec::new();
    let mut at = root.log();
    while at.address < image.blocks() {
        let mut block = Box::new(*image.block(at.address));
        let Ok(log) = LogRef::open(&mut block, &KEY, &volume, &at) else {
            break;
        };
        let next = log.next();
        found.push((at, block));
        at = next;
    }
    found
}

/// The positions of [`log_blocks`].
pub fn log(image: &Image, slot: usize) -> Vec<Position> {
    log_blocks(image, slot).into_iter().map(|b| b.0).collect()
}

/// The blocks of the pages that a log block names.
pub fn pages(log: &LogRef<'_>) -> Vec<u64> {
    let items = log.items().filter_map(|item| match item {
        Item::Record(_, Value::Page(page)) => Some(page.address),
        _ => None,
    });
    items.collect()
}

/// The node at `address`, open, if there is one of this image's volume.
pub fn open_node(image: &Image, address: u64) -> Option<Octets> {
    [0, 1].into_iter().find_map(|slot| {
        let uuid = raw(image, slot).fields().volume.uuid;
        let mut block = Box::new(*image.block(address));
        node::scan(&mut block, &KEY, &uuid, address).ok()?;
        Some(block)
    })
}

/// Every block of the tree at `address`: its nodes, for which this says
/// true, and its pages.
pub fn blocks(image: &Image, address: u64) -> Vec<(u64, bool)> {
    let mut found = Vec::new();
    let mut left = Vec::from([address]);
    while let Some(address) = left.pop() {
        found.push((address, true));
        let Some(node) = open_node(image, address) else {
            continue;
        };
        for (_, content) in NodeRef::new(&node).entries() {
            match content {
                Content::Child(child) => left.push(child.address),
                Content::Record(Value::Page(page)) => found.push((page.address, false)),
                Content::Record(_) => {}
            }
        }
    }
    found
}

/// Opens every root record, node and log block of a volume where it is, lets
/// `damage` change them, and seals them again, so that everything opens and
/// every pointer names what is there now. A page stays sealed.
///
/// What `damage` leaves as it was keeps its octets on the disk.
pub fn change(image: &mut Image, damage: impl FnOnce(&mut Image)) {
    let opened = Opened::new(image);
    damage(image);
    opened.seal(image);
}

/// What an image has inside: the image with every root record, node and log
/// block open. No mount takes it.
pub fn inside(image: &Image) -> Image {
    let mut inside = image.clone();
    Opened::new(&mut inside);
    inside
}

/// A block that was opened in its place: how it is open, how it was sealed,
/// and with what.
struct Was {
    open: Octets,
    sealed: Octets,
    seal: Seal,
}

/// What [`change`] opened.
struct Opened {
    uuid: Uuid,
    roots: Vec<(usize, Box<Root>, Box<Root>)>,
    nodes: BTreeMap<u64, Was>,
    logs: Vec<(usize, Vec<(Position, Was)>)>,
    /// What is sealed again already.
    done: BTreeMap<u64, Seal>,
    /// The nodes on the way to the one at hand.
    above: BTreeSet<u64>,
    numbers: Numbers<Seeded>,
}

impl Opened {
    fn new(image: &mut Image) -> Self {
        let slots = [0, 1].into_iter().filter(|&slot| {
            let mut root = raw(image, slot);
            root.check(slot).is_ok() && root.open(&KEY).is_ok()
        });
        let roots: Vec<_> = slots
            .map(|slot| (slot, raw(image, slot), read(image, slot)))
            .collect();
        let uuid = |r: &(usize, Box<Root>, Box<Root>)| r.2.fields().volume.uuid;
        let mut opened = Self {
            uuid: roots.first().map_or(super::samples::UUID, uuid),
            nodes: BTreeMap::new(),
            logs: Vec::new(),
            done: BTreeMap::new(),
            above: BTreeSet::new(),
            numbers: numbers(),
            roots,
        };
        for (slot, _, root) in &opened.roots {
            for (address, node) in blocks(image, root.fields().tree.address) {
                let sealed = Box::new(*image.block(address));
                let mut open = sealed.clone();
                if !node || opened.nodes.contains_key(&address) {
                    continue;
                }
                if let Ok(seal) = node::scan(&mut open, &KEY, &opened.uuid, address) {
                    opened.nodes.insert(address, Was { open, sealed, seal });
                }
            }
            let log = log_blocks(image, *slot).into_iter().map(|(at, open)| {
                let sealed = Box::new(*image.block(at.address));
                let seal = Seal::NONE;
                (at, Was { open, sealed, seal })
            });
            opened.logs.push((*slot, log.collect()));
        }
        for (slot, _, root) in &opened.roots {
            put_root(image, *slot, root.octets());
        }
        for (address, was) in &opened.nodes {
            image.set_block(*address, &was.open);
        }
        for (at, was) in opened.logs.iter().flat_map(|(_, log)| log) {
            image.set_block(at.address, &was.open);
        }
        opened
    }

    fn seal(mut self, image: &mut Image) {
        for (slot, sealed, open) in std::mem::take(&mut self.roots) {
            let mut root = raw(image, slot);
            let tree = root.fields().tree.address;
            if let Some(seal) = self.seal_node(image, tree) {
                // The tree pointer's number and tag.
                root.octets_mut()[128..160].copy_from_slice(&seal.octets());
            }
            if root.octets() == open.octets() {
                put_root(image, slot, sealed.octets());
            } else {
                write(image, slot, &mut root);
            }
        }
        // The nodes that no pointer leads to any more.
        for address in self.nodes.keys().copied().collect::<Vec<_>>() {
            self.seal_node(image, address);
        }
        let mut done = BTreeSet::new();
        for (slot, log) in std::mem::take(&mut self.logs) {
            let mut chain = read(image, slot).log().chain;
            for (at, was) in log {
                if !done.insert(at.address) {
                    break;
                }
                let now = Position { chain, ..at };
                let mut block = Box::new(*image.block(at.address));
                if now == at && block == was.open {
                    block = was.sealed;
                } else {
                    let mut sealer = sealer(&mut self.numbers);
                    log::seal(&mut sealer, &self.uuid, &now, &mut block).expect("a number");
                }
                chain = block[BLOCK_SIZE - 32..].try_into().expect("32 octets");
                image.set_block(at.address, &block);
            }
        }
    }

    /// Seals the nodes below a node, and then itself. `None` if it can't be
    /// one, or is above itself.
    fn seal_node(&mut self, image: &mut Image, address: u64) -> Option<Seal> {
        if let Some(seal) = self.done.get(&address) {
            return Some(*seal);
        }
        let blocks = DATA_START..image.blocks();
        if !blocks.contains(&address) || !self.above.insert(address) {
            return None;
        }
        let mut block = Box::new(*image.block(address));
        let node = NodeRef::new(&block);
        let inner = self.nodes.contains_key(&address) && !node.is_leaf();
        let count = if inner { node.count() } else { 0 };
        for i in 0..count.min((BLOCK_SIZE - HEADER_LEN) / CHILD_LEN) {
            let at = HEADER_LEN + i * CHILD_LEN + Key::LEN;
            let there = u64::from_be_bytes(block[at..at + 8].try_into().expect("8 octets"));
            if let Some(seal) = self.seal_node(image, there) {
                block[at + 16..at + 48].copy_from_slice(&seal.octets());
            }
        }
        self.above.remove(&address);
        let was = self.nodes.get(&address);
        let seal = match was {
            Some(was) if was.open == block => {
                block = was.sealed.clone();
                was.seal
            }
            _ => {
                let mut sealer = sealer(&mut self.numbers);
                let pointer = node::seal(&mut sealer, &self.uuid, address, &mut block);
                pointer.expect("a number").seal
            }
        };
        image.set_block(address, &block);
        self.done.insert(address, seal);
        Some(seal)
    }
}
