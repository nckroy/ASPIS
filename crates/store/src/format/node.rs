// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tree's nodes (ADR 0077, rules 2 and 5).
//!
//! | Octets | Field |
//! |---|---|
//! | 0–15 | the node's number, masked ([`seal`](mod@crate::seal)) |
//! | 16–31 | its tag |
//! | 32 | kind, u8: 1 interior, 2 leaf |
//! | 33 | level, u8: 0 in a leaf, at most 11 |
//! | 34–35 | the number of entries, u16 |
//! | 36–37 | the octets of entries, u16 |
//! | 38–39 | zero |
//! | 40–47 | its generation, u64: its pointer's birth |
//! | 48–55 | its owner, u64: 1, the object tree |
//! | 56–63 | the node's own address, u64 |
//! | 64–4095 | the entries, packed, in strictly ascending order of their keys, then zeros |
//!
//! **Everything from octet 32 on is encrypted.** What is bound to it is
//! `aspis-store-node`, the volume's UUID and the node's address, 40 octets.
//! So a node looks like any other block, and only somebody with the key can
//! tell what it is. With the key, [`scan`] can: a tag that fits says that the
//! block is a node of this volume at this address, without its parent.
//!
//! **A node in memory is open,** and its first 32 octets, which then mean
//! nothing, are zero.
//!
//! An interior node's entry, 92 octets, is a child's lower bound, a
//! [`Key`], and the child's [`Pointer`]. A leaf's is a record:
//!
//! | Octets | Field |
//! |---|---|
//! | 0–43 | the [`Key`] |
//! | 44 | the value's kind, u8 ([`record`](super::record)) |
//! | 45 | zero |
//! | 46–47 | the value's length, u16 |
//! | 48– | the value |
//!
//! Between nodes ([`belongs`] checks a child against its parent):
//!
//! - Every key of a child is at least the child's lower bound, and less
//!   than the next child's.
//! - An interior node's first key is its own lower bound, which is
//!   [`Key::MIN`] at the tree's left edge. A leaf's first key may be
//!   greater than its bound.
//! - Every node but the root has at least [`MIN_FILL`] octets of entries.
//!   The space the volume reserves for metadata depends on it.
//! - A root that is an interior node has at least two children.
//!
//! [`NodeRef`] reads a node, and [`NodeMut`] changes one in place. Both
//! name an entry by its index. An accessor of a node that nobody checked
//! gives nonsense or nothing, and never panics.

use aspis_object_id::Uuid;

use super::{
    EditError, Refusal, Volume, is_data_address,
    key::Key,
    octets::{array, clear, is_zero, part, put, shift, u8_at, u16_at, u64_at},
    pointer::Pointer,
    record::Value,
};
use crate::{
    BLOCK_SIZE, Error, KEY_LEN,
    seal::{self, Seal, Sealer, numbers::Source},
};

/// A node's header, in octets.
pub const HEADER_LEN: usize = 64;
/// The octets of entries a node has room for.
pub const CAPACITY: usize = BLOCK_SIZE - HEADER_LEN;
/// The fewest octets of entries a node other than the root has.
pub const MIN_FILL: usize = CAPACITY / 4;
/// An interior node's entry, in octets.
pub const CHILD_LEN: usize = Key::LEN + Pointer::LEN;
/// What a record takes in a leaf besides its value, in octets.
pub const RECORD_HEADER_LEN: usize = Key::LEN + 4;
/// The root's level at most: the tree is at most 12 nodes deep.
pub const MAX_LEVEL: u8 = 11;

/// What begins a node's associated data.
const NODE_DOMAIN: &[u8; 16] = b"aspis-store-node";
const KIND_INTERIOR: u8 = 1;
const KIND_LEAF: u8 = 2;
const OWNER_TREE: u64 = 1;

const AT_KIND: usize = Seal::LEN;
const AT_LEVEL: usize = 33;
const AT_COUNT: usize = 34;
const AT_USED: usize = 36;
const AT_ZERO: usize = 38;
const AT_GENERATION: usize = 40;
const AT_OWNER: usize = 48;
const AT_ADDRESS: usize = 56;

/// Where a node belongs: what its parent, or the root record, says of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    /// The pointer to it.
    pub pointer: Pointer,
    /// Its level.
    pub level: u8,
    /// Its lower bound.
    pub lower: Key,
    /// The bound that every key of it is less than, if there is one.
    pub upper: Option<Key>,
    /// Whether it is the tree's root.
    pub root: bool,
}

/// Opens `block` in place, if it is the node that belongs at `place` in
/// `volume`, and checks it in full.
///
/// `Checksum` if it isn't the one that the place's pointer names. Then it has
/// nothing open in it.
pub fn open<'a>(
    block: &'a mut [u8; BLOCK_SIZE],
    key: &[u8; KEY_LEN],
    volume: &Volume,
    place: &Place,
) -> Result<NodeRef<'a>, Refusal> {
    let Pointer { address, seal, .. } = place.pointer;
    if array(block, 0) != seal.masked(key, address) {
        return Err(Refusal::Checksum);
    }
    open_with(block, key, &volume.uuid, address, &seal)?;
    belongs(block, volume, place)
}

/// Opens `block` in place, if it is a node of this volume at `address`,
/// whatever names it, and gives what it was sealed with. That is how a tool
/// finds the nodes of a volume whose tree is damaged. It checks nothing
/// else.
pub fn scan(
    block: &mut [u8; BLOCK_SIZE],
    key: &[u8; KEY_LEN],
    volume: &Uuid,
    address: u64,
) -> Result<Seal, Refusal> {
    let seal = Seal::unmasked(key, address, &array(block, 0));
    open_with(block, key, volume, address, &seal)?;
    Ok(seal)
}

fn open_with(
    block: &mut [u8; BLOCK_SIZE],
    key: &[u8; KEY_LEN],
    volume: &Uuid,
    address: u64,
    seal: &Seal,
) -> Result<(), Refusal> {
    let (head, rest) = block.split_at_mut(Seal::LEN);
    seal::open(key, seal, address, &bound(volume, address), rest)?;
    head.fill(0);
    Ok(())
}

/// Seals an open node in place, for `address`, and gives what names it.
pub(crate) fn seal<S: Source>(
    sealer: &mut Sealer<'_, S>,
    volume: &Uuid,
    address: u64,
    block: &mut [u8; BLOCK_SIZE],
) -> Result<Pointer, Error> {
    let birth = NodeRef(block).generation();
    let (head, rest) = block.split_at_mut(Seal::LEN);
    let seal = sealer.seal(address, &bound(volume, address), rest)?;
    put(head, 0, &seal.masked(sealer.key, address));
    Ok(Pointer {
        address,
        birth,
        seal,
    })
}

/// What is bound to a node.
fn bound(volume: &Uuid, address: u64) -> [u8; 40] {
    seal::bound(NODE_DOMAIN, &[volume.as_octets(), &address.to_be_bytes()])
}

/// Checks that `octets`, which are open, are the node that belongs at `place`
/// in `volume`: all of [`open`] but the seal.
pub fn belongs<'a>(
    octets: &'a [u8],
    volume: &Volume,
    place: &Place,
) -> Result<NodeRef<'a>, Refusal> {
    let node = NodeRef::check(octets)?;
    if node.address() != place.pointer.address {
        return Err(Refusal::Address);
    }
    if node.generation() != place.pointer.birth {
        return Err(Refusal::Generation);
    }
    if node.level() != place.level {
        return Err(Refusal::Level);
    }
    let underfull = if place.root {
        !node.is_leaf() && node.count() < 2
    } else {
        node.is_underfull()
    };
    if underfull {
        return Err(Refusal::Fill);
    }
    let first = node.key(0);
    let low = if node.is_leaf() {
        first.is_none_or(|k| k >= place.lower)
    } else {
        first == Some(place.lower)
    };
    let last = node.count().checked_sub(1).and_then(|i| node.key(i));
    let high = match (last, place.upper) {
        (Some(last), Some(upper)) => last < upper,
        _ => true,
    };
    if !(low && high) {
        return Err(Refusal::Range);
    }
    for (_, content) in node.entries() {
        if let Content::Child(p) | Content::Record(Value::Page(p)) = content {
            p.check_volume(volume)?;
        }
    }
    Ok(node)
}

/// What an entry holds, besides its key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Content<'a> {
    /// An interior node's: where the child is.
    Child(Pointer),
    /// A leaf's: the record's value.
    Record(Value<'a>),
}

/// A node, to read.
#[derive(Clone, Copy)]
pub struct NodeRef<'a>(&'a [u8; BLOCK_SIZE]);

/// An entry's place in its node.
#[derive(Clone, Copy)]
struct Span {
    /// The offset in the block.
    at: usize,
    /// The length in octets.
    len: usize,
}

/// The places of a node's entries, in order. It stops at the first that
/// doesn't fit the octets the header gives.
struct Spans<'a> {
    node: NodeRef<'a>,
    at: usize,
    end: usize,
    left: usize,
}

impl Iterator for Spans<'_> {
    type Item = Span;

    fn next(&mut self) -> Option<Span> {
        self.left = self.left.checked_sub(1)?;
        let fixed = if self.node.is_leaf() {
            RECORD_HEADER_LEN
        } else {
            CHILD_LEN
        };
        if self.at + fixed > self.end {
            return None;
        }
        let len = if self.node.is_leaf() {
            fixed + usize::from(u16_at(self.node.0, self.at + Key::LEN + 2))
        } else {
            fixed
        };
        if self.at + len > self.end {
            return None;
        }
        let span = Span { at: self.at, len };
        self.at += len;
        Some(span)
    }
}

impl<'a> NodeRef<'a> {
    /// Reads a node that was checked when it was read from the disk, or
    /// that this code wrote.
    pub const fn new(block: &'a [u8; BLOCK_SIZE]) -> Self {
        Self(block)
    }

    /// Checks everything about an open node that it says of itself: every
    /// octet of it, but not whether it belongs where it is ([`belongs`]).
    pub fn check(octets: &'a [u8]) -> Result<Self, Refusal> {
        let block: &[u8; BLOCK_SIZE] = octets.try_into().map_err(|_| Refusal::Length)?;
        let node = Self(block);
        match (u8_at(block, AT_KIND), node.level()) {
            (KIND_LEAF, 0) | (KIND_INTERIOR, 1..=MAX_LEVEL) => {}
            (KIND_LEAF | KIND_INTERIOR, _) => return Err(Refusal::Level),
            _ => return Err(Refusal::Kind),
        }
        if !is_zero(block, 0, Seal::LEN) || !is_zero(block, AT_ZERO, AT_GENERATION) {
            return Err(Refusal::Reserved);
        }
        if u64_at(block, AT_OWNER) != OWNER_TREE {
            return Err(Refusal::Owner);
        }
        if !is_data_address(node.address()) {
            return Err(Refusal::Address);
        }
        if node.generation() == 0 {
            return Err(Refusal::Generation);
        }
        if node.used() > CAPACITY || (!node.is_leaf() && node.count() == 0) {
            return Err(Refusal::Count);
        }
        let mut before: Option<Key> = None;
        let (mut count, mut end) = (0, HEADER_LEN);
        for span in node.spans() {
            let key = node.key_at(span);
            node.check_entry(span, &key, before.is_none())?;
            if before.is_some_and(|b| b >= key) {
                return Err(Refusal::Order);
            }
            before = Some(key);
            count += 1;
            end = span.at + span.len;
        }
        if count != node.count() || end != HEADER_LEN + node.used() {
            return Err(Refusal::Count);
        }
        if !is_zero(block, end, BLOCK_SIZE) {
            return Err(Refusal::Reserved);
        }
        Ok(node)
    }

    fn check_entry(&self, span: Span, key: &Key, first: bool) -> Result<(), Refusal> {
        if self.is_leaf() {
            if u8_at(self.0, span.at + Key::LEN + 1) != 0 {
                return Err(Refusal::Reserved);
            }
            self.value_at(span, key).map(|_| ())
        } else {
            // A bound is the key of a record that was there once, or the
            // tree's left edge.
            if !(first && *key == Key::MIN) {
                key.part()?;
            }
            self.pointer_at(span).check(self.generation())
        }
    }

    /// The node's octets.
    pub const fn octets(&self) -> &'a [u8; BLOCK_SIZE] {
        self.0
    }

    /// Whether the node is a leaf.
    pub fn is_leaf(&self) -> bool {
        self.level() == 0
    }

    /// The node's level: 0 for a leaf.
    pub fn level(&self) -> u8 {
        u8_at(self.0, AT_LEVEL)
    }

    /// How many entries it has.
    pub fn count(&self) -> usize {
        u16_at(self.0, AT_COUNT).into()
    }

    /// How many octets its entries take.
    pub fn used(&self) -> usize {
        u16_at(self.0, AT_USED).into()
    }

    /// Whether it has fewer octets of entries than a node other than the
    /// root may.
    pub fn is_underfull(&self) -> bool {
        self.used() < MIN_FILL
    }

    /// The node's own address.
    pub fn address(&self) -> u64 {
        u64_at(self.0, AT_ADDRESS)
    }

    /// The generation it was written in.
    pub fn generation(&self) -> u64 {
        u64_at(self.0, AT_GENERATION)
    }

    fn spans(&self) -> Spans<'a> {
        Spans {
            node: *self,
            at: HEADER_LEN,
            end: (HEADER_LEN + self.used()).min(BLOCK_SIZE),
            left: self.count(),
        }
    }

    fn key_at(&self, span: Span) -> Key {
        Key::from_octets(&array(self.0, span.at))
    }

    fn pointer_at(&self, span: Span) -> Pointer {
        Pointer::from_octets(&array(self.0, span.at + Key::LEN))
    }

    fn value_at(&self, span: Span, key: &Key) -> Result<Value<'a>, Refusal> {
        Value::decode(
            key,
            u8_at(self.0, span.at + Key::LEN),
            part(self.0, span.at + RECORD_HEADER_LEN, span.at + span.len),
            self.generation(),
        )
    }

    fn content_at(&self, span: Span) -> Option<(Key, Content<'a>)> {
        let key = self.key_at(span);
        let content = if self.is_leaf() {
            Content::Record(self.value_at(span, &key).ok()?)
        } else {
            Content::Child(self.pointer_at(span))
        };
        Some((key, content))
    }

    /// The entries, in order.
    pub fn entries(&self) -> impl Iterator<Item = (Key, Content<'a>)> + use<'a> {
        let node = *self;
        self.spans().map_while(move |s| node.content_at(s))
    }

    /// The entry at `index`.
    pub fn entry(&self, index: usize) -> Option<(Key, Content<'a>)> {
        self.content_at(self.spans().nth(index)?)
    }

    /// The key of the entry at `index`.
    pub fn key(&self, index: usize) -> Option<Key> {
        Some(self.key_at(self.spans().nth(index)?))
    }

    /// An interior node's child at `index`: its lower bound and where it
    /// is.
    pub fn child(&self, index: usize) -> Option<(Key, Pointer)> {
        match self.entry(index)? {
            (key, Content::Child(p)) => Some((key, p)),
            _ => None,
        }
    }

    /// A leaf's record at `index`.
    pub fn record(&self, index: usize) -> Option<(Key, Value<'a>)> {
        match self.entry(index)? {
            (key, Content::Record(v)) => Some((key, v)),
            _ => None,
        }
    }

    /// The index of `key`'s entry, or the index where it would go.
    pub fn search(&self, key: &Key) -> Result<usize, usize> {
        let key = key.octets();
        let mut index = 0;
        for span in self.spans() {
            // Keys compare as their octets do.
            match part(self.0, span.at, span.at + Key::LEN).cmp(key.as_slice()) {
                core::cmp::Ordering::Less => index += 1,
                core::cmp::Ordering::Equal => return Ok(index),
                core::cmp::Ordering::Greater => break,
            }
        }
        Err(index)
    }

    /// The index of the child of an interior node that `key` belongs to:
    /// the last whose lower bound isn't past it.
    pub fn route(&self, key: &Key) -> Option<usize> {
        match self.search(key) {
            _ if self.is_leaf() => None,
            Ok(index) => Some(index),
            Err(index) => index.checked_sub(1),
        }
    }

    /// The octets that a leaf's record of this value takes.
    pub const fn record_len(value: &Value<'_>) -> usize {
        RECORD_HEADER_LEN + value.octets_len()
    }
}

/// A node, to change in place.
///
/// Every change leaves a block that [`NodeRef::check`] accepts, or refuses
/// and leaves the block as it was. The rules between nodes are the tree's
/// to keep: [`MIN_FILL`] and each child's bounds.
pub struct NodeMut<'a>(&'a mut [u8; BLOCK_SIZE]);

impl<'a> NodeMut<'a> {
    /// Changes a node that was checked when it was read, or that this code
    /// wrote.
    pub const fn new(block: &'a mut [u8; BLOCK_SIZE]) -> Self {
        Self(block)
    }

    /// Makes `block` a node with no entries. An interior node needs one
    /// before it is written, and every node an address in the volume and a
    /// generation of at least 1.
    pub fn init(block: &'a mut [u8; BLOCK_SIZE], level: u8, address: u64, generation: u64) -> Self {
        block.fill(0);
        let kind = if level == 0 { KIND_LEAF } else { KIND_INTERIOR };
        put(block, AT_KIND, &[kind, level]);
        put(block, AT_OWNER, &OWNER_TREE.to_be_bytes());
        let mut node = Self(block);
        node.relocate(address, generation);
        node
    }

    /// Gives the node another address and generation: the copy that
    /// copy-on-write makes.
    pub fn relocate(&mut self, address: u64, generation: u64) {
        put(self.0, AT_ADDRESS, &address.to_be_bytes());
        put(self.0, AT_GENERATION, &generation.to_be_bytes());
    }

    /// The node, to read.
    pub const fn view(&self) -> NodeRef<'_> {
        NodeRef(self.0)
    }

    fn set_extent(&mut self, count: usize, used: usize) {
        // Both are at most CAPACITY, so neither is cut.
        put(self.0, AT_COUNT, &(count as u16).to_be_bytes());
        put(self.0, AT_USED, &(used as u16).to_be_bytes());
    }

    /// Makes room for an entry of `key` of `len` octets, in place of the
    /// one it has, if any, and gives its index and its offset.
    fn open(&mut self, key: &Key, len: usize) -> Result<(usize, usize), EditError> {
        let view = self.view();
        let (used, count) = (view.used(), view.count());
        let (index, old) = match view.search(key) {
            Ok(i) => (i, view.spans().nth(i)),
            Err(i) => (i, None),
        };
        let at = match old {
            Some(span) => span.at,
            None => view
                .spans()
                .nth(index)
                .map_or(HEADER_LEN + used, |span| span.at),
        };
        let old_len = old.map_or(0, |span| span.len);
        let now = (used + len).checked_sub(old_len).ok_or(EditError::Misuse)?;
        if now > CAPACITY {
            return Err(EditError::NoRoom);
        }
        let (end, new_end) = (HEADER_LEN + used, HEADER_LEN + now);
        shift(self.0, at + old_len, end, at + len);
        clear(self.0, new_end, end);
        self.set_extent(count + usize::from(old.is_none()), now);
        Ok((index, at))
    }

    /// Puts a record in a leaf, in place of the one its key has, if any,
    /// and gives its index.
    pub fn put_record(&mut self, key: &Key, value: &Value<'_>) -> Result<usize, EditError> {
        let view = self.view();
        if !view.is_leaf() || value.check(key, view.generation()).is_err() {
            return Err(EditError::Misuse);
        }
        let (index, at) = self.open(key, NodeRef::record_len(value))?;
        // A checked value has at most MAX_ATTRIBUTE octets.
        let [high, low] = (value.octets_len() as u16).to_be_bytes();
        put(self.0, at, &key.octets());
        put(self.0, at + Key::LEN, &[value.kind(), 0, high, low]);
        value.write(self.0, at + RECORD_HEADER_LEN);
        Ok(index)
    }

    /// Puts a child in an interior node, in place of the one with this
    /// lower bound, if any, and gives its index.
    pub fn put_child(&mut self, lower: &Key, pointer: &Pointer) -> Result<usize, EditError> {
        let view = self.view();
        let edge = *lower == Key::MIN;
        if view.is_leaf()
            || pointer.check(view.generation()).is_err()
            || !(edge || lower.part().is_ok())
        {
            return Err(EditError::Misuse);
        }
        let (index, at) = self.open(lower, CHILD_LEN)?;
        put(self.0, at, &lower.octets());
        put(self.0, at + Key::LEN, &pointer.octets());
        Ok(index)
    }

    /// Changes where the child at `index` is, and keeps its lower bound.
    pub fn set_pointer(&mut self, index: usize, pointer: &Pointer) -> Result<(), EditError> {
        let view = self.view();
        let span = view.spans().nth(index).ok_or(EditError::Misuse)?;
        if view.is_leaf() || pointer.check(view.generation()).is_err() {
            return Err(EditError::Misuse);
        }
        put(self.0, span.at + Key::LEN, &pointer.octets());
        Ok(())
    }

    /// Removes the entry at `index`.
    pub fn remove(&mut self, index: usize) -> Result<(), EditError> {
        let view = self.view();
        let (used, count) = (view.used(), view.count());
        let span = view.spans().nth(index).ok_or(EditError::Misuse)?;
        let end = HEADER_LEN + used;
        shift(self.0, span.at + span.len, end, span.at);
        clear(self.0, end - span.len, end);
        self.set_extent(count - 1, used - span.len);
        Ok(())
    }

    /// Shares the entries of this node and of `right`, the next one of its
    /// level, as evenly as their octets allow, and gives the first key of
    /// `right`, its new lower bound.
    ///
    /// With an empty `right`, this splits a node. A node that had no room
    /// for an entry leaves two that both have more than [`MIN_FILL`]
    /// octets and room for any entry.
    pub fn share(&mut self, right: &mut NodeMut<'_>) -> Result<Key, EditError> {
        self.check_neighbor(&right.view())?;
        let (l, r) = (self.view(), right.view());
        let (left_count, left_used) = (l.count(), l.used());
        let (right_count, right_used) = (r.count(), r.used());
        let total = left_used + right_used;

        // The cut after `count` entries of both, `used` octets, whose
        // sides differ least. Each side gets an entry.
        let mut best: Option<(usize, usize, usize)> = None;
        let (mut count, mut used) = (0, 0);
        for span in l.spans().chain(r.spans()) {
            count += 1;
            used += span.len;
            let apart = used.abs_diff(total - used);
            if count < left_count + right_count && best.is_none_or(|b| apart < b.2) {
                best = Some((count, used, apart));
            }
        }
        let (cut, cut_used, _) = best.ok_or(EditError::Misuse)?;
        if cut_used > CAPACITY || total - cut_used > CAPACITY {
            return Err(EditError::Misuse);
        }

        if cut_used <= left_used {
            // The end of the left node goes before the right one's.
            let moved = left_used - cut_used;
            let end = HEADER_LEN + left_used;
            shift(
                right.0,
                HEADER_LEN,
                HEADER_LEN + right_used,
                HEADER_LEN + moved,
            );
            put(right.0, HEADER_LEN, part(self.0, end - moved, end));
            clear(self.0, end - moved, end);
        } else {
            // The start of the right node goes after the left one's.
            let moved = cut_used - left_used;
            let end = HEADER_LEN + right_used;
            put(
                self.0,
                HEADER_LEN + left_used,
                part(right.0, HEADER_LEN, HEADER_LEN + moved),
            );
            shift(right.0, HEADER_LEN + moved, end, HEADER_LEN);
            clear(right.0, end - moved, end);
        }
        self.set_extent(cut, cut_used);
        right.set_extent(left_count + right_count - cut, total - cut_used);
        right.view().key(0).ok_or(EditError::Misuse)
    }

    /// Takes in every entry of `right`, the next node of this one's level,
    /// which the caller then frees.
    pub fn merge(&mut self, right: &NodeRef<'_>) -> Result<(), EditError> {
        self.check_neighbor(right)?;
        let (used, count) = (self.view().used(), self.view().count());
        let total = used + right.used();
        if total > CAPACITY {
            return Err(EditError::NoRoom);
        }
        put(
            self.0,
            HEADER_LEN + used,
            part(right.0, HEADER_LEN, HEADER_LEN + right.used()),
        );
        self.set_extent(count + right.count(), total);
        Ok(())
    }

    /// Checks that `right` can come after this node: the same level, the
    /// same generation, since both are being changed, and greater keys.
    fn check_neighbor(&self, right: &NodeRef<'_>) -> Result<(), EditError> {
        let left = self.view();
        let last = left.count().checked_sub(1).and_then(|i| left.key(i));
        let ordered = match (last, right.key(0)) {
            (Some(l), Some(r)) => l < r,
            _ => true,
        };
        if left.level() != right.level() || left.generation() != right.generation() || !ordered {
            return Err(EditError::Misuse);
        }
        Ok(())
    }
}
