// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A tree's nodes and records in memory.
//!
//! **A change of the tree is a trial until its root was compared.** The store
//! remembers what the trial added, and what the new tree no longer needs.
//! [`Store::keep`] frees the second, and [`Store::undo`] the first. Between
//! them the old tree stays whole.

use alloc::{boxed::Box, vec::Vec};

use aspis_tree::{Addr, Link, Node, Nodes, ReadNodes, RecordRef, Sweep, hash, store::ReadError};

/// **How much of a tree a replica keeps.** A larger tree isn't taken, so a
/// source can't fill the program's memory. The program chooses them, since it
/// knows what else its heap has to hold.
///
/// They hold for each of two trees: while the whole tree is read anew, the
/// last good one stays. What the changes of some epochs add counts beside the
/// tree that they change, until the last of them is the tree. If there is no
/// room for that, the whole tree is read.
///
/// The authorization service has bounds of its own (`aspis_authz::limits`).
/// If it takes more than its readers do, one record too many leaves them
/// without a tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bounds {
    /// Nodes: one for each record and each marker, and nearly as many again.
    pub nodes: usize,
    /// The octets of all records.
    pub octets: usize,
}

/// Why the store can't go on: a bound was reached, or a node isn't there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct StoreError;

/// Things by number.
struct Slab<T> {
    all: Vec<Option<T>>,
    free: Vec<u64>,
}

impl<T> Slab<T> {
    fn new() -> Self {
        Self {
            all: Vec::new(),
            free: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        self.all.len() - self.free.len()
    }

    fn get(&self, at: Addr) -> Option<&T> {
        self.all.get(usize::try_from(at.0).ok()?)?.as_ref()
    }

    fn add(&mut self, thing: T) -> Addr {
        if let Some(at) = self.free.pop()
            && let Some(slot) = self.all.get_mut(at as usize)
        {
            *slot = Some(thing);
            return Addr(at);
        }
        self.all.push(Some(thing));
        Addr(self.all.len() as u64 - 1)
    }

    fn take(&mut self, at: Addr) -> Option<T> {
        let thing = self.all.get_mut(usize::try_from(at.0).ok()?)?.take()?;
        self.free.push(at.0);
        Some(thing)
    }
}

pub(crate) struct Store {
    bounds: Bounds,
    /// Whether the trial came to a bound.
    full: bool,
    nodes: Slab<Node>,
    records: Slab<Box<[u8]>>,
    octets: usize,
    // The trial's.
    added: Vec<Addr>,
    added_records: Vec<Addr>,
    freed: Vec<Addr>,
    detached: Vec<Link>,
}

impl Store {
    pub fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            full: false,
            nodes: Slab::new(),
            records: Slab::new(),
            octets: 0,
            added: Vec::new(),
            added_records: Vec::new(),
            freed: Vec::new(),
            detached: Vec::new(),
        }
    }

    /// Keeps a record, for the trial.
    pub fn record(&mut self, octets: Vec<u8>) -> Result<RecordRef, StoreError> {
        if self.octets.saturating_add(octets.len()) > self.bounds.octets {
            self.full = true;
            return Err(StoreError);
        }
        let len = u32::try_from(octets.len()).map_err(|_| StoreError)?;
        let hash = hash::record(&octets);
        self.octets += octets.len();
        let at = self.records.add(octets.into_boxed_slice());
        self.added_records.push(at);
        Ok(RecordRef { hash, len, at })
    }

    /// The octets of a record of the tree's.
    pub fn octets_of(&self, record: &RecordRef) -> Option<&[u8]> {
        self.records.get(record.at).map(|octets| &**octets)
    }

    fn drop_record(&mut self, at: Addr) {
        if let Some(octets) = self.records.take(at) {
            self.octets -= octets.len();
        }
    }

    fn drop_node(&mut self, at: Addr) {
        if let Some(Node::Leaf { record, .. }) = self.nodes.take(at) {
            self.drop_record(record.at);
        }
    }

    /// The new tree is the tree now.
    pub fn keep(&mut self) {
        (self.added, self.added_records) = (Vec::new(), Vec::new());
        // Each step frees a node, so this ends. A node that isn't there ends
        // it too, and then some memory isn't given back.
        let mut sweep = Sweep::new(core::mem::take(&mut self.detached));
        while let Ok(Some(_)) = sweep.step(self) {}
        for at in core::mem::take(&mut self.freed) {
            self.drop_node(at);
        }
    }

    /// The old tree stays.
    pub fn undo(&mut self) {
        self.full = false;
        (self.freed, self.detached) = (Vec::new(), Vec::new());
        for at in core::mem::take(&mut self.added) {
            self.nodes.take(at);
        }
        for at in core::mem::take(&mut self.added_records) {
            self.drop_record(at);
        }
    }

    /// Whether the trial ended at a bound, and not because it was wrong.
    pub const fn is_full(&self) -> bool {
        self.full
    }

    /// How many nodes and records there are, and the octets of the records.
    pub fn size(&self) -> (usize, usize, usize) {
        (self.nodes.len(), self.records.len(), self.octets)
    }
}

impl ReadNodes for Store {
    type Error = StoreError;

    fn read(&mut self, at: Addr) -> Result<Node, StoreError> {
        View(self).read(at)
    }
}

impl Nodes for Store {
    fn add(&mut self, node: &Node) -> Result<Addr, StoreError> {
        if self.nodes.len() >= self.bounds.nodes {
            self.full = true;
            return Err(StoreError);
        }
        let at = self.nodes.add(*node);
        self.added.push(at);
        Ok(at)
    }

    fn free(&mut self, at: Addr) -> Result<(), StoreError> {
        self.freed.push(at);
        Ok(())
    }

    fn detach(&mut self, subtree: Link) -> Result<(), StoreError> {
        self.detached.push(subtree);
        Ok(())
    }
}

/// The store, for a reader.
pub(crate) struct View<'a>(pub &'a Store);

impl ReadNodes for View<'_> {
    type Error = StoreError;

    fn read(&mut self, at: Addr) -> Result<Node, StoreError> {
        self.0.nodes.get(at).copied().ok_or(StoreError)
    }
}

/// The tree in memory isn't what it was. It can't happen, but by a fault of
/// this library's or of the memory. Nothing may be decided from it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Damaged;

impl From<ReadError<StoreError>> for Damaged {
    fn from(_: ReadError<StoreError>) -> Self {
        Self
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_trial_that_is_undone_leaves_nothing() {
        let bounds = Bounds {
            nodes: 0,
            octets: 10,
        };
        let mut store = Store::new(bounds);
        for _ in 0..3 {
            store.record(alloc::vec![1; 10]).unwrap();
            assert!(!store.is_full());
            assert_eq!(store.record(alloc::vec![1]), Err(StoreError));
            assert!(store.is_full());
            store.undo();
            assert!(!store.is_full());
            assert_eq!(store.size(), (0, 0, 0));
        }
    }
}
