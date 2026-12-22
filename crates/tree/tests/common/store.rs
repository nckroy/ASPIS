// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A store in memory that follows the rules of `aspis_tree::store`: a
//! change takes effect when it is committed, and an abandoned one leaves
//! nothing. It keeps nodes in their stored form, counts calls, and fails at
//! one when told to.
//!
//! It is also what stops a library that loops: a store takes a limited
//! number of calls, and then panics.

use std::collections::{BTreeMap, BTreeSet};

use aspis_tree::{Addr, Item, Link, Node, Nodes, ReadNodes, Sweep, Swept};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fail;

/// The most calls one store takes. The largest test makes under 400,000.
const CALLS: usize = 5_000_000;
/// The most nodes that one change adds. The largest test adds 60,000.
const ADDED: usize = 100_000;

#[derive(Clone, Default, Debug)]
pub struct Store {
    pub nodes: BTreeMap<u64, [u8; Node::STORED_LEN]>,
    next: u64,
    added: Vec<u64>,
    freed: BTreeSet<u64>,
    pub detached: Vec<Link>,
    pub calls: usize,
    pub reads: usize,
    /// The number of the call that fails.
    pub fail_at: Option<usize>,
}

impl Store {
    fn call(&mut self) -> Result<(), Fail> {
        let n = self.calls;
        self.calls += 1;
        assert!(n < CALLS, "the library calls the store without end");
        if self.fail_at == Some(n) {
            return Err(Fail);
        }
        Ok(())
    }

    /// The new tree is durable: what only the old one used can go. Sweeps
    /// what was detached, and gives the items in it.
    pub fn commit(&mut self) -> Vec<Item> {
        let mut sweep = Sweep::new(std::mem::take(&mut self.detached));
        let mut items = Vec::new();
        // Each step frees another node, and `free` refuses one twice.
        while let Some(swept) = sweep.step(self).unwrap() {
            assert!(sweep.left().len() <= 261 + 13);
            if let Swept::Item(item) = swept {
                items.push(item);
            }
        }
        for at in std::mem::take(&mut self.freed) {
            self.nodes.remove(&at).unwrap();
        }
        self.added.clear();
        items
    }

    /// The change failed: what it added goes, and nothing else.
    pub fn abandon(&mut self) {
        for at in self.added.drain(..) {
            self.nodes.remove(&at).unwrap();
        }
        self.freed.clear();
        self.detached.clear();
    }

    pub fn node(&self, at: Addr) -> Node {
        Node::decode(&self.nodes[&at.0]).unwrap()
    }
}

impl ReadNodes for Store {
    type Error = Fail;

    fn read(&mut self, at: Addr) -> Result<Node, Fail> {
        self.call()?;
        self.reads += 1;
        assert!(!self.freed.contains(&at.0), "a read of a freed node");
        Ok(self.node(at))
    }
}

impl Nodes for Store {
    fn add(&mut self, node: &Node) -> Result<Addr, Fail> {
        self.call()?;
        self.next += 1;
        self.nodes.insert(self.next, node.encode().unwrap());
        self.added.push(self.next);
        assert!(self.added.len() <= ADDED, "the library adds without end");
        Ok(Addr(self.next))
    }

    fn free(&mut self, at: Addr) -> Result<(), Fail> {
        self.call()?;
        assert!(self.nodes.contains_key(&at.0) && !self.added.contains(&at.0));
        assert!(self.freed.insert(at.0), "a node freed twice");
        Ok(())
    }

    fn detach(&mut self, subtree: Link) -> Result<(), Fail> {
        self.call()?;
        assert!(self.nodes.contains_key(&subtree.at.0));
        self.detached.push(subtree);
        Ok(())
    }
}
