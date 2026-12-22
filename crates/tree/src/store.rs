// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where nodes are kept. The library reads and writes them through these
//! traits, so C30 can put them in the object store (ADR 0084, rule 13).
//!
//! **A tree never changes in place.** [`apply`](crate::apply()) adds the
//! nodes that the new tree needs, and names those that only the old one
//! used. So the old root stays readable while the new one is written:
//!
//! 1. The caller applies a batch, and gets the new top.
//! 2. It makes the added nodes and the new top durable, in one step.
//! 3. Only then may the nodes given to [`Nodes::free`] and
//!    [`Nodes::detach`] go, and only if no older root is still in use.
//!
//! After an error, or a crash before step 2, the caller drops every node
//! that the call added, and forgets what it freed and detached. The old
//! tree is whole. The batch can then be applied again.
//!
//! **A store isn't trusted to be undamaged.** Every node that is read must
//! have the hash of the link that led to it, and lie where that link says.
//! So a damaged store gives [`ReadError::Damaged`], and never a wrong
//! answer. As each node lies below the one before it, no walk can loop.
//! What no hash covers is a record's address and length: whoever reads a
//! record compares its octets with [`RecordRef::hash`](crate::RecordRef).

use crate::{
    node::{Addr, Link, Node},
    path::Prefix,
};

/// Reads nodes.
pub trait ReadNodes {
    /// Why the store failed.
    type Error;

    /// The node at an address that this store gave out.
    fn read(&mut self, at: Addr) -> Result<Node, Self::Error>;
}

/// Reads and writes nodes. See the module for when a change takes effect.
pub trait Nodes: ReadNodes {
    /// Keeps a node, and says where.
    fn add(&mut self, node: &Node) -> Result<Addr, Self::Error>;

    /// Says that the new tree doesn't use this one node.
    fn free(&mut self, at: Addr) -> Result<(), Self::Error>;

    /// Says that the new tree uses nothing of this whole subtree, which a
    /// revocation dropped unread. [`Sweep`](crate::Sweep) frees it later.
    fn detach(&mut self, subtree: Link) -> Result<(), Self::Error>;
}

/// Why a tree can't be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReadError<E> {
    /// The store failed.
    Store(E),
    /// A node isn't the one that the tree has at its place.
    Damaged,
}

/// A subtree that hasn't been read: its link, and what is known of its
/// place.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Part {
    pub link: Link,
    /// Everything in the subtree is under this prefix. The subtree's own
    /// prefix can be longer.
    pub slot: Prefix,
}

impl Part {
    /// A tree, or a subtree of which only the link is known.
    pub const fn top(link: Link) -> Self {
        Self {
            link,
            slot: Prefix::NONE,
        }
    }

    /// The two halves of a branch.
    pub fn halves(prefix: &Prefix, left: Link, right: Link) -> [Self; 2] {
        let half = |link, bit| Self {
            link,
            slot: prefix.and(bit),
        };
        [half(left, false), half(right, true)]
    }

    /// Reads the subtree's top node, and checks that it is the one that the
    /// link names and that it lies in its slot. A branch's halves have
    /// longer slots than the branch, so a walk always gets deeper.
    pub fn read<N: ReadNodes>(&self, nodes: &mut N) -> Result<Node, ReadError<N::Error>> {
        let node = nodes.read(self.link.at).map_err(ReadError::Store)?;
        let place = node.place();
        let right = node.hash() == Ok(self.link.hash)
            && place.bits() >= self.slot.bits()
            && self.slot.covers(place.first());
        if right {
            Ok(node)
        } else {
            Err(ReadError::Damaged)
        }
    }
}
