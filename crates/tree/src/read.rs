// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reading a tree: one path, a range, and a subtree to be freed.

use alloc::vec::Vec;

use crate::{
    hash::{self, Hash},
    node::{Link, Node, RecordRef},
    path::{Path, Prefix},
    store::{Nodes, Part, ReadError, ReadNodes},
};

/// The root of a tree, which its signed root commits to.
pub fn root(top: Option<Link>) -> Hash {
    top.map_or_else(hash::empty, |link| link.hash)
}

/// What a tree holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item {
    /// A record at a path.
    Leaf {
        /// The path.
        path: Path,
        /// The record.
        record: RecordRef,
    },
    /// A revoked branch.
    Marker {
        /// The branch.
        prefix: Prefix,
        /// When it was revoked.
        epoch: u64,
    },
}

impl Item {
    /// Its place: a leaf's whole path, or a marker's prefix.
    pub const fn place(&self) -> Prefix {
        match self {
            Self::Leaf { path, .. } => Prefix::whole(path),
            Self::Marker { prefix, .. } => *prefix,
        }
    }

    pub(crate) const fn node(&self) -> Node {
        match *self {
            Self::Leaf { path, record } => Node::Leaf { path, record },
            Self::Marker { prefix, epoch } => Node::Marker { prefix, epoch },
        }
    }
}

/// What a tree has at a path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Found {
    /// A record.
    Present(RecordRef),
    /// The path is in a revoked branch.
    Revoked {
        /// The branch.
        prefix: Prefix,
        /// When it was revoked.
        epoch: u64,
    },
    /// Nothing.
    Absent,
}

/// What the tree has at a path.
pub fn get<N: ReadNodes>(
    nodes: &mut N,
    top: Option<Link>,
    path: &Path,
) -> Result<Found, ReadError<N::Error>> {
    Ok(match follow(nodes, top, path, |_, _| {})? {
        Some(Node::Leaf { path: at, record }) if at == *path => Found::Present(record),
        Some(Node::Marker { prefix, epoch }) if prefix.covers(path) => {
            Found::Revoked { prefix, epoch }
        }
        _ => Found::Absent,
    })
}

/// Follows a path to where it ends: a leaf, a marker, or a branch that the
/// path leaves above the branch's bit. `None` if the tree is empty. `step`
/// gets the bit number of each branch passed, and the hash of the half that
/// the path doesn't take.
pub(crate) fn follow<N: ReadNodes>(
    nodes: &mut N,
    top: Option<Link>,
    path: &Path,
    mut step: impl FnMut(u16, &Hash),
) -> Result<Option<Node>, ReadError<N::Error>> {
    let Some(mut part) = top.map(Part::top) else {
        return Ok(None);
    };
    loop {
        // Each turn is deeper than the one before, or `read` fails.
        let node = part.read(nodes)?;
        let (prefix, left, right) = match node {
            Node::Branch {
                prefix,
                left,
                right,
            } if prefix.covers(path) => (prefix, left, right),
            _ => return Ok(Some(node)),
        };
        let [left, right] = Part::halves(&prefix, left, right);
        let sibling;
        (part, sibling) = if path.bit(prefix.bits()) {
            (right, left)
        } else {
            (left, right)
        };
        step(prefix.bits(), &sibling.link.hash);
    }
}

/// Reads the items under a prefix, in path order.
///
/// A marker on a branch that holds the whole prefix is an item too: it says
/// that everything under the prefix is revoked.
#[derive(Clone, Debug)]
pub struct Cursor {
    /// What is left, the next part last.
    parts: Vec<Part>,
    under: Prefix,
    after: Option<Path>,
}

impl Cursor {
    /// A cursor over the items that cover a path under `under` and, if
    /// `after` is given, a path after it.
    ///
    /// To go on later, perhaps in a newer tree, give the last path of the
    /// last item's place ([`Prefix::last`]). Then no item is missed or comes
    /// twice. If a wider branch has been revoked since, its marker comes
    /// next, though it starts before `after`, but only if it also covers a
    /// path after `after`. So going on doesn't always tell of a revocation
    /// of the items before `after`. A caller that must know whether they
    /// still stand lists again from the start in the new tree.
    pub fn new(top: Option<Link>, under: Prefix, after: Option<Path>) -> Self {
        Self {
            parts: top.map(Part::top).into_iter().collect(),
            under,
            after,
        }
    }

    fn wanted(&self, place: &Prefix) -> bool {
        place.overlaps(&self.under) && self.after.is_none_or(|after| place.last() > after)
    }

    /// The next item, or `None` at the end. After an error the cursor
    /// stands where it stood, so the call can be made again.
    pub fn next<N: ReadNodes>(
        &mut self,
        nodes: &mut N,
    ) -> Result<Option<Item>, ReadError<N::Error>> {
        while let Some(part) = self.parts.last() {
            let node = part.read(nodes)?;
            self.parts.pop();
            if !self.wanted(&node.place()) {
                continue;
            }
            match node {
                Node::Branch {
                    prefix,
                    left,
                    right,
                } => {
                    let [left, right] = Part::halves(&prefix, left, right);
                    for half in [right, left] {
                        if self.wanted(&half.slot) {
                            self.parts.push(half);
                        }
                    }
                }
                Node::Leaf { path, record } => return Ok(Some(Item::Leaf { path, record })),
                Node::Marker { prefix, epoch } => {
                    return Ok(Some(Item::Marker { prefix, epoch }));
                }
            }
        }
        Ok(None)
    }
}

/// Frees subtrees that [`Nodes::detach`] was given, one node at a time, and
/// hands out each item that they held. So the work can be spread over many
/// small transactions, and the audit log can say what a revocation removed.
#[derive(Clone, Debug)]
pub struct Sweep {
    parts: Vec<Part>,
}

/// What one step of a [`Sweep`] freed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Swept {
    /// A branch.
    Branch,
    /// A leaf or a marker, and what it held.
    Item(Item),
}

impl Sweep {
    /// A sweep of these subtrees, the last one first.
    pub fn new(subtrees: impl IntoIterator<Item = Link>) -> Self {
        Self {
            parts: subtrees.into_iter().map(Part::top).collect(),
        }
    }

    /// The subtrees that are left. A step frees a branch and leaves its
    /// halves, so what is left must be stored with each step that is made
    /// durable, for [`Sweep::new`] after a crash. One subtree leaves at most
    /// 261 at any time.
    pub fn left(&self) -> impl ExactSizeIterator<Item = Link> + '_ {
        self.parts.iter().map(|part| part.link)
    }

    /// Frees one node. `None` when nothing is left. After an error the
    /// sweep stands where it stood.
    pub fn step<N: Nodes>(&mut self, nodes: &mut N) -> Result<Option<Swept>, ReadError<N::Error>> {
        let Some(part) = self.parts.last().copied() else {
            return Ok(None);
        };
        let node = part.read(nodes)?;
        nodes.free(part.link.at).map_err(ReadError::Store)?;
        self.parts.pop();
        Ok(Some(match node {
            Node::Branch {
                prefix,
                left,
                right,
            } => {
                let [left, right] = Part::halves(&prefix, left, right);
                self.parts.extend([right, left]);
                Swept::Branch
            }
            Node::Leaf { path, record } => Swept::Item(Item::Leaf { path, record }),
            Node::Marker { prefix, epoch } => Swept::Item(Item::Marker { prefix, epoch }),
        }))
    }
}
