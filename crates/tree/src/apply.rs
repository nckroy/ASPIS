// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Changing a tree by a batch.

use alloc::vec::Vec;

use crate::{
    RECORD_MAX,
    build::{Builder, in_order},
    hash::Hash,
    node::{Link, Node, RecordRef, marker_length},
    path::{Path, Prefix},
    read::Item,
    store::{Nodes, Part, ReadError},
};

/// What a writer expects at a path, so that a lost race is noticed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Was {
    /// Anything.
    Any,
    /// No record.
    Absent,
    /// The record with this hash.
    Record(Hash),
}

impl Was {
    fn holds(&self, old: Option<Hash>) -> bool {
        match self {
            Self::Any => true,
            Self::Absent => old.is_none(),
            Self::Record(hash) => old == Some(*hash),
        }
    }
}

/// One change of a tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    /// Writes a record at a path, in place of one that is there.
    Put {
        /// The path.
        path: Path,
        /// The record.
        record: RecordRef,
        /// What must be there now.
        was: Was,
    },
    /// Takes the record at a path away. There must be one.
    Delete {
        /// The path.
        path: Path,
        /// What must be there now.
        was: Was,
    },
    /// Marks a branch as revoked, in place of everything in it (ADR 0084,
    /// rule 2). [`key::Unit`](crate::key::Unit) says which branches a
    /// writer may mark. This takes any prefix of 2 to 33 whole octets.
    Revoke {
        /// The branch.
        prefix: Prefix,
    },
}

impl Change {
    /// The path or the branch that it changes. A batch is in this order.
    pub const fn place(&self) -> Prefix {
        match self {
            Self::Put { path, .. } | Self::Delete { path, .. } => Prefix::whole(path),
            Self::Revoke { prefix } => *prefix,
        }
    }
}

/// Why a tree can't be changed or built. A number is that of a change in
/// its batch or of an item pushed, from 0, and the first one that is wrong.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error<E> {
    /// The store failed.
    Store(E),
    /// A node isn't the one that the tree has at its place.
    Damaged,
    /// Epoch 0. The first epoch is 1.
    Epoch,
    /// A branch to revoke that isn't 2 to 33 whole octets.
    Prefix(usize),
    /// A record longer than [`RECORD_MAX`].
    Length(usize),
    /// It lies before the one ahead of it.
    Order(usize),
    /// It changes what the one ahead of it changes, or a part of that.
    Overlap(usize),
    /// A record under a branch that is revoked.
    Revoked(usize),
    /// No record to take away.
    Absent(usize),
    /// The path holds something other than [`Was`] says.
    Conflict(usize),
}

impl<E> From<ReadError<E>> for Error<E> {
    fn from(e: ReadError<E>) -> Self {
        match e {
            ReadError::Store(e) => Self::Store(e),
            ReadError::Damaged => Self::Damaged,
        }
    }
}

/// Makes the tree that a batch of changes turns `top` into, and gives its
/// top. `None` is a tree with no contents.
///
/// The changes are sorted by [`Change::place`], and no two overlap.
/// Revocations take the epoch `epoch`. One that is already covered by a
/// marker changes nothing, and the marker keeps its epoch. One that covers
/// markers takes their place.
///
/// All of the batch is applied or none. See [`store`](crate::store) for
/// what the caller does with the store before and after. A subtree that a
/// revocation drops isn't read, so a revocation costs one path, however
/// much it removes.
pub fn apply<N: Nodes>(
    nodes: &mut N,
    top: Option<Link>,
    epoch: u64,
    changes: &[Change],
) -> Result<Option<Link>, Error<N::Error>> {
    check(epoch, changes)?;
    let mut new = Builder::new();
    // What is left of the old tree, the first part last. Its parts are the
    // right halves along one path, and what is to be read next.
    let mut old: Vec<Part> = top.map(Part::top).into_iter().collect();
    let mut changes = changes.iter().enumerate().peekable();
    // The record that was at the current change's path.
    let mut was = None;
    // Each turn finishes a change or a part, or reads a node deeper in the
    // old tree on the way to a change.
    while let Some(&(i, change)) = changes.peek() {
        let place = change.place();
        let next = old.last().copied();
        let Some(part) = next.filter(|p| p.slot.overlaps(&place) || p.slot < place) else {
            // The rest of the old tree lies after the change.
            write(nodes, &mut new, epoch, i, change, was.take())?;
            changes.next();
            continue;
        };
        if !part.slot.overlaps(&place) {
            // No change touches this part, so the new tree links to it.
            old.pop();
            new.part(nodes, part.link, part.slot)?;
            continue;
        }
        let node = part.read(nodes)?;
        old.pop();
        let own = node.place();
        if !own.overlaps(&place) {
            // Now it is known where the part lies, beside the change.
            old.push(Part {
                link: part.link,
                slot: own,
            });
            continue;
        }
        match (node, change) {
            (Node::Marker { .. }, _) if own.bits() <= place.bits() => {
                while let Some((i, change)) = changes.next_if(|(_, c)| own.overlaps(&c.place())) {
                    if !matches!(change, Change::Revoke { .. }) {
                        return Err(Error::Revoked(i));
                    }
                }
                new.part(nodes, part.link, own)?;
            }
            (Node::Branch { left, right, .. }, _) if own.bits() < place.bits() => {
                nodes.free(part.link.at).map_err(Error::Store)?;
                let [left, right] = Part::halves(&own, left, right);
                old.extend([right, left]);
            }
            (Node::Leaf { record, .. }, Change::Put { .. } | Change::Delete { .. }) => {
                nodes.free(part.link.at).map_err(Error::Store)?;
                was = Some(record.hash);
            }
            // Only a revocation is as wide as the part it overlaps, or
            // wider. It covers all of the part.
            _ => nodes.detach(part.link).map_err(Error::Store)?,
        }
    }
    while let Some(part) = old.pop() {
        new.part(nodes, part.link, part.slot)?;
    }
    new.finish(nodes)
}

/// What can be refused without the tree.
fn check<E>(epoch: u64, changes: &[Change]) -> Result<(), Error<E>> {
    if epoch == 0 {
        return Err(Error::Epoch);
    }
    let mut last = None;
    for (i, change) in changes.iter().enumerate() {
        match change {
            Change::Put { record, .. } if record.len > RECORD_MAX as u32 => {
                return Err(Error::Length(i));
            }
            Change::Revoke { prefix } if marker_length(prefix).is_none() => {
                return Err(Error::Prefix(i));
            }
            _ => {}
        }
        let place = change.place();
        in_order(last.as_ref(), &place, i)?;
        last = Some(place);
    }
    Ok(())
}

/// Puts a change's own item in the new tree. `was` is the record that the
/// old tree had at its path.
fn write<N: Nodes>(
    nodes: &mut N,
    new: &mut Builder,
    epoch: u64,
    i: usize,
    change: &Change,
    was: Option<Hash>,
) -> Result<(), Error<N::Error>> {
    match *change {
        Change::Delete { .. } if was.is_none() => Err(Error::Absent(i)),
        Change::Put { was: expected, .. } | Change::Delete { was: expected, .. }
            if !expected.holds(was) =>
        {
            Err(Error::Conflict(i))
        }
        Change::Put { path, record, .. } => new.item(nodes, &Item::Leaf { path, record }),
        Change::Delete { .. } => Ok(()),
        Change::Revoke { prefix } => new.item(nodes, &Item::Marker { prefix, epoch }),
    }
}
