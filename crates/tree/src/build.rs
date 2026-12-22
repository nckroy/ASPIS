// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Building a tree from its items in path order. [`apply`](crate::apply())
//! uses the same builder for the new tree, with the old tree's untouched
//! subtrees among the items.

use alloc::vec::Vec;

use crate::{
    RECORD_MAX,
    apply::Error,
    node::{Link, Node, marker_length},
    path::Prefix,
    read::Item,
    store::Nodes,
};

/// Makes a tree from items in path order, without the whole of it in
/// memory: a first load, or a replica's copy. Markers keep their epochs.
///
/// After an error the tree is unfinished, and the caller drops every node
/// that was added.
#[derive(Default, Debug)]
pub struct Builder {
    /// Finished subtrees, from left to right.
    parts: Vec<Link>,
    /// Between each two of them, the first bit at which their contents
    /// differ. The numbers ascend strictly, so there are at most 260.
    gaps: Vec<u16>,
    /// The place of the newest part.
    last: Option<Prefix>,
    /// How many items were pushed.
    items: usize,
}

impl Builder {
    /// A builder with no items.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the next item. An error's number counts the items before it.
    pub fn push<N: Nodes>(&mut self, nodes: &mut N, item: &Item) -> Result<(), Error<N::Error>> {
        let i = self.items;
        let place = item.place();
        match item {
            Item::Leaf { record, .. } if record.len > RECORD_MAX as u32 => {
                return Err(Error::Length(i));
            }
            Item::Marker { epoch: 0, .. } => return Err(Error::Epoch),
            Item::Marker { prefix, .. } if marker_length(prefix).is_none() => {
                return Err(Error::Prefix(i));
            }
            _ => {}
        }
        in_order(self.last.as_ref(), &place, i)?;
        self.items += 1;
        self.item(nodes, item)
    }

    /// The finished tree's top. `None` if there were no items.
    pub fn finish<N: Nodes>(mut self, nodes: &mut N) -> Result<Option<Link>, Error<N::Error>> {
        while self.gaps.last().is_some() {
            self.join(nodes)?;
        }
        Ok(self.parts.pop())
    }

    /// Adds an item that is valid and follows the last part.
    pub(crate) fn item<N: Nodes>(
        &mut self,
        nodes: &mut N,
        item: &Item,
    ) -> Result<(), Error<N::Error>> {
        let link = add(nodes, &item.node())?;
        self.part(nodes, link, item.place())
    }

    /// Adds a finished subtree that follows the last part. Everything in it
    /// is under `place`, and nothing else is.
    pub(crate) fn part<N: Nodes>(
        &mut self,
        nodes: &mut N,
        link: Link,
        place: Prefix,
    ) -> Result<(), Error<N::Error>> {
        if let Some(last) = &self.last {
            // Neither place covers the other, so they differ at a bit that
            // both have.
            let gap = last.first().common(place.first());
            // What differs only at a later bit is a branch of its own.
            while self.gaps.last().is_some_and(|&g| g > gap) {
                self.join(nodes)?;
            }
            self.gaps.push(gap);
        }
        self.parts.push(link);
        self.last = Some(place);
        Ok(())
    }

    /// Joins the last two parts in a branch.
    fn join<N: Nodes>(&mut self, nodes: &mut N) -> Result<(), Error<N::Error>> {
        // There is a gap between each two parts, so all four are there.
        let (Some(gap), Some(right), Some(left), Some(last)) = (
            self.gaps.pop(),
            self.parts.pop(),
            self.parts.pop(),
            &self.last,
        ) else {
            return Ok(());
        };
        // The newest part is in the right half, and shares the bits before
        // the gap with everything in the branch.
        let prefix = Prefix::new(last.first(), gap).ok_or(Error::Damaged)?;
        let branch = Node::Branch {
            prefix,
            left,
            right,
        };
        self.parts.push(add(nodes, &branch)?);
        Ok(())
    }
}

fn add<N: Nodes>(nodes: &mut N, node: &Node) -> Result<Link, Error<N::Error>> {
    // Every node made here can be in a tree, so this doesn't fail.
    let hash = node.hash().map_err(|_| Error::Damaged)?;
    let at = nodes.add(node).map_err(Error::Store)?;
    Ok(Link { hash, at })
}

/// Whether item or change `i` may follow the one at `last`: it lies after
/// it, and neither covers the other. In a sorted list, whatever lies
/// between a prefix and a path under it is under it too. So a list in
/// which no neighbors overlap has no overlap at all.
pub(crate) fn in_order<E>(last: Option<&Prefix>, place: &Prefix, i: usize) -> Result<(), Error<E>> {
    match last {
        Some(last) if last.overlaps(place) => Err(Error::Overlap(i)),
        Some(last) if last > place => Err(Error::Order(i)),
        _ => Ok(()),
    }
}
