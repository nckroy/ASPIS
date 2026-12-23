// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A walk over a whole tree, and what mount checks on the way (ADR 0077,
//! rule 5).
//!
//! [`walk`] visits a tree's nodes, each before its children, with one frame
//! a level and no recursion. Every node is checked against its parent when
//! it is read. [`Census`] adds what no single node shows: that no block is
//! used twice, and that every record belongs to an object that is there.
//! Since no address is read twice, a hostile tree costs at most a read of
//! each block, whatever its pointers say.

use aspis_object_id::ObjectId;

use crate::{
    BLOCK_SIZE, BlockDevice, Error, KEY_LEN,
    cache::Cache,
    format::{
        Refusal, Volume,
        key::{Key, Part},
        node::{Content, MAX_LEVEL, NodeRef, Place},
        record::{COMMITTED, DELETED, ObjectHeader, Value},
    },
    reserve::Reservation,
    space::Space,
    tree::child_place,
};

/// What a walk shows on its way.
pub trait Visitor {
    /// A node, before it is read. `false` passes it and all below it by.
    fn enter(&mut self, place: &Place) -> Result<bool, Refusal>;

    /// A node, once it was read and checked.
    fn node(&mut self, place: &Place, node: &NodeRef<'_>) -> Result<(), Refusal>;
}

/// A node whose children the walk is at.
#[derive(Clone, Copy)]
struct Stage {
    frame: usize,
    place: Place,
    next: usize,
}

/// Walks the tree at `root` of a volume with this key. With `keep`, its nodes stay in their frames
/// until others need them.
pub fn walk<D: BlockDevice>(
    device: &mut D,
    cache: &mut Cache<'_>,
    volume: (&[u8; KEY_LEN], &Volume),
    root: &Place,
    keep: bool,
    visitor: &mut impl Visitor,
) -> Result<(), Error> {
    let mut stages = [None::<Stage>; MAX_LEVEL as usize + 1];
    let mut depth = 0;
    let mut next = Some(*root);
    loop {
        if let Some(place) = next.take()
            && visitor.enter(&place)?
        {
            cache.begin();
            for stage in stages.iter().take(depth).flatten() {
                cache.touch(stage.frame);
            }
            let frame = cache.load(device, volume, &place)?;
            visitor.node(&place, &cache.node(frame))?;
            if place.level > 0 {
                // Levels descend, so there is a stage for each.
                *stages.get_mut(depth).ok_or(Error::Corrupt)? = Some(Stage {
                    frame,
                    place,
                    next: 0,
                });
                depth += 1;
            } else if !keep {
                cache.forget(frame);
            }
        }
        let Some(top) = depth.checked_sub(1) else {
            return Ok(());
        };
        let Some(Some(stage)) = stages.get_mut(top) else {
            return Err(Error::Corrupt);
        };
        let level = stage.place.level.saturating_sub(1);
        next = child_place(
            &cache.node(stage.frame),
            stage.next,
            level,
            stage.place.upper,
        );
        stage.next += 1;
        if next.is_none() {
            if !keep {
                cache.forget(stage.frame);
            }
            depth = top;
        }
    }
}

/// What a tree holds.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Totals {
    /// Tree nodes.
    pub nodes: u64,
    /// The octets that records take in the leaves.
    pub octets: u64,
    /// Objects, committed or not.
    pub objects: u64,
    /// Pages that have a block, a committed and a working one each.
    pub pages: u64,
    /// Objects with a working version, committed or not.
    pub working: u64,
}

/// What the records of one object must agree on.
#[derive(Clone, Copy)]
struct Object {
    id: ObjectId,
    committed: Option<ObjectHeader>,
    working: Option<ObjectHeader>,
    /// Whether there are records besides the headers.
    has_committed: bool,
    has_working: bool,
    /// The last page of each version, plus one.
    committed_end: u64,
    working_end: u64,
}

impl Object {
    const fn new(id: ObjectId) -> Self {
        Self {
            id,
            committed: None,
            working: None,
            has_committed: false,
            has_working: false,
            committed_end: 0,
            working_end: 0,
        }
    }

    fn add(&mut self, key: &Key, value: &Value<'_>) {
        let (header, any, end) = if key.is_working() {
            (
                &mut self.working,
                &mut self.has_working,
                &mut self.working_end,
            )
        } else {
            (
                &mut self.committed,
                &mut self.has_committed,
                &mut self.committed_end,
            )
        };
        match (value, key.part()) {
            (Value::Header(h), _) => *header = Some(*h),
            (_, Ok(Part::Page(n))) => {
                *any = true;
                *end = n + 1;
            }
            _ => *any = true,
        }
    }

    /// What the object reserves without its attributes.
    fn reserved(&self) -> Reservation {
        let pages = |h: Option<ObjectHeader>| h.map_or(0, |h| h.size.div_ceil(BLOCK_SIZE as u64));
        Reservation::object(pages(self.committed).max(pages(self.working)))
    }

    /// Checks the object once all of its records were seen.
    ///
    /// An object whose working version is flagged as committed is being
    /// promoted, one record after the other. Until that is done, it may
    /// have committed records of either version, and no committed header.
    fn check(&self) -> Result<(), Refusal> {
        let pages = |h: Option<ObjectHeader>| h.map_or(0, |h| h.size.div_ceil(BLOCK_SIZE as u64));
        if (self.has_working && self.working.is_none()) || self.working_end > pages(self.working) {
            return Err(Refusal::Key);
        }
        let promoting = self.working.filter(|h| h.flags & COMMITTED != 0);
        if promoting.is_some_and(|h| h.flags & DELETED != 0) {
            return Ok(());
        }
        // Promotion would leave pages past the object's end. The committed
        // header may be longer: its pages go first.
        if self.working.is_some_and(|h| !h.ends(self.committed_end)) {
            return Err(Refusal::Key);
        }
        if self.has_committed && self.committed.is_none() && promoting.is_none() {
            return Err(Refusal::Key);
        }
        if self.committed_end > pages(self.committed).max(pages(promoting)) {
            return Err(Refusal::Key);
        }
        Ok(())
    }
}

/// The visitor that mount walks the mounted tree with: it marks every block
/// in the space map, and refuses one that was marked.
pub struct Census<'a, 'm> {
    space: &'a mut Space<'m>,
    object: Option<Object>,
    totals: Totals,
    reserved: Reservation,
}

impl<'a, 'm> Census<'a, 'm> {
    /// A visitor that has seen nothing.
    pub fn new(space: &'a mut Space<'m>) -> Self {
        Self {
            space,
            object: None,
            totals: Totals::default(),
            reserved: Reservation::NONE,
        }
    }

    /// Ends the object whose last record was seen.
    fn close(&mut self) -> Result<(), Refusal> {
        if let Some(object) = self.object.take() {
            object.check()?;
            self.totals.objects += 1;
            self.totals.working += u64::from(object.working.is_some());
            self.reserved = self.reserved.plus(object.reserved());
        }
        Ok(())
    }

    fn mark(&mut self, address: u64) -> Result<(), Refusal> {
        if self.space.mark(address) {
            Ok(())
        } else {
            Err(Refusal::Pointer)
        }
    }

    /// Checks the last object, after the walk, and gives what was seen and
    /// what it reserves.
    pub fn finish(mut self) -> Result<(Totals, Reservation), Refusal> {
        self.close()?;
        Ok((self.totals, self.reserved))
    }
}

impl Visitor for Census<'_, '_> {
    fn enter(&mut self, place: &Place) -> Result<bool, Refusal> {
        self.mark(place.pointer.address)?;
        Ok(true)
    }

    fn node(&mut self, _: &Place, node: &NodeRef<'_>) -> Result<(), Refusal> {
        self.totals.nodes += 1;
        if !node.is_leaf() {
            return Ok(());
        }
        self.totals.octets += node.used() as u64;
        for (key, content) in node.entries() {
            let Content::Record(value) = content else {
                return Err(Refusal::Kind);
            };
            if let Value::Page(p) = value {
                self.mark(p.address)?;
                self.totals.pages += 1;
            }
            self.reserved = self.reserved.plus(Reservation::attribute(&value));
            if self.object.is_none_or(|o| o.id != key.object) {
                self.close()?;
            }
            let object = self.object.get_or_insert(Object::new(key.object));
            object.add(&key, &value);
        }
        Ok(())
    }
}

/// The visitor for the older root's tree: it marks, as held, every block
/// that the mounted tree doesn't use too. A subtree that the mounted tree
/// shares is passed by.
pub struct Older<'a, 'm>(pub &'a mut Space<'m>);

impl Visitor for Older<'_, '_> {
    fn enter(&mut self, place: &Place) -> Result<bool, Refusal> {
        Ok(self.0.mark_older(place.pointer.address))
    }

    fn node(&mut self, _: &Place, node: &NodeRef<'_>) -> Result<(), Refusal> {
        for (_, content) in node.entries() {
            if let Content::Record(Value::Page(p)) = content {
                self.0.mark_older(p.address);
            }
        }
        Ok(())
    }
}
