// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The frames that hold tree nodes (ADR 0077, rule 7).
//!
//! A frame is free, clean or dirty. A clean one holds a node that the disk
//! has too, opened and checked when it was read, and can be reused. A dirty
//! one holds the only copy of a node, and stays until the tree has written
//! it.
//!
//! One operation of the tree calls [`Cache::begin`], and every frame it
//! uses from then on stays where it is until the next `begin`. Among the
//! others, the one used longest ago is reused first.

use crate::{
    BLOCK_SIZE, Block, BlockDevice, Error, KEY_LEN,
    format::{
        EditError, Volume,
        node::{self, NodeMut, NodeRef, Place},
    },
};

/// What a frame holds.
#[derive(Clone, Copy, Debug)]
pub struct Tag {
    /// The node's address, or 0 for none.
    address: u64,
    /// The operation that used the frame last.
    used: u64,
    dirty: bool,
}

impl Tag {
    /// A frame that holds nothing.
    pub const FREE: Self = Self {
        address: 0,
        used: 0,
        dirty: false,
    };
}

/// What a frame number that doesn't exist reads as.
static NONE: [u8; BLOCK_SIZE] = [0; BLOCK_SIZE];

/// The frames of one volume.
pub struct Cache<'m> {
    frames: &'m mut [Block],
    tags: &'m mut [Tag],
    /// The number of this operation.
    now: u64,
}

impl<'m> Cache<'m> {
    /// Free frames, as many as have a tag.
    pub fn new(frames: &'m mut [Block], tags: &'m mut [Tag]) -> Self {
        let mut cache = Self {
            frames,
            tags,
            now: 0,
        };
        cache.clear();
        cache
    }

    /// Forgets every node, dirty ones too.
    pub fn clear(&mut self) {
        self.tags.fill(Tag::FREE);
        self.now = 1;
    }

    /// How many frames there are.
    pub fn len(&self) -> usize {
        self.tags.len().min(self.frames.len())
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Starts an operation: every frame may be reused, if it isn't dirty.
    pub fn begin(&mut self) {
        self.now += 1;
    }

    /// Keeps a frame in place for this operation.
    pub fn touch(&mut self, frame: usize) {
        if let Some(tag) = self.tags.get_mut(frame) {
            tag.used = self.now;
        }
    }

    fn tag(&self, frame: usize) -> Tag {
        self.tags.get(frame).copied().unwrap_or(Tag::FREE)
    }

    /// The frame of the node at `address`.
    pub fn find(&self, address: u64) -> Option<usize> {
        let tags = self.tags.iter().take(self.len());
        tags.enumerate()
            .find(|(_, t)| t.address == address && address != 0)
            .map(|(frame, _)| frame)
    }

    /// How many frames aren't dirty.
    pub fn spare(&self) -> usize {
        let tags = self.tags.iter().take(self.len());
        tags.filter(|t| !t.dirty).count()
    }

    /// Whether the frame's node was changed since it was written.
    pub fn is_dirty(&self, frame: usize) -> bool {
        self.tag(frame).dirty
    }

    /// When the frame was used last, by the count of
    /// [`begin`](Self::begin).
    pub fn used(&self, frame: usize) -> u64 {
        self.tag(frame).used
    }

    /// Says whether the frame's node was changed since it was written.
    pub fn set_dirty(&mut self, frame: usize, dirty: bool) {
        if let Some(tag) = self.tags.get_mut(frame) {
            tag.dirty = dirty;
        }
    }

    /// Takes a frame for the node at `address`, whose octets are the
    /// caller's to fill. `None` if every frame is dirty or in use, which is
    /// a bug: the tree makes sure of enough first.
    pub fn take(&mut self, address: u64) -> Option<usize> {
        // A node that was at the address before is gone.
        if let Some(old) = self.find(address) {
            self.forget(old);
        }
        let len = self.len();
        let tags = self.tags.iter_mut().take(len).enumerate();
        let (frame, tag) = tags
            .filter(|(_, t)| !t.dirty && (t.address == 0 || t.used < self.now))
            .min_by_key(|(_, t)| if t.address == 0 { 0 } else { t.used })?;
        *tag = Tag {
            address,
            used: self.now,
            dirty: false,
        };
        Some(frame)
    }

    /// Makes a frame free, whatever it holds.
    pub fn forget(&mut self, frame: usize) {
        if let Some(tag) = self.tags.get_mut(frame) {
            *tag = Tag::FREE;
        }
    }

    /// The frame's node moved to another address.
    pub fn rename(&mut self, frame: usize, address: u64) {
        if let Some(old) = self.find(address) {
            self.forget(old);
        }
        if let Some(tag) = self.tags.get_mut(frame) {
            tag.address = address;
        }
    }

    /// The frame of the node that belongs at `place`, read, opened and
    /// checked if no frame has it.
    pub fn load<D: BlockDevice>(
        &mut self,
        device: &mut D,
        (key, volume): (&[u8; KEY_LEN], &Volume),
        place: &Place,
    ) -> Result<usize, Error> {
        if let Some(frame) = self.find(place.pointer.address) {
            self.touch(frame);
            return Ok(frame);
        }
        let frame = self.take(place.pointer.address).ok_or(Error::Corrupt)?;
        let block = self.frames.get_mut(frame).ok_or(Error::Corrupt)?;
        let read = device
            .read(place.pointer.address, block)
            .map_err(Error::from)
            .and_then(|()| Ok(node::open(&mut block.0, key, volume, place).map(|_| ())?));
        if let Err(e) = read {
            self.forget(frame);
            return Err(e);
        }
        Ok(frame)
    }

    /// The frame's block, to write.
    pub fn block(&self, frame: usize) -> Option<&Block> {
        self.frames.get(frame)
    }

    /// The frame's node, to read.
    pub fn node(&self, frame: usize) -> NodeRef<'_> {
        NodeRef::new(self.frames.get(frame).map_or(&NONE, |b| &b.0))
    }

    /// The frame's octets, to change.
    pub fn octets_mut(&mut self, frame: usize) -> Result<&mut [u8; BLOCK_SIZE], EditError> {
        match self.frames.get_mut(frame) {
            Some(block) => Ok(&mut block.0),
            None => Err(EditError::Misuse),
        }
    }

    /// The frame's node, to change.
    pub fn node_mut(&mut self, frame: usize) -> Result<NodeMut<'_>, EditError> {
        self.octets_mut(frame).map(NodeMut::new)
    }

    /// Two frames' nodes, to change together.
    pub fn pair_mut(
        &mut self,
        left: usize,
        right: usize,
    ) -> Result<(NodeMut<'_>, NodeMut<'_>), EditError> {
        match self.frames.get_disjoint_mut([left, right]) {
            Ok([l, r]) => Ok((NodeMut::new(&mut l.0), NodeMut::new(&mut r.0))),
            Err(_) => Err(EditError::Misuse),
        }
    }
}
