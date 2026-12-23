// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The copy-on-write B+-tree (ADR 0077, rule 2).
//!
//! **Changes stay in memory** until [`Tree::flush_tree`]. A node is changed
//! in place if it was made since the last checkpoint. If not, it is first
//! copied to a new address, and its old block is held for the root records
//! that name it. So no block that a durable root record needs is ever
//! written over. A change dirties every node from its leaf to the root, so
//! the parent of a dirty node is always dirty, and in a frame.
//!
//! **A change fails whole.** Each one first makes sure of its frames and
//! blocks, then reads every node it needs, siblings included, and only
//! then changes the first. So a read error leaves the tree as it was, and
//! reports nothing worse than itself. An error in writing takes the volume
//! offline: nobody knows what the disk holds, so the tree takes no more
//! changes until it is mounted again. Reads go on.

use crate::{
    BlockDevice, Error, KEY_LEN, Numbers, Source,
    cache::Cache,
    format::{
        EditError, Volume,
        key::Key,
        node::{CAPACITY, CHILD_LEN, MAX_LEVEL, MIN_FILL, NodeMut, NodeRef, Place},
        pointer::{Pointer, node_checksum},
        record::Value,
    },
    space::Space,
};

/// The levels a tree has at most.
const LEVELS: usize = MAX_LEVEL as usize + 1;

/// A node on the way from the root to a leaf.
#[derive(Clone, Copy)]
struct Step {
    frame: usize,
    /// Which child the way goes on to.
    child: usize,
    /// The bound every key of the node is less than.
    upper: Option<Key>,
}

/// The way from the root to a leaf, by level.
struct Path([Step; LEVELS]);

impl Path {
    const fn new() -> Self {
        Self(
            [Step {
                frame: usize::MAX,
                child: 0,
                upper: None,
            }; LEVELS],
        )
    }

    fn set(&mut self, level: u8, step: Step) {
        if let Some(s) = self.0.get_mut(usize::from(level)) {
            *s = step;
        }
    }

    fn at(&self, level: u8) -> Result<Step, EditError> {
        let step = self.0.get(usize::from(level)).copied();
        step.ok_or(EditError::Misuse)
    }

    fn leaf(&self) -> usize {
        self.at(0).map_or(usize::MAX, |s| s.frame)
    }
}

/// What makes up for a node that a change leaves too empty.
#[derive(Clone, Copy)]
struct Join {
    /// The sibling's frame.
    frame: usize,
    /// The sibling's index in the parent.
    index: usize,
    /// The index in the parent of the right one of the two.
    right: usize,
    /// Whether the two fit one node.
    merge: bool,
}

/// The joins of a change, by level.
type Joins = [Option<Join>; LEVELS];

/// The tree of a mounted volume, with its frames and its space map.
pub struct Tree<'m, D, S: Source> {
    pub(crate) device: D,
    pub(crate) cache: Cache<'m>,
    pub(crate) space: Space<'m>,
    volume: Volume,
    root: Pointer,
    level: u8,
    /// How many nodes the tree has.
    nodes: u64,
    /// The generation of the next root record: the birth of every block
    /// written now.
    working: u64,
    offline: bool,
    /// Whether anything was made durable, or will be by the next checkpoint,
    /// that the last root record hasn't: a node, a block of the log, or a
    /// record of the root record's own.
    pub(crate) news: bool,
    /// What the function that seals will use. Nothing is encrypted yet.
    #[expect(dead_code)]
    key: &'m [u8; KEY_LEN],
    #[expect(dead_code)]
    numbers: Numbers<S>,
}

impl<'m, D: BlockDevice, S: Source> Tree<'m, D, S> {
    /// The tree of so many nodes that `root` names, whose blocks `space` has
    /// marked.
    pub(crate) fn new(
        device: D,
        cache: Cache<'m>,
        space: Space<'m>,
        volume: Volume,
        (root, nodes): (&Place, u64),
        working: u64,
        (key, numbers): (&'m [u8; KEY_LEN], Numbers<S>),
    ) -> Self {
        Self {
            device,
            cache,
            space,
            volume,
            root: root.pointer,
            level: root.level,
            nodes,
            working,
            offline: false,
            news: false,
            key,
            numbers,
        }
    }

    /// The volume.
    pub fn volume(&self) -> &Volume {
        &self.volume
    }

    /// The space map.
    pub fn space(&self) -> &Space<'m> {
        &self.space
    }

    /// How many levels the tree has.
    pub fn height(&self) -> u64 {
        u64::from(self.level) + 1
    }

    /// How many nodes the tree has, changed or not.
    pub fn nodes(&self) -> u64 {
        self.nodes
    }

    /// The birth of every block written now: the generation of the next
    /// root record.
    pub fn working(&self) -> u64 {
        self.working
    }

    /// Starts the next generation, once a root record of the last one is
    /// durable.
    pub(crate) fn advance(&mut self) {
        self.working += 1;
        self.space.rotate();
    }

    /// Where the root is. Its checksum is right after a
    /// [`flush_tree`](Self::flush_tree).
    pub fn root(&self) -> Place {
        Place {
            pointer: self.root,
            level: self.level,
            lower: Key::MIN,
            upper: None,
            root: true,
        }
    }

    /// The device, to use beside the tree.
    pub fn device(&mut self) -> &mut D {
        &mut self.device
    }

    /// Whether an earlier error stopped the volume from taking changes.
    pub fn is_offline(&self) -> bool {
        self.offline
    }

    /// Stops the volume from taking changes until it is mounted again.
    pub fn take_offline(&mut self) {
        self.offline = true;
    }

    /// `Offline` if the volume takes no changes.
    pub fn check_online(&self) -> Result<(), Error> {
        if self.offline {
            return Err(Error::Offline);
        }
        Ok(())
    }

    /// The most blocks, and the most frames, that one change takes in a
    /// tree of this height: a node, a sibling and a new node a level, and a
    /// new root.
    ///
    /// With so many frames to spare before it, a change leaves enough for a
    /// search after it: it dirties at most two nodes a level and a new
    /// root, and a search needs a frame a level.
    pub fn change_cost(&self) -> u64 {
        Self::cost_at(self.height())
    }

    /// The same for a tree of so many levels.
    const fn cost_at(height: u64) -> u64 {
        3 * height + 2
    }

    /// The most that one change takes in any tree of so many nodes.
    pub(crate) fn most_cost(nodes: u64) -> u64 {
        Self::cost_at(most_height(nodes))
    }

    /// The way to the leaf that `key` belongs in. Its nodes stay in their
    /// frames for this operation.
    fn descend(&mut self, key: &Key) -> Result<Path, Error> {
        let mut path = Path::new();
        let mut place = self.root();
        loop {
            let frame = self.cache.load(&mut self.device, &self.volume, &place)?;
            let node = self.cache.node(frame);
            let upper = place.upper;
            let Some(below) = place.level.checked_sub(1) else {
                let child = 0;
                path.set(
                    0,
                    Step {
                        frame,
                        child,
                        upper,
                    },
                );
                return Ok(path);
            };
            let child = node.route(key).ok_or(Error::Corrupt)?;
            path.set(
                place.level,
                Step {
                    frame,
                    child,
                    upper,
                },
            );
            place = child_place(&node, child, below, upper).ok_or(Error::Corrupt)?;
        }
    }

    /// The value of `key`'s record.
    pub fn get(&mut self, key: &Key) -> Result<Option<Value<'_>>, Error> {
        self.cache.begin();
        let leaf = self.descend(key)?.leaf();
        let node = self.cache.node(leaf);
        let found = node.search(key).ok().and_then(|i| node.record(i));
        Ok(found.map(|(_, value)| value))
    }

    /// The first record at `key` or after it.
    ///
    /// This and [`after`](Self::after) are the tree's cursor: a key, which
    /// stays good whatever changes between two calls.
    pub fn at_or_after(&mut self, key: &Key) -> Result<Option<(Key, Value<'_>)>, Error> {
        self.seek(key, false)
    }

    /// The first record after `key`.
    pub fn after(&mut self, key: &Key) -> Result<Option<(Key, Value<'_>)>, Error> {
        self.seek(key, true)
    }

    fn seek(&mut self, key: &Key, past: bool) -> Result<Option<(Key, Value<'_>)>, Error> {
        let (mut from, mut past) = (*key, past);
        loop {
            self.cache.begin();
            let path = self.descend(&from)?;
            let node = self.cache.node(path.leaf());
            let index = match node.search(&from) {
                Ok(i) => i + usize::from(past),
                Err(i) => i,
            };
            if index < node.count() {
                return Ok(self.cache.node(path.leaf()).record(index));
            }
            // The leaf's upper bound is where the next one starts. Bounds
            // ascend, so this ends.
            match path.at(0).ok().and_then(|s| s.upper) {
                Some(upper) => (from, past) = (upper, false),
                None => return Ok(None),
            }
        }
    }

    /// Makes sure that a change can't run out of frames or blocks.
    fn prepare(&mut self) -> Result<(), Error> {
        self.check_online()?;
        let cost = self.change_cost();
        if self.space.free() < cost {
            return Err(Error::NoSpace);
        }
        if (self.cache.spare() as u64) < cost {
            self.flush_tree()?;
        }
        self.cache.begin();
        Ok(())
    }

    /// A change that was under way failed. That is a bug, and the tree in
    /// memory may be wrong, so it never reaches the disk.
    fn broken(&mut self, _: EditError) -> Error {
        self.offline = true;
        Error::Corrupt
    }

    /// Puts a record in the tree, in place of the one its key has, if any.
    pub fn insert_or_replace(&mut self, key: &Key, value: &Value<'_>) -> Result<(), Error> {
        value.check(key, self.working).map_err(|_| Error::Invalid)?;
        self.prepare()?;
        let path = self.descend(key)?;
        let leaf = self.cache.node(path.leaf());
        let old = record_len(&leaf, key).unwrap_or(0);
        let used = leaf.used() - old + NodeRef::record_len(value);
        if used > CAPACITY {
            self.check_split(&path)?;
            return self
                .split_and_put(&path, key, value)
                .map_err(|e| self.broken(e));
        }
        let joins = self.find_joins(&path, used)?;
        self.put(&path, key, value, &joins)
            .map_err(|e| self.broken(e))
    }

    /// Removes `key`'s record. False if it has none.
    pub fn remove(&mut self, key: &Key) -> Result<bool, Error> {
        self.prepare()?;
        let path = self.descend(key)?;
        let leaf = self.cache.node(path.leaf());
        let Some(len) = record_len(&leaf, key) else {
            return Ok(false);
        };
        let used = leaf.used() - len;
        let joins = self.find_joins(&path, used)?;
        self.take_out(&path, key, &joins)
            .map_err(|e| self.broken(e))?;
        Ok(true)
    }

    /// Whether the tree can be split at the leaf of `path`: only a tree of
    /// every level the format has, all full, can't. No volume is large
    /// enough for one that this code wrote.
    fn check_split(&self, path: &Path) -> Result<(), Error> {
        let full = (1..=self.level).all(|level| {
            path.at(level)
                .is_ok_and(|s| self.cache.node(s.frame).used() + CHILD_LEN > CAPACITY)
        });
        if full && self.level >= MAX_LEVEL {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    /// Finds, and reads, the sibling of every node that will be too empty
    /// once the leaf of `path` has `used` octets.
    fn find_joins(&mut self, path: &Path, used: usize) -> Result<Joins, Error> {
        let mut joins = [None; LEVELS];
        let mut used = used;
        for level in 0..self.level {
            if used >= MIN_FILL {
                break;
            }
            let step = path.at(level + 1).map_err(|_| Error::Corrupt)?;
            let parent = self.cache.node(step.frame);
            // The left sibling, except of a parent's first child.
            let index = step.child.checked_sub(1).unwrap_or(1);
            let place = child_place(&parent, index, level, step.upper).ok_or(Error::Corrupt)?;
            let left_over = parent.used() - CHILD_LEN;
            let frame = self.cache.load(&mut self.device, &self.volume, &place)?;
            let merge = used + self.cache.node(frame).used() <= CAPACITY;
            if let Some(join) = joins.get_mut(usize::from(level)) {
                *join = Some(Join {
                    frame,
                    index,
                    right: index.max(step.child),
                    merge,
                });
            }
            if !merge {
                break;
            }
            used = left_over;
        }
        Ok(joins)
    }

    /// Makes the node in `frame` one of the working generation, and dirty.
    /// Its parent, given with the node's index in it, already is.
    fn make_working(
        &mut self,
        frame: usize,
        parent: Option<(usize, usize)>,
    ) -> Result<(), EditError> {
        let node = self.cache.node(frame);
        let (old, birth) = (node.address(), node.generation());
        self.cache.set_dirty(frame, true);
        if birth == self.working {
            return Ok(());
        }
        let new = self.space.allocate().ok_or(EditError::NoRoom)?;
        self.cache.rename(frame, new);
        self.cache.node_mut(frame)?.relocate(new, self.working);
        self.release(old, false)?;
        let pointer = Pointer::unwritten(new, self.working);
        match parent {
            Some((parent, index)) => self.cache.node_mut(parent)?.set_pointer(index, &pointer),
            None => {
                self.root = pointer;
                Ok(())
            }
        }
    }

    fn release(&mut self, address: u64, unnamed: bool) -> Result<(), EditError> {
        if self.space.release(address, unnamed) {
            Ok(())
        } else {
            Err(EditError::Misuse)
        }
    }

    /// Frees a node of the working generation, and its frame. No durable
    /// block names it.
    fn discard(&mut self, frame: usize) -> Result<(), EditError> {
        let address = self.cache.node(frame).address();
        self.cache.forget(frame);
        self.nodes = self.nodes.saturating_sub(1);
        self.release(address, true)
    }

    /// Makes every node of `path`, and the siblings that `joins` names,
    /// ones of the working generation.
    fn open_path(&mut self, path: &Path, joins: &Joins) -> Result<(), EditError> {
        for level in (0..=self.level).rev() {
            let parent = if level < self.level {
                let step = path.at(level + 1)?;
                Some((step.frame, step.child))
            } else {
                None
            };
            self.make_working(path.at(level)?.frame, parent)?;
            let join = joins.get(usize::from(level)).copied().flatten();
            if let (Some(join), Some((parent, _))) = (join, parent) {
                self.make_working(join.frame, Some((parent, join.index)))?;
            }
        }
        Ok(())
    }

    /// The pointer to a node that was changed.
    fn pointer_to(&self, frame: usize) -> Pointer {
        let node = self.cache.node(frame);
        Pointer::unwritten(node.address(), node.generation())
    }

    /// A new node of the working generation, with no entries.
    fn new_node(&mut self, level: u8) -> Result<usize, EditError> {
        let address = self.space.allocate().ok_or(EditError::NoRoom)?;
        let frame = self.cache.take(address).ok_or(EditError::NoRoom)?;
        let octets = self.cache.octets_mut(frame)?;
        NodeMut::init(octets, &self.volume.uuid, level, address, self.working);
        self.cache.set_dirty(frame, true);
        self.nodes += 1;
        Ok(frame)
    }

    fn put(
        &mut self,
        path: &Path,
        key: &Key,
        value: &Value<'_>,
        joins: &Joins,
    ) -> Result<(), EditError> {
        self.open_path(path, joins)?;
        self.cache.node_mut(path.leaf())?.put_record(key, value)?;
        self.join(path, joins)
    }

    fn take_out(&mut self, path: &Path, key: &Key, joins: &Joins) -> Result<(), EditError> {
        self.open_path(path, joins)?;
        let mut leaf = self.cache.node_mut(path.leaf())?;
        let index = leaf.view().search(key).map_err(|_| EditError::Misuse)?;
        leaf.remove(index)?;
        self.join(path, joins)
    }

    /// Splits the leaf of `path`, puts the record in one of the halves, and
    /// splits every parent that has no room for its new child.
    fn split_and_put(
        &mut self,
        path: &Path,
        key: &Key,
        value: &Value<'_>,
    ) -> Result<(), EditError> {
        self.open_path(path, &[None; LEVELS])?;
        let (bound, right) = self.split(path.leaf())?;
        let half = if *key < bound { path.leaf() } else { right };
        self.cache.node_mut(half)?.put_record(key, value)?;

        let mut new = (bound, self.pointer_to(right));
        for level in 1..=self.level {
            let node = path.at(level)?.frame;
            if self.cache.node(node).used() + CHILD_LEN <= CAPACITY {
                self.cache.node_mut(node)?.put_child(&new.0, &new.1)?;
                return Ok(());
            }
            let (bound, right) = self.split(node)?;
            let half = if new.0 < bound { node } else { right };
            self.cache.node_mut(half)?.put_child(&new.0, &new.1)?;
            new = (bound, self.pointer_to(right));
        }

        // The root was split, so the tree gets a level.
        let root = self.new_node(self.level + 1)?;
        let left = self.root;
        let mut node = self.cache.node_mut(root)?;
        node.put_child(&Key::MIN, &left)?;
        node.put_child(&new.0, &new.1)?;
        self.root = self.pointer_to(root);
        self.level += 1;
        Ok(())
    }

    /// Moves half of a node to a new one after it, and gives the new one's
    /// lower bound and frame.
    fn split(&mut self, frame: usize) -> Result<(Key, usize), EditError> {
        let level = self.cache.node(frame).level();
        let right = self.new_node(level)?;
        let (mut l, mut r) = self.cache.pair_mut(frame, right)?;
        let bound = l.share(&mut r)?;
        Ok((bound, right))
    }

    /// Merges each node of `path` that is too empty with its sibling, or
    /// shares their entries.
    fn join(&mut self, path: &Path, joins: &Joins) -> Result<(), EditError> {
        for (level, join) in (0..self.level).zip(joins) {
            let Some(join) = join else {
                break;
            };
            let node = path.at(level)?.frame;
            let parent = path.at(level + 1)?.frame;
            let (left, right) = if join.index == join.right {
                (node, join.frame)
            } else {
                (join.frame, node)
            };
            let (mut l, mut r) = self.cache.pair_mut(left, right)?;
            if join.merge {
                l.merge(&r.view())?;
                self.cache.node_mut(parent)?.remove(join.right)?;
                self.discard(right)?;
            } else {
                let bound = l.share(&mut r)?;
                let pointer = self.pointer_to(right);
                let mut parent = self.cache.node_mut(parent)?;
                parent.remove(join.right)?;
                parent.put_child(&bound, &pointer)?;
            }
        }
        // A root with one child isn't needed.
        if self.level > 0 {
            let root = path.at(self.level)?.frame;
            let node = self.cache.node(root);
            if node.count() == 1 {
                let (_, only) = node.child(0).ok_or(EditError::Misuse)?;
                self.discard(root)?;
                self.root = only;
                self.level -= 1;
            }
        }
        Ok(())
    }

    /// Writes every dirty node, children first, so that each parent has its
    /// children's checksums. This makes nothing durable, and isn't a
    /// checkpoint: a crash still leaves the last one.
    pub fn flush_tree(&mut self) -> Result<(), Error> {
        self.check_online()?;
        let done = self.write_dirty();
        if done.is_err() {
            self.offline = true;
        }
        done
    }

    fn write_dirty(&mut self) -> Result<(), Error> {
        for level in 0..=self.level {
            for frame in 0..self.cache.len() {
                if !self.cache.is_dirty(frame) || self.cache.node(frame).level() != level {
                    continue;
                }
                let block = self.cache.block(frame).ok_or(Error::Corrupt)?;
                let node = self.cache.node(frame);
                let pointer = Pointer {
                    address: node.address(),
                    birth: node.generation(),
                    checksum: node_checksum(&block.0),
                };
                let first = node.key(0);
                self.device.write(pointer.address, block)?;
                self.news = true;
                if level == self.level {
                    self.root = pointer;
                } else {
                    let first = first.ok_or(Error::Corrupt)?;
                    self.set_checksum(&first, level + 1, &pointer)
                        .map_err(|_| Error::Corrupt)?;
                }
                self.cache.set_dirty(frame, false);
            }
        }
        Ok(())
    }

    /// Gives the node at `level` that is `key`'s the checksum of the child
    /// that `pointer` names. Every node on the way is dirty, so it is in a
    /// frame.
    fn set_checksum(&mut self, key: &Key, level: u8, pointer: &Pointer) -> Result<(), EditError> {
        let mut address = self.root.address;
        for at in (level..=self.level).rev() {
            let frame = self.cache.find(address).ok_or(EditError::Misuse)?;
            let node = self.cache.node(frame);
            let child = node.route(key).ok_or(EditError::Misuse)?;
            let (_, there) = node.child(child).ok_or(EditError::Misuse)?;
            if at == level {
                if there.address != pointer.address || !self.cache.is_dirty(frame) {
                    return Err(EditError::Misuse);
                }
                return self.cache.node_mut(frame)?.set_pointer(child, pointer);
            }
            address = there.address;
        }
        Err(EditError::Misuse)
    }
}

/// The most levels that a tree of so many nodes has. A root that isn't a
/// leaf has two children, and every other such node as many as fill it to
/// [`MIN_FILL`].
pub(crate) fn most_height(nodes: u64) -> u64 {
    const CHILDREN: u64 = MIN_FILL.div_ceil(CHILD_LEN) as u64;
    let (mut height, mut level, mut fewest) = (1, 2, 3);
    while fewest <= nodes && height < LEVELS as u64 {
        height += 1;
        level *= CHILDREN;
        fewest += level;
    }
    height
}

/// The octets that `key`'s record takes in a leaf.
fn record_len(leaf: &NodeRef<'_>, key: &Key) -> Option<usize> {
    let (_, value) = leaf.record(leaf.search(key).ok()?)?;
    Some(NodeRef::record_len(&value))
}

/// Where the child at `index` of a node belongs. `upper` is the node's own
/// upper bound, and `level` the child's level.
pub(crate) fn child_place(
    node: &NodeRef<'_>,
    index: usize,
    level: u8,
    upper: Option<Key>,
) -> Option<Place> {
    let (lower, pointer) = node.child(index)?;
    Some(Place {
        pointer,
        level,
        lower,
        upper: node.key(index + 1).or(upper),
        root: false,
    })
}
