// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Checkpoints (ADR 0077, rules 2 and 6): how the tree in memory becomes
//! the one on the disk.
//!
//! A checkpoint of generation g:
//!
//! 1. writes every dirty node, children first, and takes a block for the
//!    head of the next log;
//! 2. flushes, so that all the new root record will name is durable;
//! 3. writes the root record of g to slot g mod 2, over that of g − 2, and
//!    flushes;
//! 4. frees what was held for the record of g − 2.
//!
//! A crash before the end of step 3 leaves the record of g − 1, and a
//! crash after it the one of g. Both name whole trees, since a block freed
//! in either's time is held until step 4 of the second checkpoint after.
//!
//! An error in any step takes the volume offline.

use crate::{
    Block, BlockDevice, Error, IoError, Work,
    format::{
        log::MAX_LOG_BLOCKS,
        root::{Fields, LogStart, ROOT_BLOCKS, Root, SLOTS, slot_of},
    },
    tree::Tree,
};

/// The free blocks that [`Engine::ensure`] leaves beside those it is asked
/// for. A checkpoint takes one, for the log's head.
pub const MARGIN: u64 = 64;

/// The blocks of the log since the last checkpoint: those written, and the
/// one the next write goes to.
struct LogBlocks {
    addresses: [u64; MAX_LOG_BLOCKS as usize + 1],
    count: usize,
}

impl LogBlocks {
    const fn new(head: u64) -> Self {
        let mut addresses = [0; MAX_LOG_BLOCKS as usize + 1];
        let [first, ..] = &mut addresses;
        *first = head;
        Self {
            addresses,
            count: 1,
        }
    }

    fn all(&self) -> impl Iterator<Item = u64> + '_ {
        self.addresses.iter().take(self.count).copied()
    }
}

/// A mounted volume below its objects: the tree and its checkpoints.
pub struct Engine<'m, D> {
    pub(crate) tree: Tree<'m, D>,
    pub(crate) work: &'m mut Work,
    log: LogBlocks,
    /// Makes [`ensure`](Self::ensure) checkpoint more often than it must.
    #[cfg(feature = "testing")]
    pub(crate) forced: crate::testing::Forced,
}

impl<'m, D: BlockDevice> Engine<'m, D> {
    /// The volume whose root record is `work`'s, and whose log starts at
    /// `head`.
    pub(crate) fn new(tree: Tree<'m, D>, work: &'m mut Work, head: u64) -> Self {
        Self {
            tree,
            work,
            log: LogBlocks::new(head),
            #[cfg(feature = "testing")]
            forced: crate::testing::Forced::Never,
        }
    }

    /// The tree.
    pub fn tree(&mut self) -> &mut Tree<'m, D> {
        &mut self.tree
    }

    /// The generation of the last root record that is durable.
    pub fn generation(&self) -> u64 {
        self.tree.working() - 1
    }

    /// The blocks of the log since the last checkpoint, and the one the
    /// next write goes to.
    pub fn log_blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.log.all()
    }

    /// Unmounts the volume as it is, without a checkpoint, and gives the
    /// device back.
    pub fn into_device(self) -> D {
        self.tree.device
    }

    /// Makes every change durable. After an error the volume is offline,
    /// and the disk has this checkpoint or the one before.
    pub fn checkpoint(&mut self) -> Result<(), Error> {
        self.tree.check_online()?;
        let done = self.write_checkpoint();
        if done.is_err() {
            self.tree.take_offline();
        }
        done
    }

    fn write_checkpoint(&mut self) -> Result<(), Error> {
        let tree = &mut self.tree;
        tree.flush_tree()?;
        let head = tree.space.allocate().ok_or(Error::NoSpace)?;
        tree.device.flush()?;

        let place = tree.root();
        let fields = Fields {
            generation: tree.working(),
            tree: place.pointer,
            tree_level: place.level,
            log: LogStart::Here(head),
            ..self.work.root.fields()
        };
        self.work
            .root
            .set_fields(&fields)
            .map_err(|_| Error::Corrupt)?;
        self.work.root.seal();
        write_root(&mut tree.device, &mut self.work.io, &self.work.root)?;
        tree.device.flush()?;

        for address in self.log.all() {
            if !tree.space.release(address, false) {
                return Err(Error::Corrupt);
            }
        }
        self.log = LogBlocks::new(head);
        tree.advance();
        Ok(())
    }

    /// The most blocks that a step of so many changes of the tree takes,
    /// and one more a change, for a page. The tree may get a level within a
    /// step, which is three blocks more for each change after that.
    pub(crate) fn step_cost(&self, changes: u64) -> u64 {
        changes * (self.tree.change_cost() + 3 + 1)
    }

    /// Makes sure of `blocks` free blocks, and [`MARGIN`] more, with up to
    /// two checkpoints: after two, nothing is held that was freed before.
    ///
    /// The reservation makes sure that two are enough (ADR 0077, rule 6).
    /// So if they aren't, that is a bug, and the volume goes offline.
    ///
    /// Call it between changes that belong together, never within them: a
    /// checkpoint makes durable whatever was done so far.
    pub fn ensure(&mut self, blocks: u64) -> Result<(), Error> {
        self.tree.check_online()?;
        #[cfg(feature = "testing")]
        if self.forced.now() {
            self.checkpoint()?;
        }
        let need = blocks.saturating_add(MARGIN);
        for _ in 0..2 {
            if self.tree.space.free() >= need {
                return Ok(());
            }
            self.checkpoint()?;
        }
        if self.tree.space.free() < need {
            self.tree.take_offline();
            return Err(Error::NoSpace);
        }
        Ok(())
    }
}

/// Writes a sealed root record to its slot. `io` is cleared after: the
/// record may hold the seed and the genesis record.
pub(crate) fn write_root<D: BlockDevice>(
    device: &mut D,
    io: &mut Block,
    root: &Root,
) -> Result<(), IoError> {
    let slot = slot_of(root.fields().generation);
    let mut done = Ok(());
    for (address, part) in slot_blocks(slot).zip(root.octets().as_chunks().0) {
        io.0 = *part;
        done = done.and_then(|()| device.write(address, io));
    }
    io.clear();
    done
}

/// Reads the root record of a slot, whatever is there.
pub(crate) fn read_root<D: BlockDevice>(
    device: &mut D,
    io: &mut Block,
    slot: usize,
    root: &mut Root,
) -> Result<(), IoError> {
    let mut done = Ok(());
    for (address, part) in slot_blocks(slot).zip(root.octets_mut().as_chunks_mut().0) {
        done = done.and_then(|()| device.read(address, io));
        *part = io.0;
    }
    io.clear();
    done
}

/// The blocks of a root slot.
pub(crate) fn slot_blocks(slot: usize) -> impl Iterator<Item = u64> {
    let first = SLOTS.get(slot).copied().unwrap_or(0);
    first..first + ROOT_BLOCKS
}
