// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Checkpoints (ADR 0077, rules 2 and 6): how the tree in memory becomes
//! the one on the disk.
//!
//! A checkpoint of generation g:
//!
//! 1. writes every dirty node, children first, and takes a block for the
//!    head of the next log, which starts empty;
//! 2. flushes, so that all the new root record will name is durable;
//! 3. writes the root record of g to slot g mod 2, over that of g − 2, and
//!    flushes. The witness has the record as begun before, and as the one
//!    that counts after (`witness`);
//! 4. frees what was held for the record of g − 2.
//!
//! A crash before the end of step 3 leaves the record of g − 1, and a
//! crash after it the one of g. Both name whole trees, since a block freed
//! in either's time is held until step 4 of the second checkpoint after.
//!
//! An error in any step takes the volume offline.
//!
//! While a mount still has transactions of the log to replay, a checkpoint
//! keeps that log: the root record says how far it was replayed, and
//! nothing that the rest needs is freed.

use crate::{
    Block, BlockDevice, Error, IoError, Source,
    format::{
        log::{self, MAX_SET, Position},
        root::{Fields, LogStart, ROOT_BLOCKS, Root, SLOTS, slot_of},
    },
    intent::{Limits, LogBlocks, Rest},
    memory::Buffers,
    seal::Sealer,
    tree::Tree,
    witness::{Seen, Witness},
};

/// The free blocks that [`Engine::ensure`] leaves beside those it is asked
/// for. A checkpoint takes one, for the log's head.
pub const MARGIN: u64 = 64;

/// A mounted volume below its objects: the tree and its checkpoints.
pub struct Engine<'m, D, S: Source> {
    pub(crate) tree: Tree<'m, D, S>,
    pub(crate) work: &'m mut Buffers,
    pub(crate) witness: Witness<'m>,
    pub(crate) log: LogBlocks,
    /// Where the log goes on.
    pub(crate) position: Position,
    /// What a mount has still to replay.
    pub(crate) rest: Option<Rest>,
    pub(crate) limits: Limits,
    /// Whether a checkpoint clears the head of its log. An earlier mount
    /// of the same volume may have had a log at the same address, with the
    /// same base, whose root record the disk lost. Its first block can't
    /// follow this mount's record, but it claims that it does, and the next
    /// mount would report a commit that was cut off.
    pub(crate) clears_head: bool,
    /// Whether the older root record lacks something that the newer one has.
    pub(crate) second: bool,
    /// Makes [`ensure`](Self::ensure) checkpoint more often than it must.
    #[cfg(feature = "testing")]
    pub(crate) forced: crate::testing::Forced,
}

impl<'m, D: BlockDevice, S: Source> Engine<'m, D, S> {
    /// The volume whose root record is `work`'s.
    pub(crate) fn new(tree: Tree<'m, D, S>, work: &'m mut Buffers, witness: Witness<'m>) -> Self {
        let position = work.root.log();
        Self {
            tree,
            work,
            witness,
            log: LogBlocks::new(position.address),
            position,
            rest: None,
            limits: Limits::FORMAT,
            clears_head: false,
            second: false,
            #[cfg(feature = "testing")]
            forced: crate::testing::Forced::Never,
        }
    }

    /// The tree.
    pub fn tree(&mut self) -> &mut Tree<'m, D, S> {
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
        self.keep_rest()?;
        let tree = &mut self.tree;
        tree.flush_tree()?;
        let log = match self.rest {
            Some(rest) => LogStart::Kept(rest.position),
            None => {
                let head = tree.space.allocate().ok_or(Error::NoSpace)?;
                if self.clears_head {
                    let uuid = tree.volume().uuid;
                    log::seal_wiped(&mut tree.sealer(), &uuid, head, &mut self.work.io.0)?;
                    tree.device.write(head, &self.work.io)?;
                }
                LogStart::Here(head)
            }
        };
        tree.device.flush()?;

        let place = tree.root();
        let fields = Fields {
            generation: tree.working(),
            tree: place.pointer,
            tree_level: place.level,
            log,
            ..self.work.root.fields()
        };
        self.work
            .root
            .set_fields(&fields)
            .map_err(|_| Error::Corrupt)?;
        let work = &mut *self.work;
        work.root.seal(&mut tree.sealer(), &mut work.io.0)?;
        // A log that is kept is durable to its end, however much of it this
        // record says is replayed.
        let end = match log {
            LogStart::Here(_) => work.root.log(),
            LogStart::Kept(_) => self.position,
        };
        self.witness.begin(&Seen::new(&work.root, &end));
        write_root(&mut tree.device, &mut work.io, &work.root)?;
        tree.device.flush()?;
        self.witness.settle();

        if let LogStart::Here(head) = log {
            for address in self.log.all() {
                if !tree.space.release(address, false) {
                    return Err(Error::Corrupt);
                }
            }
            self.log = LogBlocks::new(head);
            self.position = end;
        }
        tree.advance();
        self.second = core::mem::take(&mut tree.news);
        Ok(())
    }

    /// The most blocks that a step of so many changes of the tree takes,
    /// and one more a change, for a page. The tree may get a level within a
    /// step, which is three blocks more for each change after that.
    pub(crate) fn step_cost(&self, changes: u64) -> u64 {
        Self::cost_of(changes, self.tree.change_cost())
    }

    const fn cost_of(changes: u64, change: u64) -> u64 {
        changes * (change + 3 + 1)
    }

    /// The free blocks that a commit in the log leaves, so that a mount can
    /// replay the log. `most` is the most nodes that the tree can have had
    /// at any time since the last checkpoint.
    ///
    /// A mount starts from the tree of that checkpoint, and makes the tree
    /// of each commit in turn. All that time it keeps the log and every page
    /// that the log names, and so does this volume. The rest is the tree's.
    /// This volume may have given nodes back that the mount needs again, and
    /// the mount's tree may have more nodes for the same records. So this
    /// leaves the difference to `most`. It also leaves what the largest step
    /// takes in the highest tree of so many nodes, and twice the margin: one
    /// for the step, and one for the counters that are logged later.
    pub(crate) fn replay_room(&self, most: u64) -> u64 {
        let step = Self::cost_of(MAX_SET as u64, Tree::<D, S>::most_cost(most));
        most.saturating_sub(self.tree.nodes()) + step + 2 * MARGIN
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

/// Seals a root record, whose changes are all made, and writes it to its
/// slot.
pub(crate) fn seal_root<D: BlockDevice, S: Source>(
    device: &mut D,
    sealer: &mut Sealer<'_, S>,
    io: &mut Block,
    root: &mut Root,
) -> Result<(), Error> {
    root.seal(sealer, &mut io.0)?;
    Ok(write_root(device, io, root)?)
}

/// Writes a root record that was sealed to its slot. `io` has its first
/// block, sealed.
fn write_root<D: BlockDevice>(device: &mut D, io: &mut Block, root: &Root) -> Result<(), IoError> {
    let slot = slot_of(root.fields().generation);
    let mut done = Ok(());
    for (i, (address, part)) in slot_blocks(slot)
        .zip(root.octets().as_chunks().0)
        .enumerate()
    {
        if i > 0 {
            io.0 = *part;
        }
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
