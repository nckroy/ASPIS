// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory a mounted volume works in, all of it its caller's: the store
//! allocates nothing (ADR 0077, rule 7).

use core::fmt;

use crate::{Block, Error, cache::Tag, format::root::Root, space::Space};

/// The fewest frames a volume can be mounted with. It is what one change
/// needs in the deepest tree, three nodes for each of 12 levels and two
/// more, and some to spare. The storage server reserves at least this
/// (ADR 0077, rule 7).
pub const MIN_FRAMES: usize = 48;

/// The witness's length in octets.
pub const WITNESS_LEN: usize = 184;

/// What [`mount`](crate::mount::mount) takes.
pub struct Memory<'m> {
    /// Frames for tree nodes, at least [`MIN_FRAMES`]. More keep more of
    /// the tree in memory.
    pub frames: &'m mut [Block],
    /// What each frame holds: as many as there are frames. The volume uses
    /// as many frames as have a tag.
    pub tags: &'m mut [Tag],
    /// The space map, [`bitmap_words`](Self::bitmap_words) long or more.
    pub bitmaps: &'m mut [u64],
    /// Everything else.
    pub work: &'m mut Work,
    /// Where the store leaves a witness of the volume's newest state, for
    /// the next mount in the same run of the computer. The caller makes it
    /// zeros when the computer starts, and never changes it after. It is in
    /// memory that outlives a restart of the storage server.
    pub witness: &'m mut [u8; WITNESS_LEN],
}

impl Memory<'_> {
    /// How many words the space map of a volume of `blocks` takes: 3 bits a
    /// block.
    pub const fn bitmap_words(blocks: u64) -> usize {
        Space::words(blocks)
    }

    /// Checks the frames. The volume's size says whether the space map is
    /// long enough.
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.frames.len().min(self.tags.len()) < MIN_FRAMES {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Buffers that are too large for a stack. A `Work` is 40 KiB, so
/// make it in a static: `static WORK: Work = Work::NEW`, or in memory that
/// was mapped for it.
///
/// It holds the root record, with the persisted seed and the genesis
/// record, and its `Debug` prints neither (ADR 0077, rule 4).
pub struct Work {
    /// What one block is read into or written from. It is cleared after a
    /// root record was in it.
    pub(crate) io: Block,
    /// The block of the log that recovery reads, while the other buffer is
    /// in use.
    pub(crate) log: Block,
    /// The root record that the next checkpoint writes.
    pub(crate) root: Root,
    /// The other root record, while a volume is mounted.
    pub(crate) other: Root,
}

impl Work {
    /// Buffers of zeros.
    pub const NEW: Self = Self {
        io: Block::ZERO,
        log: Block::ZERO,
        root: Root::ZERO,
        other: Root::ZERO,
    };
}

impl fmt::Debug for Work {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Work")
            .field("root", &self.root)
            .field("other", &self.other)
            .finish_non_exhaustive()
    }
}
