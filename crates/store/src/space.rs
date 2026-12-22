// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which blocks are free (ADR 0077, rules 2 and 6).
//!
//! The map isn't on the disk: mount rebuilds it from the tree. It is three
//! bitmaps, a bit a block each:
//!
//! - `alloc`: the block is used, or was until lately.
//! - `cur`: it was freed since the last checkpoint.
//! - `prev`: it was freed in the interval before that.
//!
//! Only a block that is clear in `alloc` is free. A freed block stays held
//! until two more checkpoints are done ([`Space::rotate`]), because the
//! older of the two root records still names it: that root's whole tree and
//! log must be there if the newer one doesn't verify. The exception is a
//! block written since the last checkpoint that no durable block names,
//! which is free at once.

use crate::format::DATA_START;

const BITS: u64 = u64::BITS as u64;

/// The free blocks that [`Space::mark_older`] leaves. No volume that this
/// code wrote has fewer after a step, so only a hostile one, or a log that
/// a crash cut off, can ask for more.
const FLOOR: u64 = 64;

/// The space map of one volume.
pub struct Space<'m> {
    alloc: &'m mut [u64],
    cur: &'m mut [u64],
    prev: &'m mut [u64],
    blocks: u64,
    free: u64,
    /// Where the search for a free block starts.
    next: u64,
    /// Whether every freed block is held, even one that could be free at
    /// once.
    hold_all: bool,
}

/// The word and the bit of a block.
const fn place(block: u64) -> (usize, u64) {
    ((block / BITS) as usize, 1 << (block % BITS))
}

fn has(map: &[u64], block: u64) -> bool {
    let (word, bit) = place(block);
    map.get(word).is_some_and(|w| w & bit != 0)
}

/// Sets a block's bit. False if it was set, or isn't in the map.
fn set(map: &mut [u64], block: u64) -> bool {
    let (word, bit) = place(block);
    match map.get_mut(word) {
        Some(w) if *w & bit == 0 => {
            *w |= bit;
            true
        }
        _ => false,
    }
}

impl<'m> Space<'m> {
    /// How many words the three bitmaps of a volume of `blocks` take.
    pub const fn words(blocks: u64) -> usize {
        3 * blocks.div_ceil(BITS) as usize
    }

    /// A map in `words`, of no volume yet. It needs a [`reset`](Self::reset).
    pub fn new(words: &'m mut [u64]) -> Self {
        let each = words.len() / 3;
        let (alloc, rest) = words.split_at_mut(each);
        let (cur, rest) = rest.split_at_mut(each);
        let (prev, _) = rest.split_at_mut(each);
        Self {
            alloc,
            cur,
            prev,
            blocks: 0,
            free: 0,
            next: DATA_START,
            hold_all: false,
        }
    }

    /// Makes this the map of a volume of `blocks` with nothing in it but
    /// the reserved blocks. False if there are too few words for it.
    pub fn reset(&mut self, blocks: u64) -> bool {
        if Self::words(blocks) / 3 > self.alloc.len() || blocks < DATA_START {
            return false;
        }
        self.cur.fill(0);
        self.prev.fill(0);
        for (i, word) in self.alloc.iter_mut().enumerate() {
            // The blocks before DATA_START, and the bits past the end.
            let first = i as u64 * BITS;
            let past = (first + BITS).saturating_sub(blocks).min(BITS);
            *word = if first < DATA_START {
                u64::MAX
            } else if past > 0 {
                u64::MAX << (BITS - past)
            } else {
                0
            };
        }
        self.blocks = blocks;
        self.free = blocks - DATA_START;
        self.next = DATA_START;
        self.hold_all = false;
        true
    }

    /// How many blocks the volume has.
    pub const fn blocks(&self) -> u64 {
        self.blocks
    }

    /// How many blocks are free now.
    pub const fn free(&self) -> u64 {
        self.free
    }

    /// Whether the block is used or held.
    pub fn is_taken(&self, block: u64) -> bool {
        has(self.alloc, block)
    }

    /// Whether the block was freed, and is held for an older root record.
    pub fn is_held(&self, block: u64) -> bool {
        has(self.cur, block) || has(self.prev, block)
    }

    /// Marks a block that a tree or a log uses. False if it was taken, or
    /// is past the end.
    pub fn mark(&mut self, block: u64) -> bool {
        let new = block < self.blocks && set(self.alloc, block);
        if new {
            self.free -= 1;
        }
        new
    }

    /// Marks a block that only the older root record's tree or log uses, so
    /// that it is held until the next checkpoint. False if it was taken, or
    /// if there would be too few free blocks to go on with.
    pub fn mark_older(&mut self, block: u64) -> bool {
        self.free > FLOOR && self.mark(block) && set(self.prev, block)
    }

    /// Makes a block one that is used, whether it was marked, held or
    /// neither. Recovery needs it for the blocks of the log that it hasn't
    /// replayed, and for the pages that the log names: a working version
    /// that recovery dropped may have named them too, and freed them.
    pub fn keep(&mut self, block: u64) {
        self.mark(block);
        let (word, bit) = place(block);
        for map in [&mut *self.cur, &mut *self.prev] {
            if let Some(w) = map.get_mut(word) {
                *w &= !bit;
            }
        }
    }

    /// Takes a free block: the next one after the last that was taken, so
    /// that blocks written together lie together.
    pub fn allocate(&mut self) -> Option<u64> {
        if self.free == 0 {
            return None;
        }
        let (start, bit) = place(self.next);
        let words = self.alloc.len();
        // The first word is searched twice: from the bit on, and in full.
        for i in 0..=words {
            let at = if start + i < words {
                start + i
            } else {
                start + i - words
            };
            let skip = if i == 0 { bit - 1 } else { 0 };
            let word = self.alloc.get(at)? | skip;
            if word != u64::MAX {
                let block = at as u64 * BITS + u64::from(word.trailing_ones());
                self.mark(block);
                self.next = if block + 1 < self.blocks {
                    block + 1
                } else {
                    DATA_START
                };
                return Some(block);
            }
        }
        None
    }

    /// Frees a block: at once if `unnamed`, which says that no durable
    /// block names it, and after two more checkpoints if not. False if it
    /// was free or freed, which is a bug.
    pub fn release(&mut self, block: u64, unnamed: bool) -> bool {
        let data = (DATA_START..self.blocks).contains(&block);
        if !data || !self.is_taken(block) || self.is_held(block) {
            return false;
        }
        if !unnamed || self.hold_all {
            return set(self.cur, block);
        }
        let (word, bit) = place(block);
        if let Some(w) = self.alloc.get_mut(word) {
            *w &= !bit;
            self.free += 1;
        }
        true
    }

    /// Holds every block that is freed from now on, or no longer does.
    /// Recovery needs it: a block it frees may be one that the log it is
    /// replaying names.
    pub fn hold_all(&mut self, hold: bool) {
        self.hold_all = hold;
    }

    /// A checkpoint is done: its root record replaced the older one, whose
    /// blocks become free.
    pub fn rotate(&mut self) {
        let maps = self.alloc.iter_mut().zip(&mut *self.cur);
        for ((alloc, cur), prev) in maps.zip(&mut *self.prev) {
            self.free += u64::from((*alloc & *prev).count_ones());
            *alloc &= !*prev;
            *prev = *cur;
            *cur = 0;
        }
    }
}
