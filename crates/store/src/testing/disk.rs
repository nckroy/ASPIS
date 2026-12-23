// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A simulated disk (ADR 0077, rule 2 and Consequences).
//!
//! [`SimDisk`] is a base [`Image`] and a journal of the writes and flushes
//! since. The device shows every write at once, as a real one does. What a
//! crash leaves is another matter: [`SimDisk::crash`] gives the image that
//! a crash after any number of the journal's events could leave, with the
//! writes that no flush had covered kept, lost or torn, as [`Loss`] says.
//!
//! So one run of a workload gives every crash point: the workload never
//! runs again for each. [`SimDisk::crashes`] walks the points in order at
//! the cost of one pass over the journal.
//!
//! The rules of the model:
//!
//! - A sector, 512 octets, lands whole or not at all.
//! - Each sector of each uncovered write lands or not, whatever the others
//!   do. That covers torn writes, and every order between blocks.
//! - Writes to one block land in order. So a sector holds what the last
//!   write to it that landed gave it.
//! - A flush that lies ([`SimDisk::lie_from`]) returns `Ok` and covers
//!   nothing.
//! - A write that failed may land, even after a later flush.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    vec::Vec,
};

use super::Rng;
use crate::{BLOCK_SIZE, Block, BlockDevice, IoError};

/// A sector's length in octets: what a disk writes whole.
pub const SECTOR: usize = 512;
const SECTORS: usize = BLOCK_SIZE / SECTOR;

type Octets = Arc<[u8; BLOCK_SIZE]>;

/// A disk's contents. A block that was never written is zero.
#[derive(Clone, PartialEq, Eq)]
pub struct Image {
    blocks: u64,
    data: BTreeMap<u64, Octets>,
}

impl Image {
    /// A disk of this many blocks of zeros.
    pub fn new(blocks: u64) -> Self {
        Self {
            blocks,
            data: BTreeMap::new(),
        }
    }

    /// How many blocks it has.
    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    /// A block's octets.
    pub fn block(&self, block: u64) -> &[u8; BLOCK_SIZE] {
        assert!(block < self.blocks, "block {block} is past the end");
        static ZERO: [u8; BLOCK_SIZE] = [0; BLOCK_SIZE];
        self.data.get(&block).map_or(&ZERO, |o| o)
    }

    /// Replaces a block's octets.
    pub fn set_block(&mut self, block: u64, octets: &[u8; BLOCK_SIZE]) {
        assert!(block < self.blocks, "block {block} is past the end");
        self.data.insert(block, Arc::new(*octets));
    }

    /// Flips the bits of `mask` in one octet of a block.
    pub fn flip(&mut self, block: u64, at: usize, mask: u8) {
        let mut octets = *self.block(block);
        octets[at] ^= mask;
        self.set_block(block, &octets);
    }

    /// Swaps two blocks: two misdirected writes.
    pub fn swap(&mut self, a: u64, b: u64) {
        let (of_a, of_b) = (*self.block(a), *self.block(b));
        self.set_block(a, &of_b);
        self.set_block(b, &of_a);
    }

    /// The numbers of the blocks that were ever written, in order.
    pub fn written(&self) -> impl Iterator<Item = u64> + '_ {
        self.data.keys().copied()
    }

    /// Lets the sectors of a write land that `lands` says.
    fn land(&mut self, write: &Write, mut lands: impl FnMut() -> bool) {
        let which: [bool; SECTORS] = std::array::from_fn(|_| lands());
        if which == [true; SECTORS] {
            self.data.insert(write.block, write.octets.clone());
        } else if which != [false; SECTORS] {
            let mut octets = *self.block(write.block);
            for (i, _) in which.iter().enumerate().filter(|w| *w.1) {
                let sector = i * SECTOR..(i + 1) * SECTOR;
                octets[sector.clone()].copy_from_slice(&write.octets[sector]);
            }
            self.data.insert(write.block, Arc::new(octets));
        }
    }
}

impl fmt::Debug for Image {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Image({} blocks, {} written)",
            self.blocks,
            self.data.len()
        )
    }
}

/// A write in the journal.
#[derive(Clone)]
struct Write {
    block: u64,
    octets: Octets,
    failed: bool,
}

/// What the journal records.
#[derive(Clone)]
enum Event {
    Write(Write),
    /// A flush, and whether it made the writes before it durable.
    Flush(bool),
}

/// What a crash does to the writes that no flush had covered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Loss {
    /// Every one is lost, as is every failed write.
    All,
    /// None is lost, except failed ones.
    None,
    /// Only the last one lands: the strongest reordering.
    AllButLast,
    /// Each is kept, lost or torn, by this seed. So is each failed write.
    Random(u64),
}

/// Which calls of one sort fail.
#[derive(Clone, Copy, Default)]
struct Fault {
    calls: u64,
    from: Option<u64>,
    lasts: bool,
}

impl Fault {
    fn hits(&mut self) -> bool {
        let call = self.calls;
        self.calls += 1;
        match self.from {
            Some(from) if self.lasts => call >= from,
            Some(from) => call == from,
            None => false,
        }
    }

    fn set(&mut self, after: u64, lasts: bool) {
        self.from = Some(self.calls + after);
        self.lasts = lasts;
    }
}

/// The simulated disk.
pub struct SimDisk {
    base: Image,
    now: Image,
    journal: Vec<Event>,
    reads: Fault,
    writes: Fault,
    flushes: Fault,
    lies: Fault,
    bad: BTreeSet<u64>,
}

impl SimDisk {
    /// A disk of this many blocks of zeros.
    pub fn new(blocks: u64) -> Self {
        Self::from_image(Image::new(blocks))
    }

    /// A disk that holds `image`, all of it durable.
    pub fn from_image(image: Image) -> Self {
        Self {
            now: image.clone(),
            base: image,
            journal: Vec::new(),
            reads: Fault::default(),
            writes: Fault::default(),
            flushes: Fault::default(),
            lies: Fault::default(),
            bad: BTreeSet::new(),
        }
    }

    /// What the device shows now: every write that didn't fail.
    pub fn image(&self) -> &Image {
        &self.now
    }

    /// How many writes and flushes the journal has. A crash point is a
    /// number of events, from 0 to this.
    pub fn events(&self) -> usize {
        self.journal.len()
    }

    /// Whether the event of this number is a flush, true or not.
    pub fn is_flush(&self, event: usize) -> bool {
        matches!(self.journal[event], Event::Flush(_))
    }

    /// The block that the event of this number wrote, if it is a write.
    pub fn written_by(&self, event: usize) -> Option<u64> {
        match &self.journal[event] {
            Event::Write(w) => Some(w.block),
            Event::Flush(_) => None,
        }
    }

    /// Every write of the journal that didn't fail, in order.
    pub fn written(&self) -> impl Iterator<Item = (u64, &[u8; BLOCK_SIZE])> + '_ {
        self.journal.iter().filter_map(|event| match event {
            Event::Write(w) if !w.failed => Some((w.block, &*w.octets)),
            _ => None,
        })
    }

    /// Forgets the journal: what the device shows is durable.
    pub fn settle(&mut self) {
        self.base = self.now.clone();
        self.journal.clear();
    }

    /// How many reads, writes and flushes were asked for, failed ones
    /// included.
    pub fn calls(&self) -> (u64, u64, u64) {
        (self.reads.calls, self.writes.calls, self.flushes.calls)
    }

    /// Makes the read after the next `after` reads fail, and if `lasts`,
    /// every read after it.
    pub fn fail_read(&mut self, after: u64, lasts: bool) {
        self.reads.set(after, lasts);
    }

    /// Makes the write after the next `after` writes fail, and if `lasts`,
    /// every write after it.
    pub fn fail_write(&mut self, after: u64, lasts: bool) {
        self.writes.set(after, lasts);
    }

    /// Makes the flush after the next `after` flushes fail, and if `lasts`,
    /// every flush after it.
    pub fn fail_flush(&mut self, after: u64, lasts: bool) {
        self.flushes.set(after, lasts);
    }

    /// Makes the flush after the next `after` flushes that don't fail lie,
    /// and if `lasts`, every flush after it: each returns `Ok` and makes
    /// nothing durable.
    pub fn lie_from(&mut self, after: u64, lasts: bool) {
        self.lies.set(after, lasts);
    }

    /// Makes every read of this block fail.
    pub fn break_block(&mut self, block: u64) {
        self.bad.insert(block);
    }

    /// Ends every fault, and mends every block.
    pub fn mend(&mut self) {
        for fault in [
            &mut self.reads,
            &mut self.writes,
            &mut self.flushes,
            &mut self.lies,
        ] {
            fault.from = None;
        }
        self.bad.clear();
    }

    /// The image that a crash after `point` events leaves.
    pub fn crash(&self, point: usize, loss: Loss) -> Image {
        let mut crashes = self.crashes();
        for _ in 0..point {
            assert!(crashes.advance(), "the journal has no event {point}");
        }
        crashes.image(loss)
    }

    /// The image that the first `point` events leave if the disk lost the
    /// writes that the events `lost` made, flushed or not, and no others.
    pub fn without(&self, point: usize, lost: &[usize]) -> Image {
        let mut image = self.base.clone();
        for (i, event) in self.journal[..point].iter().enumerate() {
            match event {
                Event::Write(w) if !w.failed && !lost.contains(&i) => image.land(w, || true),
                _ => {}
            }
        }
        image
    }

    /// Every crash point, from the one before the first event on.
    pub fn crashes(&self) -> Crashes<'_> {
        Crashes {
            disk: self,
            point: 0,
            durable: self.base.clone(),
            open: Vec::new(),
        }
    }
}

impl fmt::Debug for SimDisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SimDisk({:?}, {} events)", self.now, self.journal.len())
    }
}

/// A walk over a journal's crash points.
pub struct Crashes<'a> {
    disk: &'a SimDisk,
    point: usize,
    /// What is durable at the point. Writes that failed stay open for
    /// ever, and so does everything to their blocks since.
    durable: Image,
    open: Vec<&'a Write>,
}

impl Crashes<'_> {
    /// How many events were before the crash.
    pub fn point(&self) -> usize {
        self.point
    }

    /// How many writes no flush had covered.
    pub fn open(&self) -> usize {
        self.open.iter().filter(|w| !w.failed).count()
    }

    /// Goes on to the next point. False at the journal's end.
    pub fn advance(&mut self) -> bool {
        let Some(event) = self.disk.journal.get(self.point) else {
            return false;
        };
        self.point += 1;
        match event {
            Event::Write(write) => self.open.push(write),
            Event::Flush(false) => {}
            Event::Flush(true) => {
                // A failed write stays open until a later write to its
                // block is durable: writes to one block land in order.
                let mut kept: Vec<&Write> = Vec::new();
                for write in self.open.drain(..) {
                    if write.failed {
                        kept.push(write);
                    } else {
                        self.durable.land(write, || true);
                        kept.retain(|w| w.block != write.block);
                    }
                }
                self.open = kept;
            }
        }
        true
    }

    /// The image that a crash here leaves.
    pub fn image(&self, loss: Loss) -> Image {
        let mut image = self.durable.clone();
        match loss {
            Loss::All => {}
            Loss::None => {
                for write in self.open.iter().filter(|w| !w.failed) {
                    image.land(write, || true);
                }
            }
            Loss::AllButLast => {
                if let Some(write) = self.open.iter().rfind(|w| !w.failed) {
                    image.land(write, || true);
                }
            }
            Loss::Random(seed) => {
                let mut rng = Rng::new(seed ^ (self.point as u64).rotate_left(32));
                // Some crashes keep most of the writes, and some few.
                let odds = 1 + rng.below(7);
                for write in &self.open {
                    match rng.below(8) {
                        0 | 1 => image.land(write, || rng.one_in(2)),
                        _ if rng.below(8) < odds => image.land(write, || true),
                        _ => {}
                    }
                }
            }
        }
        image
    }
}

impl BlockDevice for SimDisk {
    fn blocks(&self) -> u64 {
        self.now.blocks
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        let fails = self.reads.hits();
        if block >= self.now.blocks {
            return Err(IoError::OutOfRange);
        }
        if fails || self.bad.contains(&block) {
            // What a failed read leaves is nobody's to rely on.
            into.0.fill(0xa5);
            return Err(IoError::Device);
        }
        into.0 = *self.now.block(block);
        Ok(())
    }

    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
        let failed = self.writes.hits();
        if block >= self.now.blocks {
            return Err(IoError::OutOfRange);
        }
        let write = Write {
            block,
            octets: Arc::new(from.0),
            failed,
        };
        if !failed {
            self.now.land(&write, || true);
        }
        self.journal.push(Event::Write(write));
        if failed {
            return Err(IoError::Device);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        if self.flushes.hits() {
            return Err(IoError::Device);
        }
        let lies = self.lies.hits();
        self.journal.push(Event::Flush(!lies));
        Ok(())
    }
}
