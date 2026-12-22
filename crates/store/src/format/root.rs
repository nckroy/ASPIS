// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root record: the superblock, the tree's root, the log's start and
//! the node's own records (ADR 0077, rules 2, 4 and 10).
//!
//! A record is 16,384 octets, four blocks. Two slots alternate: the record
//! of generation g goes to slot g mod 2, at block 0 or block 64.
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | `ASPISTOR` |
//! | 8–9 | major version, u16: 1 |
//! | 10–11 | minor version, u16: 0 |
//! | 12 | block size, u8: 12, for 2^12 octets |
//! | 13 | checksum algorithm, u8: 1, SHA3-256 |
//! | 14–15 | zero |
//! | 16–23 | incompatible features, u64: none |
//! | 24–31 | read-only-compatible features, u64: none |
//! | 32–39 | compatible features, u64: none |
//! | 40–55 | the volume's UUID |
//! | 56–63 | the generation, u64, at least 1 |
//! | 64–71 | the volume's blocks, u64 |
//! | 72–79 | the first data block, u64: 128 |
//! | 80–111 | the key ID: zero until volumes are encrypted |
//! | 112–159 | the pointer to the tree's root |
//! | 160 | the root's level, u8 |
//! | 161–167 | zero |
//! | 168–175 | the log's base generation, u64 |
//! | 176–183 | the next log block's address, u64 |
//! | 184–191 | its index, u64 |
//! | 192–223 | the log's chain; zero for this record's own checksum |
//! | 224–225 | the number of counters, u16, at most 64 |
//! | 226–231 | zero |
//! | 232–1767 | the counters, 24 octets each: an authority's UUID and its mark, u64, 0 for none |
//! | 1768 | whether there is a seed, u8: 0 or 1 |
//! | 1769–1775 | zero |
//! | 1776–1839 | the persisted seed |
//! | 1840–1841 | the genesis record's length in octets, u16; 0 for none |
//! | 1842–1847 | zero |
//! | 1848–10039 | the genesis record |
//! | 10040–16351 | zero |
//! | 16352–16383 | SHA3-256 of octets 0 to 16,351 |
//!
//! **Versions.** Another major, block size, algorithm, or an unknown
//! incompatible feature is refused as unsupported. So is an unknown
//! read-only-compatible feature, since the store has no read-only mode. An
//! unknown minor and unknown compatible features are kept.
//!
//! **The log.** It starts at its record: the base is the record's
//! generation, the index 0 and the chain zero. Only recovery writes a
//! record that keeps an earlier record's log, with its base, how far it was
//! replayed and the chain there.

use core::fmt;

use aspis_crypto::hash::Sha3_256;
use aspis_object_id::Uuid;

use super::{
    DATA_START, EditError, MAX_BLOCKS, MIN_BLOCKS, Refusal, Volume,
    key::is_authority,
    log::{MAX_LOG_BLOCKS, Position},
    node::MAX_LEVEL,
    octets::{array, clear, is_zero, part, put, u8_at, u16_at, u64_at},
    pointer::Pointer,
};
use crate::BLOCK_SIZE;

/// A root record's length in octets.
pub const ROOT_LEN: usize = ROOT_BLOCKS as usize * BLOCK_SIZE;
/// How many blocks a root record takes.
pub const ROOT_BLOCKS: u64 = 4;
/// The first blocks of the two slots.
pub const SLOTS: [u64; 2] = [0, 64];
/// The format's major version.
pub const MAJOR: u16 = 1;
/// The format's minor version.
pub const MINOR: u16 = 0;
/// The most authorities the counter table holds.
pub const MAX_COUNTERS: usize = 64;
/// The persisted seed's length in octets.
pub const SEED_LEN: usize = 64;
/// The longest genesis record, in octets.
pub const MAX_GENESIS: usize = 8192;

const MAGIC: &[u8; 8] = b"ASPISTOR";
const BLOCK_SHIFT: u8 = 12;
const SHA3_256: u8 = 1;
const COUNTER_LEN: usize = 24;

const AT_MAJOR: usize = 8;
const AT_MINOR: usize = 10;
const AT_BLOCK_SHIFT: usize = 12;
const AT_ALGORITHM: usize = 13;
const AT_INCOMPATIBLE: usize = 16;
const AT_READ_ONLY: usize = 24;
const AT_COMPATIBLE: usize = 32;
const AT_UUID: usize = 40;
const AT_GENERATION: usize = 56;
const AT_BLOCKS: usize = 64;
const AT_DATA_START: usize = 72;
const AT_KEY_ID: usize = 80;
const AT_TREE: usize = 112;
const AT_TREE_LEVEL: usize = 160;
const AT_LOG_BASE: usize = 168;
const AT_LOG_ADDRESS: usize = 176;
const AT_LOG_INDEX: usize = 184;
const AT_LOG_CHAIN: usize = 192;
const AT_COUNTERS: usize = 224;
const AT_COUNTER_TABLE: usize = 232;
const AT_SEED_PRESENT: usize = 1768;
const AT_SEED: usize = 1776;
const AT_GENESIS_LEN: usize = 1840;
const AT_GENESIS: usize = 1848;
const AT_UNUSED: usize = AT_GENESIS + MAX_GENESIS;
const AT_CHECKSUM: usize = ROOT_LEN - Pointer::CHECKSUM_LEN;

/// The slot that the record of `generation` goes to.
pub const fn slot_of(generation: u64) -> usize {
    (generation & 1) as usize
}

/// What a checkpoint changes in a root record. The counters, the seed and
/// the genesis record have calls of their own.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fields {
    /// The minor version: [`MINOR`], or a later one that was read.
    pub minor: u16,
    /// The compatible features, known or not.
    pub compatible: u64,
    /// The volume.
    pub volume: Volume,
    /// The record's generation.
    pub generation: u64,
    /// The tree's root.
    pub tree: Pointer,
    /// The root's level.
    pub tree_level: u8,
    /// Where the log goes on.
    pub log: LogStart,
}

/// Where a root record says its log is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogStart {
    /// A log of this record's own, whose first block is at this address.
    Here(u64),
    /// The log of an earlier record, which recovery had replayed up to
    /// here.
    Kept(Position),
}

/// A root record's image. Its `Debug` says whether there is a seed and how
/// long the genesis record is, and prints neither.
pub struct Root([u8; ROOT_LEN]);

impl Root {
    /// An image of zeros, which isn't a root record.
    pub const ZERO: Self = Self([0; ROOT_LEN]);

    /// The image's octets.
    pub const fn octets(&self) -> &[u8; ROOT_LEN] {
        &self.0
    }

    /// The image's octets, to read a record into. [`check`](Self::check)
    /// it before anything else.
    pub const fn octets_mut(&mut self) -> &mut [u8; ROOT_LEN] {
        &mut self.0
    }

    /// Makes this an empty record: no counters, no seed, no genesis
    /// record. It needs [`set_fields`](Self::set_fields).
    pub fn init(&mut self) {
        self.0.fill(0);
        put(&mut self.0, 0, MAGIC);
        put(&mut self.0, AT_MAJOR, &MAJOR.to_be_bytes());
        put(&mut self.0, AT_BLOCK_SHIFT, &[BLOCK_SHIFT, SHA3_256]);
        put(&mut self.0, AT_DATA_START, &DATA_START.to_be_bytes());
    }

    /// Checks every octet of the record read from `slot`.
    pub fn check(&self, slot: usize) -> Result<(), Refusal> {
        let o = &self.0;
        if part(o, 0, 8) != MAGIC {
            return Err(Refusal::Magic);
        }
        // The checksum's algorithm and place are the major version's.
        if !self.is_ours() {
            return Err(if self.was_ours() {
                Refusal::Checksum
            } else {
                Refusal::Unsupported
            });
        }
        if array(o, AT_CHECKSUM) != self.compute() {
            return Err(Refusal::Checksum);
        }
        if u64_at(o, AT_INCOMPATIBLE) != 0 || u64_at(o, AT_READ_ONLY) != 0 {
            return Err(Refusal::Unsupported);
        }
        let zeros = [
            (14, 16),
            (AT_KEY_ID, AT_TREE),
            (161, AT_LOG_BASE),
            (226, AT_COUNTER_TABLE),
            (AT_SEED_PRESENT + 1, AT_SEED),
            (AT_GENESIS_LEN + 2, AT_GENESIS),
            (AT_UNUSED, AT_CHECKSUM),
        ];
        if !zeros.iter().all(|&(start, end)| is_zero(o, start, end)) {
            return Err(Refusal::Reserved);
        }
        let fields = self.fields();
        fields.check()?;
        if u64_at(o, AT_DATA_START) != DATA_START {
            return Err(Refusal::Size);
        }
        if slot_of(fields.generation) != slot {
            return Err(Refusal::Address);
        }
        self.check_counters()?;
        match u8_at(o, AT_SEED_PRESENT) {
            0 if !is_zero(o, AT_SEED, AT_SEED + SEED_LEN) => return Err(Refusal::Reserved),
            0 | 1 => {}
            _ => return Err(Refusal::Flags),
        }
        let genesis = usize::from(u16_at(o, AT_GENESIS_LEN));
        if genesis > MAX_GENESIS {
            return Err(Refusal::Value);
        }
        if !is_zero(o, AT_GENESIS + genesis, AT_UNUSED) {
            return Err(Refusal::Reserved);
        }
        Ok(())
    }

    /// Whether the record says that it is of this version of the format.
    fn is_ours(&self) -> bool {
        let o = &self.0;
        u16_at(o, AT_MAJOR) == MAJOR
            && u8_at(o, AT_BLOCK_SHIFT) == BLOCK_SHIFT
            && u8_at(o, AT_ALGORITHM) == SHA3_256
    }

    /// Whether the record was of this version, and only the octets that say
    /// so are damaged: its checksum is right with them put back. A later
    /// version's checksum is over other octets there, if it is even at the
    /// same place.
    fn was_ours(&self) -> bool {
        let shift = AT_BLOCK_SHIFT;
        let mut h = Sha3_256::new();
        h.update(part(&self.0, 0, AT_MAJOR));
        h.update(&MAJOR.to_be_bytes());
        h.update(part(&self.0, AT_MAJOR + 2, shift));
        h.update(&[BLOCK_SHIFT, SHA3_256]);
        h.update(part(&self.0, shift + 2, AT_CHECKSUM));
        h.finalize() == self.checksum()
    }

    fn check_counters(&self) -> Result<(), Refusal> {
        let count = usize::from(u16_at(&self.0, AT_COUNTERS));
        if count > MAX_COUNTERS {
            return Err(Refusal::Count);
        }
        for (i, (authority, _)) in self.counters().enumerate() {
            if !is_authority(&authority) || self.counters().take(i).any(|c| c.0 == authority) {
                return Err(Refusal::Counter);
            }
        }
        let end = AT_COUNTER_TABLE + count * COUNTER_LEN;
        if !is_zero(&self.0, end, AT_SEED_PRESENT) {
            return Err(Refusal::Reserved);
        }
        Ok(())
    }

    fn compute(&self) -> [u8; Pointer::CHECKSUM_LEN] {
        let mut h = Sha3_256::new();
        h.update(part(&self.0, 0, AT_CHECKSUM));
        h.finalize()
    }

    /// Writes the checksum, after the last change.
    pub fn seal(&mut self) {
        let checksum = self.compute();
        put(&mut self.0, AT_CHECKSUM, &checksum);
    }

    /// The checksum the record carries.
    pub fn checksum(&self) -> [u8; Pointer::CHECKSUM_LEN] {
        array(&self.0, AT_CHECKSUM)
    }

    /// The record's fields.
    pub fn fields(&self) -> Fields {
        let o = &self.0;
        let generation = u64_at(o, AT_GENERATION);
        let log = Position {
            base: u64_at(o, AT_LOG_BASE),
            address: u64_at(o, AT_LOG_ADDRESS),
            index: u64_at(o, AT_LOG_INDEX),
            chain: array(o, AT_LOG_CHAIN),
        };
        let here = log.base == generation && log.index == 0 && log.chain == [0; 32];
        Fields {
            minor: u16_at(o, AT_MINOR),
            compatible: u64_at(o, AT_COMPATIBLE),
            volume: Volume {
                uuid: Uuid::from_octets(array(o, AT_UUID)),
                blocks: u64_at(o, AT_BLOCKS),
            },
            generation,
            tree: Pointer::from_octets(&array(o, AT_TREE)),
            tree_level: u8_at(o, AT_TREE_LEVEL),
            log: if here {
                LogStart::Here(log.address)
            } else {
                LogStart::Kept(log)
            },
        }
    }

    /// Changes the record's fields. The record then needs a
    /// [`seal`](Self::seal).
    pub fn set_fields(&mut self, fields: &Fields) -> Result<(), EditError> {
        fields.check().map_err(|_| EditError::Misuse)?;
        let log = match fields.log {
            LogStart::Here(address) => Position {
                base: fields.generation,
                address,
                index: 0,
                chain: [0; 32],
            },
            LogStart::Kept(log) => log,
        };
        let o = &mut self.0;
        put(o, AT_MINOR, &fields.minor.to_be_bytes());
        put(o, AT_COMPATIBLE, &fields.compatible.to_be_bytes());
        put(o, AT_UUID, fields.volume.uuid.as_octets());
        put(o, AT_GENERATION, &fields.generation.to_be_bytes());
        put(o, AT_BLOCKS, &fields.volume.blocks.to_be_bytes());
        put(o, AT_TREE, &fields.tree.octets());
        put(o, AT_TREE_LEVEL, &[fields.tree_level]);
        put(o, AT_LOG_BASE, &log.base.to_be_bytes());
        put(o, AT_LOG_ADDRESS, &log.address.to_be_bytes());
        put(o, AT_LOG_INDEX, &log.index.to_be_bytes());
        put(o, AT_LOG_CHAIN, &log.chain);
        Ok(())
    }

    /// Where the log goes on after this record, which is sealed.
    pub fn log(&self) -> Position {
        let fields = self.fields();
        match fields.log {
            LogStart::Here(address) => Position {
                base: fields.generation,
                address,
                index: 0,
                chain: self.checksum(),
            },
            LogStart::Kept(log) => log,
        }
    }

    /// The counter table's rows: each authority and its mark, the last
    /// number that may have been issued, or 0 for none.
    pub fn counters(&self) -> impl Iterator<Item = (Uuid, u64)> + '_ {
        let count = usize::from(u16_at(&self.0, AT_COUNTERS)).min(MAX_COUNTERS);
        (0..count).map(|i| {
            let at = AT_COUNTER_TABLE + i * COUNTER_LEN;
            (
                Uuid::from_octets(array(&self.0, at)),
                u64_at(&self.0, at + Uuid::LEN),
            )
        })
    }

    /// Sets `authority`'s mark, in a new row if it has none. `NoRoom` if
    /// the table is full. It doesn't compare the marks: a mark only rises,
    /// which is the caller's to keep.
    pub fn set_mark(&mut self, authority: &Uuid, mark: u64) -> Result<(), EditError> {
        if !is_authority(authority) {
            return Err(EditError::Misuse);
        }
        let count = self.counters().count();
        let row = self
            .counters()
            .position(|c| c.0 == *authority)
            .unwrap_or(count);
        if row >= MAX_COUNTERS {
            return Err(EditError::NoRoom);
        }
        let at = AT_COUNTER_TABLE + row * COUNTER_LEN;
        put(&mut self.0, at, authority.as_octets());
        put(&mut self.0, at + Uuid::LEN, &mark.to_be_bytes());
        // At most MAX_COUNTERS.
        let count = count.max(row + 1) as u16;
        put(&mut self.0, AT_COUNTERS, &count.to_be_bytes());
        Ok(())
    }

    /// The persisted seed, if there is one.
    pub fn seed(&self) -> Option<&[u8; SEED_LEN]> {
        if u8_at(&self.0, AT_SEED_PRESENT) == 0 {
            return None;
        }
        part(&self.0, AT_SEED, AT_SEED + SEED_LEN).try_into().ok()
    }

    /// Replaces the persisted seed, or removes it.
    pub fn set_seed(&mut self, seed: Option<&[u8; SEED_LEN]>) {
        let (present, octets) = match seed {
            Some(seed) => (1, seed),
            None => (0, &[0; SEED_LEN]),
        };
        put(&mut self.0, AT_SEED_PRESENT, &[present]);
        put(&mut self.0, AT_SEED, octets);
    }

    /// The genesis record, empty if there is none.
    pub fn genesis(&self) -> &[u8] {
        let len = usize::from(u16_at(&self.0, AT_GENESIS_LEN));
        part(&self.0, AT_GENESIS, AT_GENESIS + len.min(MAX_GENESIS))
    }

    /// Replaces the genesis record. `NoRoom` if it is longer than
    /// [`MAX_GENESIS`].
    pub fn set_genesis(&mut self, record: &[u8]) -> Result<(), EditError> {
        if record.len() > MAX_GENESIS {
            return Err(EditError::NoRoom);
        }
        clear(&mut self.0, AT_GENESIS, AT_UNUSED);
        put(&mut self.0, AT_GENESIS, record);
        // At most MAX_GENESIS.
        let len = record.len() as u16;
        put(&mut self.0, AT_GENESIS_LEN, &len.to_be_bytes());
        Ok(())
    }
}

impl Fields {
    fn check(&self) -> Result<(), Refusal> {
        let blocks = self.volume.blocks;
        if !(MIN_BLOCKS..=MAX_BLOCKS).contains(&blocks) {
            return Err(Refusal::Size);
        }
        if self.generation == 0 {
            return Err(Refusal::Generation);
        }
        self.tree.check(self.generation)?;
        self.tree.check_volume(&self.volume)?;
        if self.tree_level > MAX_LEVEL {
            return Err(Refusal::Level);
        }
        let address = match self.log {
            LogStart::Here(address) => address,
            LogStart::Kept(log) => {
                // A kept log is an earlier record's, so its chain isn't
                // this one's own checksum, which zero stands for.
                if log.base == 0
                    || log.base >= self.generation
                    || log.index > MAX_LOG_BLOCKS
                    || log.chain == [0; 32]
                {
                    return Err(Refusal::Log);
                }
                log.address
            }
        };
        if !(DATA_START..blocks).contains(&address) || address == self.tree.address {
            return Err(Refusal::Pointer);
        }
        Ok(())
    }
}

impl fmt::Debug for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let present = |there: bool| if there { "present" } else { "none" };
        f.debug_struct("Root")
            .field("fields", &self.fields())
            .field("counters", &self.counters().count())
            .field("seed", &format_args!("{}", present(self.seed().is_some())))
            .field("genesis", &format_args!("{} octets", self.genesis().len()))
            .finish()
    }
}
