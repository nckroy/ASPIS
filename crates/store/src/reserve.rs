// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The space that a volume's objects have reserved (ADR 0077, rule 6).
//!
//! An object reserves, for every page below its size, two blocks: the
//! committed page's, and that of the uncommitted one beside it. Its records
//! reserve the tree nodes they can take at worst. Create, growth and a
//! longer attribute are refused when that doesn't fit, so nothing else can
//! run out of space: not a write, a commit, a removal or a promotion.
//!
//! | What | Pages | Octets of records |
//! |---|---|---|
//! | an object | the larger of its two versions' | two headers, 224 |
//! | an attribute's value, of either version | | its record's, and 48 |
//! | an attribute's removal, uncommitted | | none |
//!
//! A page's own records, 192 octets, are counted with its two blocks. The
//! 48 octets beside each value are the record that says that it is gone.
//! They are there for an uncommitted value too, so that a commit reserves
//! nothing new.

use crate::format::{
    DATA_START,
    node::RECORD_HEADER_LEN,
    pointer::Pointer,
    record::{ObjectHeader, Value},
};

/// The fewest blocks of the slop reserve: 2 MiB.
const MIN_SLOP: u64 = 512;
/// The blocks that a page reserves.
const PAGE_BLOCKS: u64 = 2;
/// The octets that a page's records take, committed and working.
const PAGE_OCTETS: u64 = 2 * (RECORD_HEADER_LEN + Pointer::LEN) as u64;
/// The octets that an object's headers take, committed and working.
const OBJECT_OCTETS: u64 = 2 * (RECORD_HEADER_LEN + ObjectHeader::LEN) as u64;
/// A tree has at most a node for so many octets of its records, and
/// [`FIXED`] more: every node but the root has at least
/// [`MIN_FILL`](crate::format::node::MIN_FILL) octets, 1,008, and an entry
/// in a parent takes 92.
const NODE_OCTETS: u64 = 896;
/// The blocks that the root, the log's head and the like take.
const FIXED: u64 = 16;

/// What some objects, or parts of one, reserve.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Reservation {
    /// Pages.
    pub pages: u64,
    /// The octets of records, but those of pages.
    pub octets: u64,
}

impl Reservation {
    /// Nothing.
    pub const NONE: Self = Self {
        pages: 0,
        octets: 0,
    };

    /// What an object whose larger version has this many pages reserves,
    /// without its attributes.
    pub const fn object(pages: u64) -> Self {
        Self {
            pages,
            octets: OBJECT_OCTETS,
        }
    }

    /// What an attribute's record reserves. The record of any other value
    /// reserves nothing beside its object's.
    pub const fn attribute(value: &Value<'_>) -> Self {
        match value {
            Value::Attribute(octets) => Self {
                pages: 0,
                octets: (octets.len() + 2 * RECORD_HEADER_LEN) as u64,
            },
            _ => Self::NONE,
        }
    }

    /// This and `more`. A sum past 2^64, which only a hostile volume has,
    /// stays there, and fits no volume.
    #[must_use]
    pub const fn plus(self, more: Self) -> Self {
        Self {
            pages: self.pages.saturating_add(more.pages),
            octets: self.octets.saturating_add(more.octets),
        }
    }

    /// This with `new` in place of `old`. `None` if `old` isn't in it.
    pub fn replace(self, old: Self, new: Self) -> Option<Self> {
        let less = Self {
            pages: self.pages.checked_sub(old.pages)?,
            octets: self.octets.checked_sub(old.octets)?,
        };
        Some(less.plus(new))
    }

    /// The most tree nodes that records of so many octets take.
    pub const fn nodes(octets: u64) -> u64 {
        octets.div_ceil(NODE_OCTETS).saturating_add(FIXED)
    }

    /// The most tree nodes that the records of all of this take.
    pub const fn most_nodes(&self) -> u64 {
        let records = self.pages.saturating_mul(PAGE_OCTETS);
        Self::nodes(records.saturating_add(self.octets))
    }

    /// The most blocks that all of this takes.
    pub const fn blocks(&self) -> u64 {
        let pages = self.pages.saturating_mul(PAGE_BLOCKS);
        pages.saturating_add(self.most_nodes())
    }

    /// Whether all of this fits a volume of `blocks`, beside its slop
    /// reserve.
    pub const fn fits(&self, blocks: u64) -> bool {
        self.blocks() <= room(blocks)
    }

    /// How many more pages an object can grow by on a volume of `blocks`.
    pub const fn available(&self, blocks: u64) -> u64 {
        // The most p with 2p + ceil((192p + octets) / 896) + 16 in the room.
        let room = room(blocks).saturating_sub(FIXED);
        let octets = room.saturating_mul(NODE_OCTETS).saturating_sub(self.octets);
        let most = octets / (PAGE_BLOCKS * NODE_OCTETS + PAGE_OCTETS);
        most.saturating_sub(self.pages)
    }
}

/// The blocks that are never reserved, so that changes and checkpoints have
/// some to work with whatever the objects reserve: a 32nd of the volume,
/// and at least 512.
pub const fn slop(blocks: u64) -> u64 {
    let part = blocks.saturating_sub(DATA_START) / 32;
    if part > MIN_SLOP { part } else { MIN_SLOP }
}

/// The blocks that objects can reserve.
const fn room(blocks: u64) -> u64 {
    blocks
        .saturating_sub(DATA_START)
        .saturating_sub(slop(blocks))
}
