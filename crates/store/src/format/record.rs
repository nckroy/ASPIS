// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Records' values, which the tree's leaves and the log hold.
//!
//! | Kind | Of | Value |
//! |---|---|---|
//! | 1 | a header | an [`ObjectHeader`], 64 octets |
//! | 2 | a page | a [`Pointer`], 48 octets |
//! | 3 | an attribute | 0 to 512 octets, the manager's |
//! | 4 | an attribute | none: the working version is that it is gone |
//!
//! An object's header:
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | the object's size in octets, u64, at most 2^48 |
//! | 8–15 | the floor, u64: committed pages from this number on are gone; 2^64 − 1 for none |
//! | 16–23 | how often the object was committed, u64 |
//! | 24–27 | the number of the manager that made it, u32 |
//! | 28–31 | flags, u32: 1 [`COMMITTED`], 2 [`DELETED`] |
//! | 32–63 | zero |
//!
//! A committed header has no floor and no flags. A working header whose size
//! has fewer pages than the committed one's has a floor, which is at most
//! its own number of pages.

use crate::BLOCK_SIZE;

use super::{
    Refusal,
    key::{Key, MAX_PAGES, MAX_SIZE, Part},
    octets::{array, is_zero, put, u32_at, u64_at},
    pointer::Pointer,
};

/// The longest value of an attribute, in octets.
pub const MAX_ATTRIBUTE: usize = 512;
/// A working header's flag: this version is committed, and is being made
/// the committed one.
pub const COMMITTED: u32 = 1;
/// A working header's flag: this version of the object is that it is gone.
pub const DELETED: u32 = 2;
/// The floor of a header that has none.
pub const NO_FLOOR: u64 = u64::MAX;

const KIND_HEADER: u8 = 1;
const KIND_PAGE: u8 = 2;
const KIND_ATTRIBUTE: u8 = 3;
const KIND_TOMBSTONE: u8 = 4;

/// An object's header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ObjectHeader {
    /// The object's size in octets.
    pub size: u64,
    /// The first committed page that this version no longer has, or
    /// [`NO_FLOOR`].
    pub floor: u64,
    /// How often the object was committed.
    pub commits: u64,
    /// The number of the manager that made the object.
    pub manager: u32,
    /// [`COMMITTED`] and [`DELETED`].
    pub flags: u32,
}

impl ObjectHeader {
    /// A header's length in octets.
    pub const LEN: usize = 64;

    /// The header's octets.
    pub fn octets(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        put(&mut out, 0, &self.size.to_be_bytes());
        put(&mut out, 8, &self.floor.to_be_bytes());
        put(&mut out, 16, &self.commits.to_be_bytes());
        put(&mut out, 24, &self.manager.to_be_bytes());
        put(&mut out, 28, &self.flags.to_be_bytes());
        out
    }

    /// Reads a header. [`check`](Self::check) says whether it can be one.
    fn decode(octets: &[u8; Self::LEN]) -> Result<Self, Refusal> {
        if !is_zero(octets, 32, Self::LEN) {
            return Err(Refusal::Reserved);
        }
        Ok(Self {
            size: u64_at(octets, 0),
            floor: u64_at(octets, 8),
            commits: u64_at(octets, 16),
            manager: u32_at(octets, 24),
            flags: u32_at(octets, 28),
        })
    }

    /// Whether this version, once it is the committed one, has no page past
    /// its end, if the one before it has `committed` pages. If that has
    /// more than this, the floor has to take them.
    pub fn ends(&self, committed: u64) -> bool {
        let pages = self.size.div_ceil(BLOCK_SIZE as u64);
        committed <= pages || self.floor <= pages
    }

    /// Checks what a committed or a working header can be.
    pub fn check(&self, working: bool) -> Result<(), Refusal> {
        let flags = if working { COMMITTED | DELETED } else { 0 };
        if self.flags & !flags != 0 {
            return Err(Refusal::Flags);
        }
        let floor = self.floor == NO_FLOOR || (working && self.floor <= MAX_PAGES);
        if self.size > MAX_SIZE || !floor {
            return Err(Refusal::Value);
        }
        Ok(())
    }
}

/// A record's value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Value<'a> {
    /// An object's header.
    Header(ObjectHeader),
    /// Where a page is.
    Page(Pointer),
    /// An attribute's octets.
    Attribute(&'a [u8]),
    /// That the working version has no such attribute.
    Tombstone,
}

impl<'a> Value<'a> {
    /// The kind, as the disk has it.
    pub const fn kind(&self) -> u8 {
        match self {
            Self::Header(_) => KIND_HEADER,
            Self::Page(_) => KIND_PAGE,
            Self::Attribute(_) => KIND_ATTRIBUTE,
            Self::Tombstone => KIND_TOMBSTONE,
        }
    }

    /// The value's length in octets.
    pub const fn octets_len(&self) -> usize {
        match self {
            Self::Header(_) => ObjectHeader::LEN,
            Self::Page(_) => Pointer::LEN,
            Self::Attribute(o) => o.len(),
            Self::Tombstone => 0,
        }
    }

    /// Writes the value's octets at `at`.
    pub(super) fn write(&self, into: &mut [u8], at: usize) {
        match self {
            Self::Header(h) => put(into, at, &h.octets()),
            Self::Page(p) => put(into, at, &p.octets()),
            Self::Attribute(o) => put(into, at, o),
            Self::Tombstone => {}
        }
    }

    /// Reads the value of `key`'s record, in a block of `generation`.
    pub(super) fn decode(
        key: &Key,
        kind: u8,
        octets: &'a [u8],
        generation: u64,
    ) -> Result<Self, Refusal> {
        let value = match kind {
            KIND_HEADER => {
                let octets = octets.try_into().map_err(|_| Refusal::Value)?;
                Self::Header(ObjectHeader::decode(octets)?)
            }
            KIND_PAGE if octets.len() == Pointer::LEN => {
                Self::Page(Pointer::from_octets(&array(octets, 0)))
            }
            KIND_ATTRIBUTE => Self::Attribute(octets),
            KIND_TOMBSTONE if octets.is_empty() => Self::Tombstone,
            KIND_PAGE | KIND_TOMBSTONE => return Err(Refusal::Value),
            _ => return Err(Refusal::Kind),
        };
        value.check(key, generation)?;
        Ok(value)
    }

    /// Checks that a block of `generation` can hold this value under
    /// `key`.
    pub fn check(&self, key: &Key, generation: u64) -> Result<(), Refusal> {
        match (key.part()?, self) {
            (Part::Header, Self::Header(h)) => h.check(key.is_working()),
            (Part::Page(_), Self::Page(p)) => p.check(generation),
            (Part::Attribute(_), Self::Attribute(o)) if o.len() <= MAX_ATTRIBUTE => Ok(()),
            (Part::Attribute(_), Self::Attribute(_)) => Err(Refusal::Value),
            (Part::Attribute(_), Self::Tombstone) if key.is_working() => Ok(()),
            _ => Err(Refusal::Kind),
        }
    }
}
