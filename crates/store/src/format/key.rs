// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Keys: what a record of the tree is of (ADR 0077, rule 2).
//!
//! | Octets | Field |
//! |---|---|
//! | 0–31 | the object's ID |
//! | 32–35 | the attribute, u32 |
//! | 36–43 | the offset, u64 |
//!
//! Keys compare bytewise, which is by object, then attribute, then offset.
//!
//! | Attribute | What the record is | Offset |
//! |---|---|---|
//! | 0 | the object's header | 0 |
//! | 1 | a page of its octets | the page's, a multiple of 4,096 below 2^48 |
//! | 2 to 0xff | nothing: reserved, and refused | |
//! | 0x100 to 0x7fff_ffff | an attribute of the object's manager | 0 |
//!
//! Bit 31 ([`WORKING`]) marks the version that nobody has committed, or
//! that is being made the committed one, of the same thing. So an object's
//! working records are one run of keys, right after its committed ones.

use aspis_object_id::{ObjectId, Uuid};

use super::{
    Refusal,
    octets::{array, u32_at, u64_at},
};
use crate::BLOCK_SIZE;

/// The bit of the attribute that marks a working record.
pub const WORKING: u32 = 1 << 31;
/// The attribute of an object's header.
pub const HEADER: u32 = 0;
/// The attribute of an object's octets.
pub const PAGES: u32 = 1;
/// The first attribute an object's manager may name.
pub const FIRST_ATTRIBUTE: u32 = 0x100;
/// The last attribute an object's manager may name.
pub const LAST_ATTRIBUTE: u32 = WORKING - 1;
/// The largest object, in octets.
pub const MAX_SIZE: u64 = 1 << 48;
/// The most pages an object has.
pub const MAX_PAGES: u64 = MAX_SIZE / BLOCK_SIZE as u64;

/// What a key names, apart from its object and [`WORKING`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    /// The object's header.
    Header,
    /// The object's page of this number.
    Page(u64),
    /// This attribute of the object.
    Attribute(u32),
}

/// A record's key. Its derived order is the order of its octets.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Key {
    /// The object.
    pub object: ObjectId,
    /// The attribute, with [`WORKING`] or without.
    pub attribute: u32,
    /// The offset.
    pub offset: u64,
}

impl Key {
    /// A key's length in octets.
    pub const LEN: usize = 44;
    /// The least key, which names no record: the lower bound of the tree's
    /// left edge.
    pub const MIN: Self = Self {
        object: ObjectId::from_octets([0; ObjectId::LEN]),
        attribute: 0,
        offset: 0,
    };

    /// The key of `part` of `object`, committed or working. A page number
    /// past [`MAX_PAGES`] gives a key that [`part`](Self::part) refuses.
    pub const fn new(object: ObjectId, part: Part, working: bool) -> Self {
        let (attribute, offset) = match part {
            Part::Header => (HEADER, 0),
            Part::Page(n) => (PAGES, n.saturating_mul(BLOCK_SIZE as u64)),
            Part::Attribute(a) => (a, 0),
        };
        Self {
            object,
            attribute: if working {
                attribute | WORKING
            } else {
                attribute
            },
            offset,
        }
    }

    /// Whether this is a working record's.
    pub const fn is_working(&self) -> bool {
        self.attribute & WORKING != 0
    }

    /// The key of the working version of what this names, or of the
    /// committed one.
    pub const fn with_working(mut self, working: bool) -> Self {
        self.attribute = if working {
            self.attribute | WORKING
        } else {
            self.attribute & !WORKING
        };
        self
    }

    /// What the key names, or why it names nothing.
    pub fn part(&self) -> Result<Part, Refusal> {
        if !is_object(&self.object) {
            return Err(Refusal::Key);
        }
        match (self.attribute & !WORKING, self.offset) {
            (HEADER, 0) => Ok(Part::Header),
            (PAGES, o) if o < MAX_SIZE && o % BLOCK_SIZE as u64 == 0 => {
                Ok(Part::Page(o / BLOCK_SIZE as u64))
            }
            (a @ FIRST_ATTRIBUTE..=LAST_ATTRIBUTE, 0) => Ok(Part::Attribute(a)),
            _ => Err(Refusal::Key),
        }
    }

    /// The key's octets.
    pub fn octets(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        super::octets::put(&mut out, 0, self.object.as_octets());
        super::octets::put(&mut out, 32, &self.attribute.to_be_bytes());
        super::octets::put(&mut out, 36, &self.offset.to_be_bytes());
        out
    }

    /// The key with these octets, whatever it names.
    pub fn from_octets(octets: &[u8; Self::LEN]) -> Self {
        Self {
            object: ObjectId::from_octets(array(octets, 0)),
            attribute: u32_at(octets, 32),
            offset: u64_at(octets, 36),
        }
    }
}

/// Whether the store keeps objects under this ID: one of format version 1
/// whose authority can be one.
pub fn is_object(id: &ObjectId) -> bool {
    id.version() == ObjectId::VERSION_1 && is_authority(&id.authority())
}

/// Whether this UUID can be an authority of stored objects or counters:
/// neither Nil, which is nobody's, nor Max, whose IDs are well known and
/// minted by no one (ADR 0070, rule 4).
pub fn is_authority(uuid: &Uuid) -> bool {
    *uuid != Uuid::NIL && *uuid != Uuid::MAX
}
