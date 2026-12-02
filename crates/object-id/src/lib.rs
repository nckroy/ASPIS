// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's object IDs (ADR 0001; ADR 0070).
//!
//! An object ID is 32 octets, compared bytewise ([`ObjectId`]):
//!
//! | Octets | Field | Meaning |
//! |---|---|---|
//! | 0–15 | authority | the minting authority's UUID ([`Uuid`]) |
//! | 16–23 | sequence | the authority's counter, big-endian |
//! | 24 | version | the ID format's version, 1 ([`ObjectId::VERSION_1`]) |
//! | 25–26 | class | what kind of object it is ([`Class`]) |
//! | 27–31 | random | 40 random bits, or 0 in a well-known ID ([`Random`]) |
//!
//! This crate is the only implementation of ADR 0070's rules (rule 11):
//!
//! - the text form, 72 characters of lowercase hex and hyphens ([`text`],
//!   rule 2);
//! - the class registry ([`class`], rule 3);
//! - the reserved authority and the well-known table ([`well_known`],
//!   rules 4 to 6);
//! - sequence blocks, which never issue a number twice ([`sequence`],
//!   rule 7);
//! - with the `authority` feature, the node UUID derived from the genesis
//!   key and the authorities that aren't nodes ([`authority`], rules 8
//!   and 9).
//!
//! It is `no_std`, allocates nothing, forbids `unsafe`, and never panics
//! on its input. It draws no randomness: the random field and the
//! genesis key come from the caller, who takes them from the entropy
//! service (ADR 0021, rule 1). It stores nothing: the caller records each
//! sequence block durably (rule 7).
//!
//! The design is in docs/decisions/0070-the-object-id-format.md.

#![no_std]
// The text parser takes untrusted input at a trust boundary, and is
// fuzzed (ADR 0068, rule 4): nothing here may index out of bounds or
// panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

#[cfg(feature = "authority")]
pub mod authority;
pub mod class;
pub mod random;
pub mod sequence;
pub mod text;
pub mod uuid;
pub mod well_known;

use core::fmt;

pub use class::Class;
pub use random::Random;
pub use sequence::{Block, Counter, Pending, SequenceError};
pub use text::{TextError, TextErrorKind};
pub use uuid::Uuid;

/// An object ID: 32 octets of authority, sequence, version, class and
/// random field (ADR 0001; ADR 0070, rule 1).
///
/// Its order is bytewise, which the derived `Ord` of the octet array is
/// (ADR 0001, rule 2), and the text form keeps it (ADR 0070, rule 2).
/// `Debug` and `Display` both print the text form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId([u8; ObjectId::LEN]);

impl ObjectId {
    /// The binary form's length in octets.
    pub const LEN: usize = 32;
    /// The text form's length in characters (ADR 0070, rule 2).
    pub const TEXT_LEN: usize = 72;
    /// The format version this record defines (ADR 0070, rule 1).
    pub const VERSION_1: u8 = 1;
    /// The first number a counter issues. The numbers below it are the
    /// well-known numbers (ADR 0001, rule 4; ADR 0070, rule 7).
    pub const FIRST_MINTED: u64 = 1 << 16;

    /// The ID with these 32 octets. Every 32 octets are an ID, whatever
    /// their version or class: decoders take what they are given.
    pub const fn from_octets(octets: [u8; Self::LEN]) -> Self {
        Self(octets)
    }

    /// The ID's 32 octets.
    pub const fn octets(&self) -> [u8; Self::LEN] {
        self.0
    }

    /// The ID's 32 octets, borrowed.
    pub const fn as_octets(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The ID made of these fields, unchecked. For decoders, tests and
    /// the well-known constructors; a server mints with [`Self::mint`].
    pub const fn from_parts(
        authority: Uuid,
        sequence: u64,
        version: u8,
        class: Class,
        random: Random,
    ) -> Self {
        let a = authority.octets();
        let s = sequence.to_be_bytes();
        let c = class.0.to_be_bytes();
        let r = random.octets();
        Self([
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13],
            a[14], a[15], s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], version, c[0], c[1],
            r[0], r[1], r[2], r[3], r[4],
        ])
    }

    /// Mints an ID: the next number of `block` under `authority`, format
    /// version 1, with `class` and the caller's 40 random bits (ADR 0070,
    /// rules 6 and 7).
    ///
    /// `random` must be fresh output of the entropy service (ADR 0021,
    /// rule 1). Gives `None`, and takes no number from the block, when
    /// the authority isn't an RFC 9562 version 8 UUID (every authority
    /// is one, by rules 8 and 9, and the reserved authority isn't, by
    /// rule 4), when the class isn't in the registry (rule 3), or when
    /// the class is `node` or `node_service`. Those classes are never
    /// minted from a block: the node object's ID is the well-known
    /// `0xf000` under its authority, and a node service's ID names a
    /// role and is always a reserved well-known ID (rules 3 and 5).
    /// Gives `None` too once the block is used up.
    pub fn mint(authority: Uuid, block: &mut Block, class: Class, random: Random) -> Option<Self> {
        if !authority.is_v8()
            || class.name().is_none()
            || class == Class::NODE
            || class == Class::NODE_SERVICE
        {
            return None;
        }
        let sequence = block.issue()?;
        Some(Self::from_parts(
            authority,
            sequence,
            Self::VERSION_1,
            class,
            random,
        ))
    }

    /// The minting authority: octets 0–15.
    pub const fn authority(&self) -> Uuid {
        let o = &self.0;
        Uuid::from_octets([
            o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7], o[8], o[9], o[10], o[11], o[12], o[13],
            o[14], o[15],
        ])
    }

    /// The sequence number: octets 16–23, big-endian.
    pub const fn sequence(&self) -> u64 {
        let o = &self.0;
        u64::from_be_bytes([o[16], o[17], o[18], o[19], o[20], o[21], o[22], o[23]])
    }

    /// The format version: octet 24.
    pub const fn version(&self) -> u8 {
        self.0[24]
    }

    /// The class: octets 25–26, big-endian.
    pub const fn class(&self) -> Class {
        Class(u16::from_be_bytes([self.0[25], self.0[26]]))
    }

    /// The random field: octets 27–31.
    pub const fn random(&self) -> Random {
        let o = &self.0;
        Random::from_octets([o[27], o[28], o[29], o[30], o[31]])
    }

    /// Whether the sequence number is a well-known number, below 2^16
    /// (ADR 0001, rule 4). Under the reserved authority and a node's,
    /// [`well_known`] says what each one names. Under any other
    /// authority none is ever used (ADR 0070, rule 7).
    pub const fn is_well_known(&self) -> bool {
        self.sequence() < Self::FIRST_MINTED
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.to_text();
        // The text is ASCII, so this never fails. `pad` honors width,
        // fill and alignment.
        f.pad(core::str::from_utf8(&text).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectId({self})")
    }
}
