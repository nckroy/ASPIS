// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The on-disk format (ADR 0077, rules 2, 4, 5 and 10).
//!
//! A volume is a device's blocks 0 to N, each of 4,096 octets. Every
//! integer is big-endian, and every octet with no meaning is zero.
//!
//! | Blocks | What |
//! |---|---|
//! | 0–3 | root slot 0: the root records of even generations ([`root`]) |
//! | 64–67 | root slot 1: the root records of odd generations |
//! | the rest of 0–127 | reserved, zero |
//! | 128–N | tree nodes ([`node`]), objects' pages and log blocks ([`log`]) |
//!
//! - [`key`]: what a record is of: object, attribute and offset.
//! - [`mod@pointer`]: a block's address and birth, and what it was sealed with.
//! - [`record`]: the values the tree's leaves and the log hold.
//!
//! **What a decoder accepts.** Each takes whole blocks, reads every octet
//! and refuses what it doesn't know, except an unknown minor version and
//! unknown compatible features, which it keeps. So an accepted block
//! encodes again to the same octets (ADR 0068, rule 5). A feature that
//! gives a meaning to an octet that is zero today needs an incompatible or
//! a read-only-compatible bit.
//!
//! **Everything is encrypted** but the open octets of a root record, which
//! say what the volume is ([`seal`](mod@crate::seal) says how). No block
//! shows what kind it is, or what volume it is of. A block is opened first,
//! and then every octet of it is checked all the same: a tag says that
//! somebody with the key wrote the block for this place. It doesn't say
//! that he was honest, so the decoders trust nothing because a tag was
//! right.

pub mod key;
pub mod log;
pub mod node;
pub(crate) mod octets;
pub mod pointer;
pub mod record;
pub mod root;

use core::fmt;

use aspis_object_id::Uuid;

/// The first block that isn't reserved.
pub const DATA_START: u64 = 128;
/// The fewest blocks a volume has: 8 MiB.
pub const MIN_BLOCKS: u64 = 2048;
/// The most blocks a volume has: 4 PiB.
pub const MAX_BLOCKS: u64 = 1 << 40;

/// What every block of one volume is checked against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Volume {
    /// The volume's UUID.
    pub uuid: Uuid,
    /// How many blocks it has.
    pub blocks: u64,
}

/// Why a block, or a part of one, was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Refusal {
    /// The input isn't as long as the block or the value it should be.
    Length,
    /// The block isn't a root record.
    Magic,
    /// Another major version, block size or algorithm, a second lock, or a
    /// feature that this code doesn't know.
    Unsupported,
    /// The tag, or a root record's checksum, doesn't match. So this isn't the
    /// block that belongs here, or it was changed.
    Checksum,
    /// An octet that must be zero isn't.
    Reserved,
    /// The block isn't the one that belongs at its address or in its slot.
    Address,
    /// The block's generation isn't the one its pointer or its place gives,
    /// or something in it is younger than it is.
    Generation,
    /// The owner isn't the object tree.
    Owner,
    /// An unknown kind of node, record or log item, or a kind that doesn't
    /// belong where it is.
    Kind,
    /// A node's level doesn't fit its kind, or its parent's level.
    Level,
    /// The entries don't fit the count and the octets the header gives.
    Count,
    /// Keys, IDs or items out of order.
    Order,
    /// A key that names no record: a bad object ID, a reserved attribute,
    /// or a bad offset.
    Key,
    /// A value that isn't one of its kind: its length, its size, its floor
    /// or its number of octets.
    Value,
    /// Unknown flags, or flags that don't belong where they are.
    Flags,
    /// A pointer or an address outside the volume's data blocks.
    Pointer,
    /// A node emptier than a node other than the root may be.
    Fill,
    /// A key outside the range that the parent gives the node.
    Range,
    /// A volume size this format doesn't have.
    Size,
    /// The root record's log position contradicts itself.
    Log,
    /// The counter table names an authority twice, or one that can't be.
    Counter,
    /// The blocks of the log don't make up a transaction.
    Transaction,
}

impl Refusal {
    /// Every refusal, in declaration order.
    pub const ALL: [Self; 22] = [
        Self::Length,
        Self::Magic,
        Self::Unsupported,
        Self::Checksum,
        Self::Reserved,
        Self::Address,
        Self::Generation,
        Self::Owner,
        Self::Kind,
        Self::Level,
        Self::Count,
        Self::Order,
        Self::Key,
        Self::Value,
        Self::Flags,
        Self::Pointer,
        Self::Fill,
        Self::Range,
        Self::Size,
        Self::Log,
        Self::Counter,
        Self::Transaction,
    ];

    /// The refusal's name, for logs, tests and the fuzz gate's kinds.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Length => "length",
            Self::Magic => "magic",
            Self::Unsupported => "unsupported",
            Self::Checksum => "checksum",
            Self::Reserved => "reserved",
            Self::Address => "address",
            Self::Generation => "generation",
            Self::Owner => "owner",
            Self::Kind => "kind",
            Self::Level => "level",
            Self::Count => "count",
            Self::Order => "order",
            Self::Key => "key",
            Self::Value => "value",
            Self::Flags => "flags",
            Self::Pointer => "pointer",
            Self::Fill => "fill",
            Self::Range => "range",
            Self::Size => "size",
            Self::Log => "log",
            Self::Counter => "counter",
            Self::Transaction => "transaction",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why a block couldn't be changed. The block is as it was.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EditError {
    /// The block has too little room left.
    NoRoom,
    /// The change would make a block that a decoder refuses, or names an
    /// entry that isn't there. A bug in the caller.
    Misuse,
}

/// Whether `address` can be a data block's on some volume.
const fn is_data_address(address: u64) -> bool {
    address >= DATA_START && address < MAX_BLOCKS
}
