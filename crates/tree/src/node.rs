// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tree's nodes: their hashes (ADR 0084, rule 3) and the 128 octets
//! that a node is stored in.
//!
//! The stored form isn't part of the format. No hash covers it, and the
//! store that C30 builds may use another. Its integers are big-endian:
//!
//! | Offset | Length | Branch | Leaf | Marker |
//! |---|---|---|---|---|
//! | 0 | 1 | kind, 1 | 2 | 3 |
//! | 1 | 1 | version, 1 | the same | the same |
//! | 2 | 2 | bit number | — | the prefix's length in bits |
//! | 4 | 4 | — | the record's length | — |
//! | 8 | 33 | prefix | path | prefix |
//! | 41 | 7 | — | — | — |
//! | 48 | 32 | left hash | record hash | — |
//! | 80 | 32 | right hash | — | — |
//! | 112 | 8 | left address | the record's address | epoch |
//! | 120 | 8 | right address | — | — |
//!
//! Octets marked — are 0. [`Node::decode`] refuses anything else, so a
//! node has one stored form.

use crate::{
    RECORD_MAX,
    hash::{self, Hash},
    octets::{join, take, zeros},
    path::{Path, Prefix},
};

/// Where a store keeps a node or a record. Only the store knows what the
/// number means, and no hash covers it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Addr(pub u64);

/// A node's hash, and where it is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Link {
    /// The node's hash.
    pub hash: Hash,
    /// Where the store keeps it.
    pub at: Addr,
}

/// A record's hash, and where its octets are. A leaf's hash covers only
/// `hash`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecordRef {
    /// The hash of its stored octets ([`hash::record`]).
    pub hash: Hash,
    /// Its length in octets, at most [`RECORD_MAX`].
    pub len: u32,
    /// Where the store keeps it.
    pub at: Addr,
}

/// A node of the tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Node {
    /// Where two parts with contents meet.
    Branch {
        /// What its contents share. Its length, 4 to 263, is the number of
        /// the first bit at which they differ.
        prefix: Prefix,
        /// The part in which that bit is 0.
        left: Link,
        /// The part in which it is 1.
        right: Link,
    },
    /// A record at a path.
    Leaf {
        /// Where the record is in the tree.
        path: Path,
        /// The record.
        record: RecordRef,
    },
    /// A revoked branch.
    Marker {
        /// The branch: 2 to 33 whole octets.
        prefix: Prefix,
        /// When it was revoked, never 0.
        epoch: u64,
    },
}

/// Why octets aren't a stored node, or why a node can't be in a tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeError {
    /// An unknown kind.
    Kind,
    /// An unknown version of the stored form.
    Version,
    /// A branch's bit number that isn't 4 to 263, or a marker's prefix
    /// that isn't 2 to 33 whole octets.
    Bits,
    /// A tree number above 15, or a bit set after a prefix's end.
    Path,
    /// A record longer than [`RECORD_MAX`].
    Length,
    /// A marker with epoch 0.
    Epoch,
    /// An unused octet that isn't 0.
    Unused,
}

const BRANCH: u8 = 1;
const LEAF: u8 = 2;
const MARKER: u8 = 3;
const VERSION: u8 = 1;

impl Node {
    /// The stored form's length in octets.
    pub const STORED_LEN: usize = 128;

    /// Its place in the tree: a branch's or a marker's prefix, or a leaf's
    /// whole path.
    pub const fn place(&self) -> Prefix {
        match self {
            Self::Branch { prefix, .. } | Self::Marker { prefix, .. } => *prefix,
            Self::Leaf { path, .. } => Prefix::whole(path),
        }
    }

    /// Whether the node could be in a tree, whatever is around it.
    pub fn check(&self) -> Result<(), NodeError> {
        match self {
            Self::Branch { prefix, .. } if !(4..Path::BITS).contains(&prefix.bits()) => {
                Err(NodeError::Bits)
            }
            Self::Leaf { record, .. } if record.len > RECORD_MAX as u32 => Err(NodeError::Length),
            Self::Marker { prefix, .. } if marker_length(prefix).is_none() => Err(NodeError::Bits),
            Self::Marker { epoch: 0, .. } => Err(NodeError::Epoch),
            _ => Ok(()),
        }
    }

    /// The node's hash (rule 3), or why it can't be in a tree.
    pub fn hash(&self) -> Result<Hash, NodeError> {
        self.check()?;
        Ok(match self {
            Self::Branch {
                prefix,
                left,
                right,
            } => hash::branch(prefix, &left.hash, &right.hash),
            Self::Leaf { path, record } => hash::leaf(path, &record.hash),
            Self::Marker { prefix, epoch } => {
                let length = marker_length(prefix).ok_or(NodeError::Bits)?;
                hash::marker(prefix, length, *epoch)
            }
        })
    }

    /// The stored form, or why the node can't be in a tree.
    pub fn encode(&self) -> Result<[u8; Self::STORED_LEN], NodeError> {
        self.check()?;
        Ok(match self {
            Self::Branch {
                prefix,
                left,
                right,
            } => join(&[
                &[BRANCH, VERSION],
                &prefix.bits().to_be_bytes(),
                &[0; 4],
                prefix.as_octets(),
                &[0; 7],
                left.hash.as_octets(),
                right.hash.as_octets(),
                &left.at.0.to_be_bytes(),
                &right.at.0.to_be_bytes(),
            ]),
            Self::Leaf { path, record } => join(&[
                &[LEAF, VERSION],
                &[0; 2],
                &record.len.to_be_bytes(),
                path.as_octets(),
                &[0; 7],
                record.hash.as_octets(),
                &[0; 32],
                &record.at.0.to_be_bytes(),
            ]),
            Self::Marker { prefix, epoch } => join(&[
                &[MARKER, VERSION],
                &prefix.bits().to_be_bytes(),
                &[0; 4],
                prefix.as_octets(),
                &[0; 7],
                &[0; 64],
                &epoch.to_be_bytes(),
            ]),
        })
    }

    /// The node in its stored form. It says nothing about the node's place
    /// or hash, which a reader compares with the link it followed.
    pub fn decode(stored: &[u8; Self::STORED_LEN]) -> Result<Self, NodeError> {
        // The fields' lengths add up to the array's, so none is missing.
        Self::fields(&mut stored.as_slice()).ok_or(NodeError::Unused)?
    }

    fn fields(rest: &mut &[u8]) -> Option<Result<Self, NodeError>> {
        let [kind, version] = take(rest)?;
        let bits = u16::from_be_bytes(take(rest)?);
        let len = u32::from_be_bytes(take(rest)?);
        let place: [u8; Path::LEN] = take(rest)?;
        let gap: [u8; 7] = take(rest)?;
        let first: [u8; Hash::LEN] = take(rest)?;
        let second: [u8; Hash::LEN] = take(rest)?;
        let a = u64::from_be_bytes(take(rest)?);
        let b = u64::from_be_bytes(take(rest)?);
        let used = |unused: bool| {
            if unused {
                Ok(())
            } else {
                Err(NodeError::Unused)
            }
        };
        let read = || {
            if !(BRANCH..=MARKER).contains(&kind) {
                return Err(NodeError::Kind);
            }
            if version != VERSION {
                return Err(NodeError::Version);
            }
            used(zeros(&gap))?;
            let node = match kind {
                BRANCH => {
                    used(len == 0)?;
                    Self::Branch {
                        prefix: prefix(bits, place)?,
                        left: Link {
                            hash: Hash::from_octets(first),
                            at: Addr(a),
                        },
                        right: Link {
                            hash: Hash::from_octets(second),
                            at: Addr(b),
                        },
                    }
                }
                LEAF => {
                    used(bits == 0 && zeros(&second) && b == 0)?;
                    Self::Leaf {
                        path: Path::from_octets(place).ok_or(NodeError::Path)?,
                        record: RecordRef {
                            hash: Hash::from_octets(first),
                            len,
                            at: Addr(a),
                        },
                    }
                }
                _ => {
                    used(len == 0 && zeros(&first) && zeros(&second) && b == 0)?;
                    Self::Marker {
                        prefix: prefix(bits, place)?,
                        epoch: a,
                    }
                }
            };
            node.check()?;
            Ok(node)
        };
        Some(read())
    }
}

/// A stored prefix, whose length can be out of range as well as its octets.
fn prefix(bits: u16, octets: [u8; Path::LEN]) -> Result<Prefix, NodeError> {
    if bits > Path::BITS {
        return Err(NodeError::Bits);
    }
    Prefix::from_octets(bits, octets).ok_or(NodeError::Path)
}

/// A marker's length in octets, or `None` if the prefix can't be a
/// marker's (rule 2).
pub(crate) fn marker_length(prefix: &Prefix) -> Option<u8> {
    let octets = u8::try_from(prefix.bits() / 8).ok()?;
    (prefix.bits().is_multiple_of(8) && octets >= 2).then_some(octets)
}
