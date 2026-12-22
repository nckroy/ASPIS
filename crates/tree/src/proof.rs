// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Proofs (ADR 0084, rule 8): what the tree with a given root says about
//! one path. The verifier has the root and the path, and the proof names
//! neither.

use alloc::vec::Vec;

use crate::{
    hash::{self, Hash},
    node::{Link, Node},
    octets::take,
    path::{Path, Prefix},
    read::follow,
    store::{ReadError, ReadNodes},
};

/// The octet that starts a proof. A new layout has a new one.
const FORMAT: u8 = 1;
/// A step: a bit number, and the sibling's hash.
const STEP_LEN: usize = 2 + Hash::LEN;
/// The most steps: one for each bit from 4 to 263.
pub const MAX_STEPS: usize = 260;
/// The length of the longest proof that can be right, one of a record at
/// the end of [`MAX_STEPS`] steps. A reader of messages can refuse a longer
/// one unread.
pub const MAX_LEN: usize = 1 + 2 + MAX_STEPS * STEP_LEN + 1 + Hash::LEN;

/// What a proof shows about its path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    /// The record with this hash is there.
    Present(Hash),
    /// The path is in a revoked branch.
    Revoked {
        /// The branch.
        prefix: Prefix,
        /// When it was revoked.
        epoch: u64,
    },
    /// Nothing is there.
    Absent,
}

/// Why a proof is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProofError {
    /// It ends too early.
    Truncated,
    /// Octets are left over.
    Trailing,
    /// An unknown format.
    Format,
    /// Too many steps, a bit number that isn't 4 to 263, or bit numbers
    /// that don't ascend.
    Steps,
    /// An unknown end, or the empty tree's end after a step.
    End,
    /// A marker that isn't 2 to 33 octets long, or a branch whose bit
    /// number isn't 4 to 263.
    Bits,
    /// A marker with epoch 0.
    Epoch,
    /// A tree number above 15.
    Path,
    /// A bit set after a prefix's end.
    Padding,
    /// Its end can't be where this path ends.
    Place,
    /// It leads to another root.
    Root,
}

/// Where a proof's path ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End {
    /// `00`: the tree is empty.
    Empty,
    /// `01`: the record at the path.
    Record(Hash),
    /// `02`: a marker that covers the path, by its length in octets.
    Revoked { length: u8, epoch: u64 },
    /// `03`: another leaf.
    Leaf { path: Path, record: Hash },
    /// `04`: a marker that doesn't cover the path, with its length.
    Marker {
        length: u8,
        prefix: Prefix,
        epoch: u64,
    },
    /// `05`: a branch that the path leaves above the branch's bit.
    Branch {
        prefix: Prefix,
        left: Hash,
        right: Hash,
    },
}

/// A proof whose form is right. Only [`Proof::check`] says whether it
/// proves anything.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Proof<'a> {
    /// The steps' octets, from the root down.
    steps: &'a [u8],
    end: End,
}

/// The proof of what a tree says about a path. Exactly one proof fits a
/// tree and a path.
pub fn prove<N: ReadNodes>(
    nodes: &mut N,
    top: Option<Link>,
    path: &Path,
) -> Result<Vec<u8>, ReadError<N::Error>> {
    let mut steps = Vec::new();
    let node = follow(nodes, top, path, |bit, sibling| {
        steps.extend_from_slice(&bit.to_be_bytes());
        steps.extend_from_slice(sibling.as_octets());
    })?;
    let end = match node {
        None => End::Empty,
        Some(Node::Leaf { path: at, record }) if at == *path => End::Record(record.hash),
        Some(Node::Leaf { path, record }) => End::Leaf {
            path,
            record: record.hash,
        },
        Some(Node::Marker { prefix, epoch }) => {
            // The node was checked when it was read, so the length fits.
            let length = (prefix.bits() / 8) as u8;
            if prefix.covers(path) {
                End::Revoked { length, epoch }
            } else {
                End::Marker {
                    length,
                    prefix,
                    epoch,
                }
            }
        }
        Some(Node::Branch {
            prefix,
            left,
            right,
        }) => End::Branch {
            prefix,
            left: left.hash,
            right: right.hash,
        },
    };
    let steps = &steps;
    Ok(Proof { steps, end }.encode())
}

impl<'a> Proof<'a> {
    /// Reads a proof. It checks the form alone, and takes nothing else than
    /// what [`Proof::encode`] writes.
    pub fn decode(octets: &'a [u8]) -> Result<Self, ProofError> {
        let rest = &mut &*octets;
        let [format] = next(rest)?;
        if format != FORMAT {
            return Err(ProofError::Format);
        }
        let count = usize::from(u16::from_be_bytes(next(rest)?));
        if count > MAX_STEPS {
            return Err(ProofError::Steps);
        }
        let (steps, tail) = rest
            .split_at_checked(count * STEP_LEN)
            .ok_or(ProofError::Truncated)?;
        *rest = tail;
        let mut above = 3;
        for (bit, _) in each(steps) {
            if bit <= above || bit >= Path::BITS {
                return Err(ProofError::Steps);
            }
            above = bit;
        }
        let end = End::decode(rest)?;
        if end == End::Empty && count != 0 {
            return Err(ProofError::End);
        }
        if !rest.is_empty() {
            return Err(ProofError::Trailing);
        }
        Ok(Self { steps, end })
    }

    /// The proof's octets.
    pub fn encode(&self) -> Vec<u8> {
        // At most 260 steps, so the count fits.
        let count = (self.steps.len() / STEP_LEN) as u16;
        let mut out = Vec::with_capacity(self.steps.len() + 128);
        out.push(FORMAT);
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(self.steps);
        self.end.encode(&mut out);
        out
    }

    /// What the tree with root `root` says about `path`, if this is its
    /// proof. The caller has `root` from a signed root that it has verified,
    /// and has worked out `path` itself.
    pub fn check(&self, root: &Hash, path: &Path) -> Result<Answer, ProofError> {
        // The bits that the path and everything below the last step share:
        // all up to that step's own.
        let below = each(self.steps).next_back().map_or(0, |(bit, _)| bit + 1);
        let (mut hash, answer) = self.end.resolve(path, below)?;
        for (bit, sibling) in each(self.steps).rev() {
            // The prefix comes from the verifier's own path, so a proof for
            // another path leads to another root.
            let prefix = Prefix::new(path, bit).ok_or(ProofError::Steps)?;
            hash = if path.bit(bit) {
                hash::branch(&prefix, &sibling, &hash)
            } else {
                hash::branch(&prefix, &hash, &sibling)
            };
        }
        if hash == *root {
            Ok(answer)
        } else {
            Err(ProofError::Root)
        }
    }
}

impl End {
    fn decode(rest: &mut &[u8]) -> Result<Self, ProofError> {
        let [kind] = next(rest)?;
        Ok(match kind {
            0 => Self::Empty,
            1 => Self::Record(digest(rest)?),
            2 => {
                let length = length(rest)?;
                let epoch = epoch(rest)?;
                Self::Revoked { length, epoch }
            }
            3 => {
                let path = path(rest)?;
                let record = digest(rest)?;
                Self::Leaf { path, record }
            }
            4 => {
                let length = length(rest)?;
                let path = path(rest)?;
                let epoch = epoch(rest)?;
                Self::Marker {
                    length,
                    prefix: prefix(&path, 8 * u16::from(length))?,
                    epoch,
                }
            }
            5 => {
                let bits = u16::from_be_bytes(next(rest)?);
                if !(4..Path::BITS).contains(&bits) {
                    return Err(ProofError::Bits);
                }
                let path = path(rest)?;
                let left = digest(rest)?;
                let right = digest(rest)?;
                Self::Branch {
                    prefix: prefix(&path, bits)?,
                    left,
                    right,
                }
            }
            _ => return Err(ProofError::End),
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let mut put = |parts: &[&[u8]]| parts.iter().for_each(|p| out.extend_from_slice(p));
        match self {
            Self::Empty => put(&[&[0]]),
            Self::Record(record) => put(&[&[1], record.as_octets()]),
            Self::Revoked { length, epoch } => put(&[&[2, *length], &epoch.to_be_bytes()]),
            Self::Leaf { path, record } => put(&[&[3], path.as_octets(), record.as_octets()]),
            Self::Marker {
                length,
                prefix,
                epoch,
            } => put(&[&[4, *length], prefix.as_octets(), &epoch.to_be_bytes()]),
            Self::Branch {
                prefix,
                left,
                right,
            } => put(&[
                &[5],
                &prefix.bits().to_be_bytes(),
                prefix.as_octets(),
                left.as_octets(),
                right.as_octets(),
            ]),
        }
    }

    /// The end's hash, and what it shows about `path`, if it can be where
    /// the path ends. Whatever is there shares the path's first `below`
    /// bits, because the steps lead there.
    fn resolve(&self, path: &Path, below: u16) -> Result<(Hash, Answer), ProofError> {
        // Something else is there: it shares the bits that lead there, and
        // leaves the path before its own place ends.
        let beside = |place: &Prefix| {
            if place.covers(path) || place.first().common(path) < below {
                Err(ProofError::Place)
            } else {
                Ok(Answer::Absent)
            }
        };
        Ok(match *self {
            Self::Empty => (hash::empty(), Answer::Absent),
            Self::Record(record) => (hash::leaf(path, &record), Answer::Present(record)),
            Self::Revoked { length, epoch } => {
                let prefix = Prefix::new(path, 8 * u16::from(length)).ok_or(ProofError::Bits)?;
                if prefix.bits() < below {
                    return Err(ProofError::Place);
                }
                (
                    hash::marker(&prefix, length, epoch),
                    Answer::Revoked { prefix, epoch },
                )
            }
            Self::Leaf { path: at, record } => {
                let answer = beside(&Prefix::whole(&at))?;
                (hash::leaf(&at, &record), answer)
            }
            Self::Marker {
                length,
                prefix,
                epoch,
            } => {
                let answer = beside(&prefix)?;
                (hash::marker(&prefix, length, epoch), answer)
            }
            Self::Branch {
                prefix,
                left,
                right,
            } => {
                let answer = beside(&prefix)?;
                (hash::branch(&prefix, &left, &right), answer)
            }
        })
    }
}

/// Each step's bit number and sibling.
fn each(steps: &[u8]) -> impl DoubleEndedIterator<Item = (u16, Hash)> + '_ {
    let (steps, _) = steps.as_chunks::<STEP_LEN>();
    steps.iter().filter_map(|step| {
        let rest = &mut step.as_slice();
        let bit = u16::from_be_bytes(take(rest)?);
        Some((bit, Hash::from_octets(take(rest)?)))
    })
}

fn next<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], ProofError> {
    take(rest).ok_or(ProofError::Truncated)
}

fn digest(rest: &mut &[u8]) -> Result<Hash, ProofError> {
    next(rest).map(Hash::from_octets)
}

fn path(rest: &mut &[u8]) -> Result<Path, ProofError> {
    Path::from_octets(next(rest)?).ok_or(ProofError::Path)
}

/// A marker's length in octets.
fn length(rest: &mut &[u8]) -> Result<u8, ProofError> {
    let [length] = next(rest)?;
    if (2..=33).contains(&length) {
        Ok(length)
    } else {
        Err(ProofError::Bits)
    }
}

fn epoch(rest: &mut &[u8]) -> Result<u64, ProofError> {
    match u64::from_be_bytes(next(rest)?) {
        0 => Err(ProofError::Epoch),
        epoch => Ok(epoch),
    }
}

/// The first `bits` bits of `path`, which has no bit set after them.
fn prefix(path: &Path, bits: u16) -> Result<Prefix, ProofError> {
    Prefix::from_octets(bits, path.octets()).ok_or(ProofError::Padding)
}
