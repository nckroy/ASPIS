// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sequence blocks (ADR 0001, rule 4; ADR 0070, rule 7).
//!
//! An authority's counter never issues a number twice and never wraps.
//! Its holder reserves a block of numbers, records the block's last
//! number durably, and only then issues numbers from it. After a crash it
//! resumes after the recorded number, so numbers reserved but not
//! recorded, or recorded but not issued, become gaps. Gaps are allowed;
//! reuse never is.
//!
//! The types make that order the only one possible:
//!
//! 1. [`Counter::reserve`] gives a [`Pending`] block. The counter moves
//!    past it at once, so two reservations never overlap, even with no
//!    record between them.
//! 2. The caller records the block's last number durably, as
//!    [`Pending::mark`]. This crate stores nothing; the counter's holder
//!    has the storage (C22). The record is a high-water mark that only
//!    ever rises. With several blocks pending, their records can land in
//!    any order, and an earlier block's last number written over a later
//!    one's would let a resumed counter reissue the later block's
//!    numbers. So the holder writes the mark, the larger of what it holds
//!    and this block's last. The types can't see the storage, so this
//!    step is the holder's to keep.
//! 3. [`Pending::recorded`] turns it into a [`Block`], which issues the
//!    numbers. A `Pending` has no way to issue one:
//!
//! ```compile_fail,E0599
//! let mut counter = aspis_object_id::Counter::new();
//! let pending = counter.reserve(16).unwrap();
//! pending.issue(); // A pending block issues nothing until it is recorded.
//! ```
//!
//! Stable rustdoc doesn't check the error code, so the same steps,
//! with the record, must compile. Then the missing `issue` is the only
//! reason the block above fails:
//!
//! ```
//! let mut counter = aspis_object_id::Counter::new();
//! let pending = counter.reserve(16).unwrap();
//! let mut block = pending.recorded();
//! assert!(block.issue().is_some());
//! ```
//!
//! Neither `Pending` nor `Block` is `Clone` or `Copy`, so a block can be
//! moved, or handed to another holder (ADR 0027, rule 5), but never
//! duplicated. A dropped `Pending` or a half-used `Block` is a gap.
//!
//! Numbers start at 2^16 ([`ObjectId::FIRST_MINTED`]): the ones below are
//! well-known ([`crate::well_known`]) under the reserved authority and a
//! node's, and never used under any other.

use core::fmt;

use crate::ObjectId;

/// Why a counter can't reserve a block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SequenceError {
    /// A block of no numbers was asked for.
    ZeroSize,
    /// The counter has issued 2^64 − 1, and never wraps. A node then takes
    /// a new genesis key, and so a new authority; a derived authority
    /// mints no more IDs (ADR 0070, rule 7).
    Exhausted,
}

impl fmt::Display for SequenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ZeroSize => "a block of no numbers",
            Self::Exhausted => "the counter is exhausted",
        })
    }
}

/// An authority's counter: the high-water mark of the numbers reserved.
#[derive(Debug, PartialEq, Eq)]
pub struct Counter {
    /// The last number reserved, if any.
    reserved_last: Option<u64>,
}

impl Counter {
    /// The counter of a new authority, which has reserved nothing.
    pub const fn new() -> Self {
        Self {
            reserved_last: None,
        }
    }

    /// The counter after a restart: `recorded_last` is the holder's
    /// durable high-water mark, the highest last number of any block it
    /// recorded ([`Pending::mark`]), read back from its storage, or `None`
    /// if it never recorded a block. The next block starts after it. A
    /// value lower than a block already issued from would reissue numbers.
    pub const fn resume(recorded_last: Option<u64>) -> Self {
        Self {
            reserved_last: recorded_last,
        }
    }

    /// The last number reserved so far, if any.
    pub const fn reserved_last(&self) -> Option<u64> {
        self.reserved_last
    }

    /// Reserves the next `size` numbers, or as many as are left before
    /// 2^64 − 1. The counter moves past them now; the caller records
    /// [`Pending::mark`] durably and then calls [`Pending::recorded`].
    pub fn reserve(&mut self, size: u64) -> Result<Pending, SequenceError> {
        if size == 0 {
            return Err(SequenceError::ZeroSize);
        }
        let first = match self.reserved_last {
            None => ObjectId::FIRST_MINTED,
            Some(last) => last
                .checked_add(1)
                .ok_or(SequenceError::Exhausted)?
                .max(ObjectId::FIRST_MINTED),
        };
        // The block never wraps: it ends at 2^64 − 1 at most.
        let last = first.saturating_add(size - 1);
        self.reserved_last = Some(last);
        Ok(Pending { first, last })
    }
}

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}

/// A reserved block whose last number isn't recorded yet. It issues
/// nothing until [`Pending::recorded`].
#[must_use = "record the block's last number, then call recorded(); a dropped block is a gap"]
#[derive(Debug, PartialEq, Eq)]
pub struct Pending {
    first: u64,
    last: u64,
}

impl Pending {
    /// The block's first number.
    pub const fn first(&self) -> u64 {
        self.first
    }

    /// The block's last number. The caller records it durably, as part
    /// of [`Pending::mark`], before it calls [`Pending::recorded`].
    pub const fn last(&self) -> u64 {
        self.last
    }

    /// The high-water mark to record for this block, given the one the
    /// holder's storage holds now: the larger of the two. The record never
    /// goes down, so blocks recorded out of order can't lower it, and
    /// [`Counter::resume`] never restarts below a block already recorded
    /// (ADR 0001, rule 4; ADR 0070, rule 7).
    pub const fn mark(&self, stored: Option<u64>) -> u64 {
        match stored {
            Some(s) if s > self.last => s,
            _ => self.last,
        }
    }

    /// The block, now that [`Pending::mark`] is recorded durably. Call it
    /// only after that write has completed.
    pub const fn recorded(self) -> Block {
        Block {
            next: Some(self.first),
            last: self.last,
        }
    }
}

/// A recorded block: it issues its numbers in order, each once.
#[derive(Debug, PartialEq, Eq)]
pub struct Block {
    /// The next number to issue, or `None` once all are issued.
    next: Option<u64>,
    last: u64,
}

impl Block {
    /// The next number, or `None` once the block is used up.
    pub fn issue(&mut self) -> Option<u64> {
        let n = self.next?;
        self.next = if n < self.last { Some(n + 1) } else { None };
        Some(n)
    }

    /// How many numbers are left.
    pub const fn remaining(&self) -> u64 {
        match self.next {
            // next ≥ 2^16, so this never overflows.
            Some(n) => self.last - n + 1,
            None => 0,
        }
    }

    /// The next number to issue and the block's last, or `None` once it
    /// is used up.
    pub const fn bounds(&self) -> Option<(u64, u64)> {
        match self.next {
            Some(n) => Some((n, self.last)),
            None => None,
        }
    }
}
