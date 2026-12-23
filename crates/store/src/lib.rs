// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ASPIS object store: its on-disk format and its logic (ADR 0077).
//!
//! A volume is a copy-on-write B+-tree of records, keyed by object ID,
//! attribute and offset, with two alternating root records and an intent
//! log (rules 2 and 3). Every block is encrypted by the volume's key, and
//! checked from its parent (rules 5 and 10). There is no unencrypted form.
//!
//! - [`format`](mod@format): the codecs of every block on the disk.
//! - [`device`]: the block device the store runs on, as a trait. The
//!   storage server implements it over its block driver's interface.
//! - [`mount`](mod@mount): probing, formatting and mounting a volume.
//! - [`Store`]: a mounted volume and its objects, and
//!   [`reserve`](mod@reserve): the space they reserve.
//! - [`engine`]: checkpoints, and the space they free. The log's use is in
//!   `intent`, and its replay in `recover`.
//! - [`tree`]: the tree's records: reading, changing and writing them.
//! - [`walk`]: a walk over a whole tree, and what mount checks on it.
//! - [`seal`]: how a block is encrypted, and [`numbers`]: the numbers that
//!   name each encryption, and where they come from.
//! - `witness`: what the store leaves for its next run, so that nobody can
//!   show that an older state of the volume.
//! - [`cache`], [`space`] and [`memory`]: the frames that hold tree nodes,
//!   the map of free blocks, and the memory they and the rest take, all of
//!   it the caller's.
//!
//! The crate is `no_std`, allocates nothing, has no `unsafe` code and
//! never panics on what it reads (ADR 0068, rules 1 and 2). It has one
//! caller: the one thread of the storage server that serves, which is both a
//! server and the pager of every object on the volume (ADR 0077, rule 1).

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

#[cfg(feature = "testing")]
extern crate std;

pub mod cache;
mod commit;
pub mod device;
pub mod engine;
pub mod error;
pub mod format;
mod intent;
pub mod memory;
pub mod mount;
mod object;
mod recover;
pub mod reserve;
pub mod seal;
pub mod space;
mod store;
mod system;
#[cfg(feature = "testing")]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used
)]
pub mod testing;
pub mod tree;
pub mod walk;
mod witness;

use core::fmt;

pub use device::{BlockDevice, IoError};
pub use error::Error;
pub use memory::{Memory, WITNESS_LEN, Work};
pub use object::Stat;
pub use seal::numbers::{self, Answer, Numbers, Source};
pub use store::{Info, MAX_PROMOTING, Store};
pub use system::MAX_SEQUENCE_BLOCK;
pub use witness::is_witness;

/// A block's length in octets, which is a page's.
pub const BLOCK_SIZE: usize = 4096;

/// The volume key's length in octets. The store always takes the key by
/// reference, and keeps no copy of it.
pub const KEY_LEN: usize = 32;

/// A lock's length in octets: the volume key, wrapped by a key that comes
/// from a passphrase. The store carries a lock and never reads it.
pub const LOCK_LEN: usize = 128;

/// One block, aligned as the frames that DMA and Supply move are.
///
/// It isn't `Copy` or `Clone`, so that no 4 KiB value lands on a stack
/// unseen. Its `Debug` prints none of its octets: a block may hold the
/// persisted seed or the genesis record (ADR 0077, rule 4).
#[repr(C, align(4096))]
pub struct Block(pub [u8; BLOCK_SIZE]);

impl Block {
    /// A block of zeros.
    pub const ZERO: Block = Block([0; BLOCK_SIZE]);

    /// Makes every octet zero.
    pub fn clear(&mut self) {
        self.0.fill(0);
    }

    /// Whether every octet is zero.
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&o| o == 0)
    }
}

impl fmt::Debug for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Block { .. }")
    }
}
