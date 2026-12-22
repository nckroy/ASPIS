// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The GUID Partition Table (GPT; GUID is a globally unique identifier) of
//! ASPIS's disks (ADR 0077, rule 9; ADR 0035, rule 6; UEFI Specification
//! 2.11, chapter 5).
//!
//! - [`find`] reads a table and gives the one partition of a type. The
//!   storage server finds its partition so, and formats what it finds if it
//!   is empty. So the reader is strict: it refuses a table that is wrong
//!   anywhere, and a disk with two partitions of the type.
//! - [`write`](fn@write) makes a table. `cargo xtask` writes ASPIS's disk
//!   image with it.
//!
//! Both take 512-octet sectors, 128-octet entries, and at most 128 of them.
//! The crate is `no_std`, allocates nothing, has no `unsafe` code and never
//! panics on what it reads (ADR 0068, rules 1 and 2).
//!
//! **On the disk**, with N sectors: sector 0 holds the protective MBR
//! (Master Boot Record), 1 the header, and 2 to 33 the entries. The last
//! sector, N - 1, holds the backup header, and the 32 before it the backup
//! entries. The integers are little-endian.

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

mod layout;
mod read;
mod write;

pub use layout::{Guid, crc32};
pub use read::{Error, Found, Partition, ReadError, Scratch, SectorReader, find};
pub use write::{BACK_SECTORS, FRONT_SECTORS, NewPartition, WriteError, write};

/// A sector's length in octets.
pub const SECTOR_SIZE: usize = 512;

/// One sector.
pub type Sector = [u8; SECTOR_SIZE];

/// The most entries a table may have.
pub const MAX_ENTRIES: usize = 128;
