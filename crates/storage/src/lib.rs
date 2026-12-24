// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of the storage server (ADR 0077): everything of it that needs
//! no address space of its own.
//!
//! - [`calls`]: the calls that the server makes, none of which has its
//!   client's deadline, and its session with the disk's driver.
//! - [`disk`]: the disk, as `aspis-store` and `aspis-gpt` want it, over that
//!   session.
//! - [`start`]: the partition, the volume on it with its key, and the
//!   persisted seed. [`volume`] is the one place that formats and mounts.
//! - [`handed`]: the page that the boot stub hands over, which has that key,
//!   and the disk's next lock.
//! - [`prefixes`]: where the numbers of the blocks come from while the store
//!   runs, and what a restored computer changes.
//! - [`entropy`]: the client of the entropy service, which all random numbers
//!   come from.
//! - [`clock`]: what is due when.
//! - [`ear`]: how the memory server is heard while the server works.
//! - [`open`]: the table of open objects.
//! - [`pager`]: their pages: requests, write-back and eviction.
//! - [`serve`]: what clients can do with objects, and the server's loop.
//! - [`genesis`]: the genesis slot, for the key service.
//! - [`wire`]: the interfaces that clients, the kernel and the memory server
//!   call.
//!
//! The crate is `no_std`, allocates nothing and has no `unsafe` code. The
//! program gives it what only a program has, through traits: a mapping of
//! the driver's buffer, the time, the page with the volume's key, the
//! kernel's calls on memory objects, a window onto their pages.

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

pub mod calls;
pub mod clock;
pub mod disk;
pub mod ear;
pub mod entropy;
pub mod genesis;
pub mod handed;
pub mod open;
pub mod pager;
pub mod prefixes;
pub mod serve;
pub mod start;
#[cfg(feature = "test-start")]
pub mod test_start;
#[cfg(feature = "testing")]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used
)]
pub mod testing;
pub mod volume;
pub mod wire;
