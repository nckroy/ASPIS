// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's clock (C34a; ADR 0088), without its programs.
//!
//! - [`date`]: [`Date`], the one check of every date that comes from
//!   elsewhere.
//! - [`clock`]: [`Clock`](clock::Clock), what the time service knows: its
//!   states, the window that a hardware clock can't leave, and the floor
//!   that no date goes below.
//! - [`choice`]: what several sources of the time agree on.
//! - [`record`]: [`Record`](record::Record), what is stored of it between
//!   two runs.
//! - [`keeper`]: how that record is read and written, by a thread of its
//!   own: [`Keeper`](keeper::Keeper) is that thread's part, and
//!   [`Desk`](keeper::Desk) the main thread's.
//! - [`pl031`]: the registers of Arm's PL031 real-time clock, which QEMU
//!   emulates, and one reading of it.
//! - [`service`]: [`TimeService`](service::TimeService), which answers the
//!   calls of both interfaces, [`unkept`], its keeper on a node that has
//!   nowhere to keep a record, and [`reports`], what the root server and the
//!   log hear of it.
//! - [`kept`]: what is between the service's main thread and the keeper's, and
//!   [`stored`]: the record's place in the object store.
//! - `hook`: what a test build's kernel arguments do to it. Only with the
//!   feature `hook`.
//! - [`client`]: [`Time`], through which a program asks the time service
//!   for the date.
//!
//! The crate is `no_std`, allocates nothing and has no `unsafe` code. Its
//! logic makes no system call: the time comes in as an argument, and
//! devices, the store and the kernel are behind traits.
//!
//! Every duration is in nanoseconds unless it says otherwise. In `pl031`
//! and `client`, a count is a value of the node's virtual count. `clock` and
//! `keeper` take the same moments as nanoseconds of that count, which
//! `aspis_call`'s `Timing` converts.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::arithmetic_side_effects
)]

pub mod choice;
pub mod client;
pub mod clock;
pub mod date;
#[cfg(feature = "hook")]
pub mod hook;
pub mod keeper;
pub mod kept;
pub mod pl031;
pub mod record;
pub mod reports;
pub mod service;
pub mod stored;
pub mod unkept;

pub use client::{Now, Time, leeway};
pub use date::{Date, NotADate};

/// Nanoseconds in a second.
pub const SECOND: u64 = 1_000_000_000;

/// The longest that reading a clock may take. The time service refuses a
/// reading that took longer, so a driver doesn't submit one.
pub const LONGEST_READ: u64 = 500_000_000;
/// The widest that a reading may be. A clock that counts seconds needs all
/// of it.
pub const WIDEST_READING: u64 = SECOND;
