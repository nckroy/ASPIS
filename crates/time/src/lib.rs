// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's clock (C34a; ADR 0088), without its programs.
//!
//! - [`date`]: [`Date`], the one check of every date that comes from
//!   elsewhere.
//! - [`pl031`]: the registers of Arm's PL031 real-time clock, which QEMU
//!   emulates, and one reading of it.
//! - [`client`]: [`Time`], through which a program asks the time service
//!   for the date.
//!
//! The clock's states (`clock`), its stored record (`record`) and what
//! keeps that (`keeper`) are the next step's.
//!
//! The crate is `no_std`, allocates nothing and has no `unsafe` code.
//! Counts are values of the node's virtual count, and every duration is in
//! nanoseconds unless it says otherwise.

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

pub mod client;
pub mod date;
pub mod pl031;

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
