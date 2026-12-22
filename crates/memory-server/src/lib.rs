// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory server's policy, tested on the host (ADR 0074; C83).
//!
//! - [`settings`]: the boot manifest's settings, their least values, and the
//!   server's own constants;
//! - [`rows`]: the table of registered jobs, one row for each, and the word
//!   that two threads share of each row;
//! - [`lending`]: how many pages a job may have now;
//! - [`pieces`]: the allocator of untyped memory, from whole originals down
//!   to a page, and the work that it leaves to the memory helper;
//! - [`reclaim`]: the parts of a pass that reclaims memory, and what is known
//!   of each pager;
//! - [`server`]: S's rounds, which put all of these together;
//! - [`account`]: what each job's calls may take of the server's processor
//!   time;
//! - [`shared`]: how the server's threads ask each other;
//! - [`handover`]: the page on which the root server tells the server its
//!   settings and its memory.
//!
//! **Nothing here calls the kernel.** What a decision needs of it goes in as
//! a value, and what is to be done comes out as one: a [`server::Action`]
//! for the thread that decides, and a [`pieces::Task`] for the helper. So the
//! program and the host tests drive one state machine. Nothing allocates, and
//! nothing panics: a number that names nothing finds nothing.
//!
//! **The threads.** S owns all of this but one word of each row
//! ([`rows::Word`]) and the accounts of calls, which are C's. C serves what jobs' threads send, and issues each row's
//! sessions ahead of need. W, the memory helper, does what takes as long as
//! memory is large, one task at a time.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod account;
pub mod handover;
pub mod lending;
pub mod pieces;
pub mod reclaim;
pub mod rows;
pub mod server;
pub mod settings;
pub mod shared;
