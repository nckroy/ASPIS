// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the crate's tests and `fuzz-gate` share, behind the `testing`
//! feature. No product crate turns it on.
//!
//! - [`port`]: a [`Port`](crate::port::Port) over a table of capabilities,
//!   which records what it was asked and stops at any misuse.
//! - [`fixtures`]: a server with a method of every kind, which counts its
//!   runs.
//! - [`net`]: that server's core and its clients in one place, with the
//!   kernel's part between them, and whatever can go wrong with it.
//! - [`model`]: what a server must do, told as simply as it can be, to
//!   hold a core to.

// A test's helper stops the test.
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

pub mod fixtures;
pub mod model;
pub mod net;
pub mod port;
