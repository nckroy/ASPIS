// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shared pager library (ADR 0074, rules 7 and 8; C83): which pages a
//! pager evicts when the memory server asks it to, so that every pager
//! behaves alike.
//!
//! - [`clock`]: the second-chance sweep over one job's objects;
//! - [`registry`]: a pager's registrations with the memory server, and its
//!   answer to each request to evict.
//!
//! **Nothing here calls the kernel or the memory server.** An object is
//! whatever the pager says ([`clock::Object`]), and its methods make the
//! calls. So the host tests run the same code over simulated objects.
//! Nothing allocates, and nothing panics.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod clock;
pub mod registry;
