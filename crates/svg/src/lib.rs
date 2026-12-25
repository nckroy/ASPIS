// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's SVG document (C44a, step S2): a tree of elements that a client
//! changes by batches of operations.
//!
//! It knows nothing of messages, sessions or processes, and calls no kernel.
//! No input makes it panic.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

extern crate alloc;
#[cfg(test)]
extern crate std;
