// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of the realm's registry, which knows its nodes and people, and
//! of the certificate authority (CA) for calls between nodes, which is a part
//! of it (ADR 0020, rules 4 and 6).
//!
//! **Only the first piece is built:** [`request`], what a request for a
//! certificate proves by itself. What the registry remembers of a node's keys,
//! who was approved, what the policy decision point says and the issuing of
//! the certificate are the rest of C36. So nothing here issues one.
//!
//! What a request holds comes from anybody who can reach the founding node.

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

extern crate alloc;

pub mod request;
