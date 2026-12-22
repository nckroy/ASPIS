// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization tree (ADR 0016), in the format of ADR 0084.
//!
//! A realm's permissions, principals, policies and certificates are one
//! Merkle tree over a sparse map. It holds leaves, each a path and the
//! hash of a record, and markers, each a revoked branch. One root hash
//! commits to all of it, and depends only on the contents, never on the
//! order in which they were written.
//!
//! - [`path`]: a path, 33 octets of tree number and key, and a prefix of
//!   one (rule 1);
//! - [`key`]: the layout of every key, and what may be marked (rules 4
//!   and 5);
//! - [`hash`]: the hashes that aren't a node's (rule 3);
//! - [`node`]: a node of the tree, its hash, and the 128 octets it is
//!   stored in.
//!
//! This crate is the only implementation of the format in ASPIS (rule
//! 13). It is `no_std`, forbids `unsafe`, and never panics on its input.
//! `tests/data/golden.txt` freezes the format, and
//! `tools/ci/check-tree-golden.py` recomputes it from the record's text.
//!
//! The design is in docs/decisions/0084-the-authorization-trees-format.md.

#![no_std]
// Paths, keys and stored nodes are decoded from untrusted octets (ADR
// 0068, rule 4): nothing here may index out of bounds or panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

pub mod hash;
pub mod key;
pub mod node;
mod octets;
pub mod path;

pub use hash::Hash;
pub use key::Key;
pub use node::{Addr, Link, Node, NodeError, RecordRef};
pub use path::{Path, Prefix};

/// The most octets a stored record may have (ADR 0084, rule 9).
pub const RECORD_MAX: usize = 65_536;
