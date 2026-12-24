// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node's own side of its place in the realm (ADR 0020, rule 6): how it
//! joins, its certificate for calls between nodes and the change of its key,
//! and what it trusts. It is the logic of the program `node-identity`, which
//! isn't built yet.
//!
//! - [`Node`] is the state machine. Its owner calls [`Node::work`] when that
//!   asks for it.
//! - [`Outside`] is all that is outside: the key service, the way to the
//!   realm's CA (certificate authority), the disk, the date and the log.
//! - [`answer`] checks what a CA answers, from the realm's fingerprint down.
//! - [`stored`] is the one record that it keeps.
//!
//! **What it trusts comes from a person,** who gave it the realm's
//! fingerprint, the domain and the lowest number of the key that signs the
//! authorization tree. Whatever comes from the network is checked against
//! those before anything is stored, and before the node's identity is tied to
//! the realm, which can't be undone (ADR 0086, rule 10).
//!
//! **It has no private key,** and it can't get one. The key service signs, and
//! chooses what it signs.

#![no_std]
// What it reads comes from the network and the disk (ADR 0068, rule 4):
// nothing here may index out of bounds or panic.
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

pub mod answer;
pub mod node;
mod octets;
pub mod outside;
mod request;
pub mod stored;

pub use node::{Node, State, Status};
pub use outside::{Outside, Problem};
pub use stored::{Address, Stored};
