// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of the realm's registry, which knows its nodes and people, and
//! of the certificate authority (CA) for calls between nodes, which is a part
//! of it (ADR 0020, rules 4 and 6).
//!
//! - [`service`]: the state machine, which its caller turns, and how what it
//!   decides gets into the store and then into the tree;
//! - [`ca`]: `aspis.ca/1`, the CA's checks in their order, and the answer;
//! - [`admin`]: `aspis.registry/1`, for administrators and for nodes;
//! - [`outside`]: what the program brings: the tree, the authorization
//!   service, the key service, the policy decision point, the store;
//! - [`request`]: what a request for a certificate proves by itself;
//! - [`history`]: what the registry remembers of a node's keys, and what that
//!   says to a request;
//! - [`rows`]: its own store.
//!
//! **What counts is in the authorization tree.** The registry writes trees 2
//! and 4, of principals and certificates, and works from a signed copy of the
//! whole. No program runs it yet: that is C36's fifth step.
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

pub mod admin;
pub mod ca;
pub mod history;
mod look;
pub mod outside;
pub mod request;
pub mod rows;
pub mod service;

pub use service::{Realm, Registry};
