// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program's own copy of the realm's authorization tree (ADR 0016, ADR
//! 0084, and ADR 0091, rule 11), for whoever decides from
//! it. C30a builds it.
//!
//! - [`Roots`] knows whom to trust and which signed root is the newest, and
//!   how long ago that was confirmed.
//! - [`Replica`] keeps the whole tree in memory. It works out the root
//!   itself, and uses an epoch only if that is the signed one.
//! - [`History`] says what changed since an epoch.
//! - [`Certificates`] says what the tree has about one certificate, from
//!   proofs. So a program that needs only that keeps no tree.
//! - [`source`]: the traits for the service that they read from, and for the
//!   date.
//! - `client`, a feature: the source over a session of `aspis.tree/1`, and
//!   `bell` with it, for an owner that has to look whether there is a newer
//!   root.
//!
//! **It has no thread and no storage.** Its owner calls `step` with the time
//! of its monotonic clock, whenever [`Next`] says so and when the service's
//! eventcount advances. A step makes at most one call. It fails closed: a tree
//! that hasn't been confirmed for as long as the realm allows is
//! [`Stale`], and nothing is decided from it.

#![no_std]
// Everything comes from another process, and later from other nodes (ADR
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

extern crate alloc;

#[cfg(feature = "client")]
pub mod bell;
pub mod certificates;
#[cfg(feature = "client")]
pub mod client;
pub mod history;
mod octets;
mod pace;
pub mod replica;
pub mod roots;
pub mod source;
mod store;
pub mod tree;

pub use certificates::Certificates;
pub use history::History;
pub use pace::{Next, Stale};
pub use replica::Replica;
pub use roots::{Pins, Problem, Roots, Seen};
pub use source::{Time, World};
pub use store::{Bounds, Damaged};
pub use tree::Tree;
