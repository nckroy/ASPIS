// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service, but for its threads, its messages and its
//! files: the only writer of the realm's authorization tree (ADR 0016, ADR
//! 0084). C30a builds it. What no accepted record says yet is for record
//! 0091, which isn't written; the choices are Claude's defaults.
//!
//! What it does is [`Authz`], which is one thread's. Its program calls it for
//! each message and whenever a wait ends:
//!
//! - [`service`]: the phases, the start, one set of changes, and what readers
//!   get.
//! - [`world`]: the traits for all that is outside.
//! - [`limits`]: every bound of room, pages and time.
//! - [`restore`]: what a restored disk means, which is an open question for
//!   the project owner.
//! - [`scheme`]: the check of a root's signature.
//! - `trust`: the check of the key's certificate and of the root's CRL.
//!
//! What it stores:
//!
//! - [`state`]: the state object: which tree is the newest, what is free, and
//!   the audit log's place.
//! - [`log`]: the audit log's links, entries and segments.
//! - The nodes are `aspis-tree`'s stored nodes, 128 octets each, and a
//!   record's octets begin at a unit of 256.
//!
//! **One set of changes is one epoch,** in seven steps: look at the set; draw
//! random octets; check it against the tree; write it; commit it; have its
//! root signed, and check the signature; answer. Before the commit nothing
//! has happened, and after it the epoch's body never changes. So no epoch
//! ever has two bodies, wherever the service stops.
//!
//! **The service's own work comes in pieces, at most one after each
//! message:** it sweeps what a revocation cut off, deletes what has expired,
//! and erases the audit log's oldest part. Each kind of change may fill the
//! log up to its own limit, and past the usual one each writer has a share
//! of its own ([`limits::Share`]). So a full log still takes a deletion, and
//! then a new key that keeps the log for a shorter time.
//!
//! **Every turn ends within [`limits::LONGEST_TURN_MS`],** and no page of a
//! file is touched after a commit.

#![no_std]
// The state comes from a disk, and the sets from clients (ADR 0068, rule 4):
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

pub mod bitmap;
mod disk;
pub mod error;
pub mod limits;
pub mod log;
mod octets;
pub mod rates;
pub mod restore;
mod rules;
pub mod scheme;
pub mod service;
mod set;
pub mod state;
mod trust;
pub mod world;

pub use error::{ReadError, SetError};
pub use scheme::{Composite, Scheme};
pub use service::Authz;
pub use set::Caller;
