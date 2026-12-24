// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's policy service as a library (ADR 0092, proposed, rules 8 to
//! 11; C33): the one way to change a realm's policies, its grants and the
//! schema that both are written in. The program around it is a later step's.
//!
//! - [`outside`]: what the program brings: the realm's tree, the
//!   authorization service, clocks and the log;
//! - [`service`]: the methods, and how a set of changes is handed in;
//! - [`handler`]: the same over the binding of `aspis.policy/1`;
//! - [`refusal`]: why a call is refused, in the interface's own words;
//! - [`policies`], [`templates`], [`fragments`], [`grants`]: what each change
//!   writes, and its checks in their order;
//! - [`lockout`]: that an administrator can still change the rules;
//! - [`passed`]: what one principal passed on.
//!
//! **Every check is made of the tree at one epoch,** and the set that comes
//! out of it names the next one. If another set came first, the authorization
//! service refuses this one, and all checks are made again. So what was
//! checked is what is written.
//!
//! **Nobody checks these things after it.** The authorization service looks at
//! the form of a tree. It knows no policy, and no date.

// The tree comes from another node, and a call from another process (ADR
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

pub mod fragments;
pub mod grants;
pub mod handler;
pub mod lockout;
pub mod look;
pub mod outside;
pub mod passed;
pub mod policies;
pub mod refusal;
pub mod service;
pub mod templates;

pub use service::{Done, Service};
