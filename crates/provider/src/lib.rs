// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of the realm's provider on one node (ADR 0099, rules 15 to 22,
//! proposed): who has an account, how a person proves who they are, and which
//! tokens they get.
//!
//! **Who a person is stands in the authorization tree:** their name, their
//! state and their groups. What they log in with stands in the provider's own
//! object, in the encrypted store, and never in the tree, which every node
//! has.
//!
//! No program runs it yet: that is step L7 of the login's plan.

#![no_std]
// What is typed at the login pad comes from anybody (ADR 0068, rule 4):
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
