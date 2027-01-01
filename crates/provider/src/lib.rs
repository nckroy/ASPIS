// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of the realm's provider on one node (ADR 0099, rules 15 to 23):
//! who has an account, how a person proves who they are, and which
//! tokens they get.
//!
//! **Who a person is stands in the authorization tree:** their name, their
//! state and their groups. What they log in with stands in the provider's own
//! object, in the encrypted store, and never in the tree, which every node
//! has.
//!
//! | Module | What |
//! |---|---|
//! | [`outside`] | All that the program does for the library |
//! | [`service`] | [`Provider`], how it starts, and what it does by itself |
//! | [`login`] | `log_in`, `first_passphrase`, `change_passphrase` and `confirm_time` |
//! | [`issue`] | `renew` and `renew_program`: the tokens |
//! | `replace` | Another key for the tokens after the date went back |
//! | [`people`] | The reading methods of `aspis.people/1` |
//! | [`manage`] | Accounts, groups and codes |
//! | [`rows`] | What is stored, and the first contents that the ceremony makes |
//! | [`passphrase`], [`waits`], [`numbers`] | Hashes, waits, and every number |
//!
//! **One call at a time.** The provider has no thread, no store and no clock of
//! its own, so whoever owns it hands it one request after another. That is also
//! why one passphrase is checked at a time.
//!
//! `programs/provider` runs it, in the boot test's images alone so far.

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

pub mod actions;
pub mod issue;
pub mod login;
mod logins;
mod look;
pub mod manage;
pub mod numbers;
pub mod outside;
pub mod passphrase;
pub mod people;
mod replace;
pub mod rows;
pub mod service;
pub mod waits;

pub use logins::Login;
pub use outside::Outside;
pub use service::{Caller, Program, Provider};
