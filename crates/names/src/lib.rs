// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of a node's name service (ADR 0078; ADR 0079; C23).
//!
//! - [`name`]: the forms of names, paths and variant links, and of a node's
//!   friendly name.
//! - [`tree`]: the directories, in tables of a fixed size.
//! - [`server`]: `aspis.directory`, and `aspis.collection` on each directory,
//!   on `aspis-session`'s loop, with `aspis.base` for the service itself.
//!
//! Every entry here is volatile (ADR 0078, rule 11): it lasts as long as the
//! service's process does.
//!
//! The crate is `no_std`, allocates nothing and has no `unsafe` code.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]
// An error is returned by value: the crate has no allocator to box it in,
// and idl-rt's bindings do the same.
#![allow(clippy::result_large_err)]

pub mod name;
pub mod server;
pub mod tree;
