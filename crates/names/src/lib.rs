// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of a node's name service (ADR 0078; ADR 0079; C23).
//!
//! - [`name`]: the forms of names, paths and variant links, and of a node's
//!   friendly name.
//! - `tree`: the directories, in tables of a fixed size.
//! - `start`: how a node's stored directories are found and read, in pieces.
//! - `kept`: the store that a node has them in, and its clients.
//! - `server`: `aspis.directory`, and `aspis.collection` on each directory,
//!   on `aspis-session`'s loop, with `aspis.base` for the service itself.
//! - [`resolve`]: the client's side of a path: links, `..` and the prefixes
//!   of the process's namespace, without a call.
//! - `client`: the same with the calls, over `aspis-session`.
//! - `testing`: a world to resolve paths in, for tests and the fuzz gate.
//!
//! **Features.** Names and the resolver come without any, and need neither
//! `aspis-session` nor `aspis-rt`. `server` adds the tree and the server, and
//! `client` the client. A program takes the one it is. `kept` adds a node's
//! store to the server. No program takes it yet. `testing` needs std, and no
//! product crate turns it on.
//!
//! **Stored directories** (ADR 0078, rule 11) come with `server`: `stored`
//! has their form, and the trait of the store that they are in, and `kept` has
//! the one of a node. Without one every entry is volatile, and lasts as long as
//! the service's process does.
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

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "kept")]
pub mod kept;
pub mod name;
pub mod resolve;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod start;
#[cfg(feature = "server")]
pub mod stored;
#[cfg(feature = "testing")]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used
)]
pub mod testing;
#[cfg(feature = "server")]
pub mod tree;
