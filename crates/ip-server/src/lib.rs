// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of the server that owns a node's network card (C75; ADR 0089,
//! proposed). It is a client of the card's driver (`aspis.net.link/1`) and
//! the server of `aspis.net.udp/1`. What the packets say is `aspis-net`'s.
//!
//! - [`worker`]: [`Worker`], which has everything, and its loop
//!   ([`serve()`]);
//! - [`link`]: the driver's side: the session, the slots, and what happens
//!   when the driver ends, lies or doesn't answer;
//! - [`clients`]: the clients' side: whose each slot of a flow is;
//! - [`machine`]: what only a process can do, behind the trait [`Machine`],
//!   and the lines for the log;
//! - [`draws`]: how long it may ask for new random octets;
//! - [`reports`]: when the root server hears how the network is;
//! - [`serving`]: the limits and tables of the server that a program starts.
//!
//! **One worker owns everything,** so there are no locks. It takes one turn
//! after another: a client's message, an advance of the driver's eventcount,
//! or the time of the next timer.
//!
//! **Neither neighbor is trusted.** The driver's device may have taken it
//! over. So each slot, length and count that it names is checked, and at the
//! first that is wrong its session is dropped. A client can harm only its
//! own flow.
//!
//! **No random octet outlives a restore** of the node (ADR 0076, rule 8).
//! After one the link counts as down until there are new octets, and then
//! every address is checked again.
//!
//! **Nothing waits for ever.** A call to the driver has a second. No method
//! of a client's waits for the wire.
//!
//! The crate is `no_std`, has no heap and no `unsafe` code. The host tests
//! run it on `aspis-session`'s kernel for tests, with a driver that is as
//! strict as the real one, and with one that lies.

#![no_std]
// The driver's answers and the clients' requests come across a trust
// boundary (ADR 0068, rule 4): nothing here may index out of bounds or
// panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

pub mod clients;
pub mod draws;
pub mod link;
pub mod machine;
pub mod reports;
pub mod serving;
mod small;
pub mod worker;

pub use machine::{Flow, Fresh, Machine, Note, Slots};
pub use worker::{Woken, Worker, once, serve};
