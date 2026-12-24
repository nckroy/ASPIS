// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random numbers for a process (ADR 0076, rules 4 to 8). The entropy
//! service is their only source, and this crate is its client.
//!
//! | Who needs what | Takes |
//! |---|---|
//! | Octets for everyday use, as many as it likes | [`Random::fill`]: the process's own generator, with a seed from the service |
//! | A long-lived key | [`Random::long_lived`], or [`Service::generate_pr`]: from the service, after a reseed from physical sources alone |
//! | A few octets that must come from the service itself, or a say in how to wait | [`Service`] |
//! | The storage server: to hand in the seed that it kept | [`PersistedSeed`] |
//!
//! **The service never waits, and this crate does.** The service refuses at
//! once what it can't answer yet, and says what it waits for ([`Waits`]).
//! [`Random`] waits for that and asks again, until its caller's limit.
//! [`Service`] waits only when it is told to ([`Service::wait_for`]).
//!
//! **A limit is a count of the node's virtual timer,** and bounds all that a
//! function does, a bind included. [`Service::within`] makes one from
//! milliseconds.
//!
//! **What is cleared.** The crate clears its own copies of what it draws, and
//! what the service's answer left in the session and in the thread's IPC
//! buffer. It doesn't reach the stack that the call used.

#![no_std]
#![forbid(unsafe_code)]

mod child;
mod link;
mod mapped;
mod seed;
mod service;

pub use child::{BLOCK, RECORD, Random, SLICE_S, STATE_NAME, State};
pub use link::{Error, ROUNDS, Waits};
pub use mapped::Mapped;
pub use seed::{Heard, PersistedSeed, SEED_LEN};
pub use service::{DRAW, KEYS, Page, Service, Status, Watch};
