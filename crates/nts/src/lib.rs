// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time from public servers, over Network Time Security (NTS, RFC 8915):
//! the client's half, without its TLS and without a program (C34c; ADR 0088,
//! rule 11). **Nothing calls it yet.**
//!
//! A realm's first node has nobody to ask for the date but servers outside.
//! It asks up to five of five operators, and believes the time that three of
//! them agree on, whose certificates come from two public roots at least.
//!
//! - [`round`]: [`Asker`](round::Asker) asks one server after the other,
//!   hands what they agree on to the time service, and knows when to ask
//!   again. It is written over traits, for the network, TLS and the time
//!   service.
//! - [`choice`]: what the servers agree on.
//! - [`tcp`], [`dns`], [`ke`], [`ntp`]: the four protocols, each a state
//!   machine or a function that calls nothing.
//! - [`name`]: hosts' names, and the addresses that are asked.
//!
//! # What limits it
//!
//! **Every loop, wait and buffer has a limit,** since whoever is on the path
//! decides what comes: a round takes [`round::ROUND`] at most and one server
//! [`round::SERVER`], a connection takes [`tcp::MAX_RECEIVED`] octets, an
//! answer [`ke::MAX_ANSWER`], and a turn [`round::TURN`] packets of each
//! kind.
//!
//! **A certificate is never judged by the node's date,** whether it has one
//! or not. The span in which a server's certificates are valid is compared
//! with that server's own answer. If it were the node's date, one that is a
//! year wrong would throw out every honest server, and nobody would notice.
//!
//! **It isn't safe against quantum computers.** The servers' certificates
//! have RSA signatures alone, and none of the servers on the list has the
//! post-quantum half of the key exchange, so X25519 stands alone. Whoever is
//! on the path and breaks either of the two in time can set the node's
//! clock, within the time service's limits.
//!
//! The crate is `no_std` with `alloc`, and forbids `unsafe`. Moments are
//! nanoseconds of the node's count, and dates are nanoseconds since 1970.

#![no_std]
// The octets come from outside the realm (ADR 0068, rule 4): nothing here
// may index out of bounds, overflow or panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::arithmetic_side_effects
)]

extern crate alloc;

mod attempt;
pub mod choice;
pub mod dns;
pub mod ke;
pub mod name;
pub mod ntp;
pub mod round;
pub mod tcp;

/// How far the node's count may have drifted in this time.
const fn drift(time: u64) -> u64 {
    time.div_ceil(1_000_000 / aspis_time::clock::PPM)
}
