// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The library of `network-time`, the program that asks public servers for
//! the time (ADR 0088, rule 11; C34c). `aspis-nts` decides whom it asks and
//! when, and speaks DNS, TCP and NTP. This crate gives it the outside world:
//!
//! | What | Over |
//! |---|---|
//! | [`tls::Connection`], the client's side of one TLS connection | rustls and `aspis-crypto` |
//! | The network: a flow for datagrams and one for TCP segments | Two sessions of `aspis.net.udp/1` |
//! | The time service | `aspis.time/1` and `aspis.time.control/1` |
//! | The random numbers, a seed for each round | `aspis.entropy/1` |
//! | [`Program`], the loop, in which every wait has an end | |
//! | The [`Line`]s of its log | [`Machine`], its process |
//!
//! `programs/network-time` is the program around it.
//!
//! **Whatever is gone is waited for.** A session that is lost is bound again
//! after a wait that grows ([`FIRST_WAIT`], [`LONGEST_WAIT`]). While the
//! network's server is gone there is no round, and while the time service is
//! gone the round's result is kept until it is too old.
//!
//! # What its TLS offers
//!
//! - TLS 1.3 alone, with `TLS_CHACHA20_POLY1305_SHA256` alone.
//! - Two groups with a share for each in the first hello: X25519MLKEM768,
//!   and X25519 alone. None of the servers on the list has the first today.
//!   The two shares come from X25519 keys that are drawn apart.
//! - The application protocol `ntske/1`, which the server must choose too.
//! - The server's name in the open (SNI), as those servers need it.
//! - RSA signatures alone. PKCS #1 v1.5 is offered because it is in the
//!   certificates. In the handshake the server must use PSS.
//! - No tickets, no resumption, no early data and no client certificate.
//!
//! **A server can't fill the program's heap.** Its messages are no longer
//! than an honest server's, and there are few of them (the `guard` module).
//! `fuzz/nts-peer` measures the heap.
//!
//! **It isn't for the realm's own connections.** X25519 and RSA alone are
//! weaker than ADR 0003 asks for there. What comes over this connection is
//! public, and three servers must agree on it.
//!
//! The crate is `no_std` with `alloc`, and forbids `unsafe`.

#![no_std]
// The peer's octets come through here, and it is outside the realm (ADR
// 0068, rules 2 and 4).
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::arithmetic_side_effects,
    missing_docs
)]

extern crate alloc;

mod again;
mod clock;
mod dice;
mod flow;
mod guard;
mod log;
mod machine;
mod network;
mod program;
mod provider;
pub mod tls;
mod verifier;

pub use again::{BEHAVED, FIRST_WAIT, LONGEST_WAIT};
pub use dice::SEED_MS;
pub use flow::MOST_MAPPED;
pub use log::Line;
pub use machine::{Machine, Memory};
pub use program::{
    Asked, CALL, Grants, LEAST_WAIT, LOOK_ASKING, LOOK_IDLE, Parts, Program, TURN, Wait,
};

/// The program's name in its servers' logs.
const LABEL: &str = "network-time";
