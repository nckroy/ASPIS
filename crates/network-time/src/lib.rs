// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The library of `network-time`, the program that asks public servers for
//! the time (ADR 0088, rule 11; C34c). `aspis-nts` decides whom it asks and
//! when, and speaks DNS, TCP and NTP. This crate gives it the outside world.
//!
//! **So far it has the TLS alone:** [`tls::Connection`], the client's side
//! of one connection. The network, the time service and the loop come next.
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

mod guard;
mod provider;
pub mod tls;
mod verifier;
