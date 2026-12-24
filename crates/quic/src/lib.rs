// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! TLS 1.3 and QUIC for calls between nodes (ADR 0003, ADR 0064; C29).
//!
//! rustls does TLS and quinn-proto does QUIC, both without `std`. This crate
//! joins them, on ASPIS's own cryptography:
//!
//! - [`provider`]: what rustls may use, all of it from `aspis-crypto`: one
//!   group, X25519MLKEM768; one signature, the composite of ML-DSA-65 and
//!   RSA-3072; one cipher, ChaCha20-Poly1305;
//! - [`Handshake`]: a TLS handshake that asks its questions and is run
//!   again (below);
//! - [`session`]: that handshake as quinn's `crypto::Session`, and the keys
//!   of tokens and resets;
//! - [`packet`]: how packets are protected;
//! - [`config`]: quinn's configurations, which take all randomness from the
//!   caller.
//!
//! # Ask, then run the handshake again
//!
//! rustls wants a signature, and a verdict on the peer's certificate, at
//! once. In ASPIS both come from other servers and may take a second. So a
//! handshake that lacks an answer is dropped, and its [`Question`] is handed
//! out. When the [`Answer`] is there, the same handshake runs again from its
//! first octet, with the same randomness, so it is the same handshake and
//! the answer fits. It gives out only what it hadn't given before. Nothing
//! blocks, and rustls isn't changed.
//!
//! The caller checks the certificate, not this crate. rustls is told that a
//! chain is good only if it is, octet for octet, the chain that the caller
//! approved, and the peer's signature is checked with the key that the
//! caller read from it.
//!
//! # What the two ends show
//!
//! It depends on the application protocol, which is the ALPN name (RFC 7301).
//! In calls between nodes both ends show their certificates. In others the
//! server alone does ([`Identity::with_server_alone`], [`Identity::none`]).
//! rustls has to know which before it reads anything. So a server looks at
//! the first whole ClientHello itself, takes the one name that it offers, and
//! starts rustls then. A client that offers no name, two, or one that this
//! server doesn't talk, is refused.
//!
//! # Randomness
//!
//! rustls reaches its randomness through a `'static` reference, so the seed
//! of the handshake that runs is in a static (the `seed` module). **One
//! handshake runs at a time in a process.** A second one at the same moment
//! is refused, never made to wait. The caller gives each handshake a fresh
//! 32-octet seed from the entropy service (ADR 0069, rule 3).
//!
//! # What is off
//!
//! Tickets, resumption, early data (0-RTT), TLS records, the server name,
//! and every algorithm but the above. AES-128-GCM is only listed:
//! [`provider::LIST_AES_128_GCM`].

// Its unit tests have `std`, since they share files with tests/.
#![cfg_attr(not(test), no_std)]
// The peer's octets come through here (ADR 0068, rules 2 and 4).
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::unreachable,
    missing_docs
)]
#![cfg_attr(
    test,
    allow(clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)
)]

extern crate alloc;

mod ask;
mod chain;
pub mod config;
mod handshake;
mod hello;
pub mod packet;
pub mod provider;
mod seed;
pub mod session;
#[cfg(test)]
mod tests;
mod verify;

pub use ask::{Answer, Ask, Question};
pub use handshake::{
    Fault, Handshake, Identity, MAX_CERTIFICATES, MAX_CHAIN_OCTETS, MAX_HANDSHAKE_OCTETS,
    MAX_MESSAGE_OCTETS, MAX_RUNS, Status,
};
pub use quinn_proto;

#[cfg(test)]
extern crate self as aspis_quic;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;
