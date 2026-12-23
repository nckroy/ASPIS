// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What rustls takes from ASPIS, for more than one user.
//!
//! `aspis-quic` runs TLS 1.3 inside QUIC, between nodes (C29).
//! `aspis-network-time` runs it over TCP, to public time servers (C34c).
//! Both need the same randomness, hashes and key exchange, and rustls takes
//! its randomness from one static. So they are here, once:
//!
//! - [`seed`]: the randomness of the handshake that runs;
//! - [`provider`]: the hash, HMAC, HKDF, the hybrid group and what a cipher
//!   suite of ChaCha20-Poly1305 has in common;
//! - [`records`]: the records of TLS over TCP, which QUIC doesn't have.
//!
//! It decides nothing: which groups, ciphers and signatures a connection may
//! use is each user's to say.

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

pub mod provider;
pub mod records;
pub mod seed;
