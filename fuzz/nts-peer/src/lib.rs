// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A time server of our own, for the tests of `aspis-network-time` (C34c).
//! `Cargo.toml` says what it can't show.
//!
//! - [`tls`]: its side of a TLS connection, and how it may go wrong;
//! - [`data`]: the chains and the key of `crates/public-cert/tests/data`.

pub mod data;
pub mod tls;
