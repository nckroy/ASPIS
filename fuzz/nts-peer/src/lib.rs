// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A time server of our own, for the tests of `aspis-network-time` (C34c).
//! `Cargo.toml` says what it can't show.
//!
//! - [`tls`]: its side of a TLS connection, and how it may go wrong;
//! - [`says`]: the same, saying anything under its keys;
//! - [`server`]: all of it, over IPv6 packets, with smoltcp's TCP;
//! - [`names`]: a name server;
//! - [`issue`]: certificates for servers of any name;
//! - [`list`]: the five servers of the boot tests;
//! - [`places`]: where these are;
//! - [`outside`]: they and a name server, together. The program `nts-peer`
//!   (`main.rs`) is that beside a guest;
//! - [`data`]: the chains and the key of `crates/public-cert/tests/data`.

pub mod data;
#[path = "../../../crates/nts/tests/common/mod.rs"]
pub mod halves;
pub mod issue;
pub mod list;
pub mod names;
pub mod outside;
pub mod places;
pub mod says;
pub mod server;
pub mod tls;
