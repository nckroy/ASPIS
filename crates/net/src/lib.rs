// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node's IPv6 and UDP (C75; ADR 0089, proposed).
//!
//! This is the logic of the server that owns a node's network card. It has
//! no input or output of its own, no heap and no `unsafe` code. Time and
//! randomness are arguments, so each run on the host can be repeated.
//!
//! - [`addr`]: Ethernet and IPv6 addresses, groups and prefixes;
//! - [`checksum`]: the Internet checksum of ICMPv6 and UDP;
//! - [`receive()`]: one frame from the wire, checked in a fixed order. The
//!   first failure drops it, and [`Dropped`] says why;
//! - [`nd`]: the options of neighbor discovery's messages;
//! - [`send`]: the frames that a node sends;
//! - [`dhcp`]: the DHCPv6 client: its messages, what it asks and when, and
//!   why a message is ignored;
//! - [`stack`]: the node's end of the link, which ties the parts together:
//!   its addresses, its neighbors, and where each datagram goes;
//! - [`neighbors`] and [`addresses`]: the bounds of the stack's tables;
//! - [`keep`]: the identifiers of the node's addresses, the name that it
//!   gives itself to a DHCPv6 server, and the record that outlives a run of
//!   the server;
//! - [`policy`]: who may use UDP, on which port and with whom;
//! - [`flows`]: which session has each of those ports now;
//! - [`locator`]: the addresses to try for another node;
//! - [`settings`]: what an operator sets.
//!
//! **The wire is hostile.** Nothing is answered while a frame is checked.
//! A node sends no ICMPv6 errors, so nobody can use it to reflect traffic
//! or to scan it. It takes no fragments and no routing headers, and
//! ignores redirects and messages about a path's size.

#![no_std]
// Frames are decoded from untrusted octets (ADR 0068, rule 4): nothing here
// may index out of bounds or panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

pub mod addr;
pub mod addresses;
pub mod checksum;
pub mod dhcp;
mod drops;
pub mod flows;
mod groups;
pub mod keep;
pub mod locator;
pub mod nd;
pub mod neighbors;
mod octets;
pub mod policy;
mod receive;
pub mod send;
pub mod settings;
pub mod stack;
#[cfg(feature = "testing")]
pub mod testing;
mod time;

pub use addr::{Mac, Prefix};
pub use drops::{Counters, Dropped};
pub use keep::Keep;
pub use receive::{
    Address, Advertisement, Datagram, EXTENSION_OCTETS_MAX, EXTENSIONS_MAX, Echo, Local, Message,
    Query, Received, RouterAdvertisement, Segment, Solicitation, receive,
};
pub use stack::Stack;
