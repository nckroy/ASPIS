// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The other node of the tests between two nodes (C29). `cargo xtask
//! boot-test` starts it beside QEMU.
//!
//! - [`realm`]: the certificates of the test realm, made at each test build.
//! - [`peer`]: a whole node's network server, manager and client, over a UDP
//!   socket on `::1`, and the scripts that they follow.
//!
//! **It is a node in one process and one thread.** The network server is
//! `aspis-rpc`'s engine with the code of its threads, over
//! `aspis_session::testing::Node`, the kernel of the host tests, whose time is
//! made to be real time (`net`). Its certificates, its TLS and its network are
//! real too. Only its key service, its authorization tree and its time
//! service are models (`who`).

mod manager;
mod net;
pub mod peer;
pub mod realm;
mod site;
mod who;
