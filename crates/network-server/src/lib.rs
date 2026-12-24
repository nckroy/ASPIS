// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The network server's parts beside its engine (ADR 0093, proposed; C29).
//! The engine is `aspis-rpc`'s. The program, `programs/network-server`, has
//! the threads. Here is what lies between them, and what one of them does, so
//! that it runs on the host.
//!
//! - [`rings`]: datagrams on their way between the engine and the thread that
//!   calls the IP server;
//! - [`net`]: what that thread does;
//! - [`store`]: random octets that are drawn ahead, and thrown away after a
//!   restore;
//! - [`desk`]: questions and jobs for the threads that may wait, and their
//!   answers;
//! - [`reach`]: what the engine has of the rings and the store;
//! - [`managers`]: which of this node's managers have ended;
//! - [`serving`]: the program's shares and limits, which the boot manifest
//!   has too.

#![no_std]
#![forbid(unsafe_code)]

pub mod desk;
pub mod managers;
pub mod net;
pub mod reach;
pub mod rings;
pub mod serving;
pub mod store;
