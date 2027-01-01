// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node manager (C39a; ADR 0099, rule 27): what a person may ask
//! of a node, and do with it.
//!
//! The servers that know how the node does, or that may stop it, take sessions
//! from the boot manifest alone, and ask no policy: whoever holds one may do
//! all that it is for. So no person gets one. The node manager holds them, and
//! serves [`aspis.node/1`](aspis_interfaces::aspis::node::v1), whose every
//! request comes from a person that the policy decision point allowed it.
//!
//! - [`serve`]: the methods, what the check hears of the node, and the log's
//!   lines about who did what;
//! - [`behind`]: the time service, the IP server and the root server, which the
//!   methods ask;
//! - [`logs`]: the search of the kernel's log ring.
//!
//! `programs/node-manager` is the program: it joins this with the check
//! (`aspis-enforce`) and the kernel's log ring.

#![no_std]
#![forbid(unsafe_code)]
// An error is returned by value, as everywhere in ASPIS's servers.
#![allow(clippy::result_large_err)]

extern crate alloc;

pub mod behind;
pub mod logs;
pub mod serve;

pub use behind::{Given, Others};
pub use serve::{Desk, Own, Told, Who};
