// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log service's logic (C74a; ADR 0096, Proposed): it reads the servers'
//! log rings and the kernel's, and keeps their lines on the node's encrypted
//! disk, for as many days as the realm's administrators set, and as the disk
//! has room for ([`Room`]).
//!
//! - [`Service`] is the log service. It is handed the time, the rings
//!   ([`Node`]) and the storage ([`Storage`]), and does one round at a time.
//! - [`form`] is the form of the object on the disk, with [`boots`], [`names`],
//!   [`crash`] and [`who`] for its parts.
//! - [`view`] is the reading half. It stands apart from the service, so that a
//!   tool on another computer can read the object with it.
//! - [`ends`] says how the last boot ended.
//! - [`serve`] answers `aspis.log/1`.
//! - [`limits`] has every number that somebody may want to change.
//!
//! **One noisy server can't push out the others' lines,** in four places. Its
//! ring is its own. A round takes a bounded number of its records. What is
//! kept of them has a limit. And its place on the disk is its own, of which
//! one half takes only so much in a day. So a server that somebody took over
//! can't quickly push out the first page of what it wrote on each day. What
//! came after that page it can.
//!
//! **Nothing here grows, and nothing waits but a call on the storage.** The
//! crate has no heap and no `unsafe`. No program uses it yet: that is a later
//! step of C74a.

#![no_std]
#![forbid(unsafe_code)]

pub mod boots;
pub mod crash;
pub mod ends;
pub mod form;
pub mod limits;
pub mod names;
pub mod serve;
mod service;
pub mod view;
pub mod who;
pub mod world;
mod writer;

pub use service::{Room, Service, Setup, Status, Stopped};
pub use world::{Entry, Failed, From, KernelLine, Node, REMEMBERED, Said, Storage};
