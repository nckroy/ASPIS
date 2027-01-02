// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's log (ADR 0042, rule 5; C74a): where a server writes down what
//! it does, and how somebody else reads that.
//!
//! **Each server has a ring of its own,** in memory that outlives its
//! crashes ([`ring`]). A line pushes out the server's own oldest line, and
//! nobody else's. The log service reads the ring ([`read`]), and trusts no
//! octet of it.
//!
//! **A server logs with a macro for each level:** [`debug!`], [`info!`],
//! [`notice!`], [`warning!`] and [`error!`], over its one [`Log`]. A line
//! never waits, never retries and has no error to return. What can't be
//! written is counted.
//!
//! **A line at the serial level or above goes to the kernel's ring too,**
//! and so to the serial port, so a warning is seen even if nobody reads the
//! server's own ring. A server without a ring has the kernel's alone.
//!
//! **No secret goes into a line.** A server that holds secrets logs with
//! [`fixed!`] alone, which takes words written in the program and integers.
//! `cargo xtask lint` refuses every other macro in the packages on its list.
//! Text from a client goes through [`Quoted`].
//!
//! Beside the ring a server has a page of [`counters`].
//!
//! The crate has no `unsafe`, no heap and no lock. It reaches shared memory
//! through [`Words`] and the kernel through [`Kernel`], so everything here
//! runs on the host. Programs log with its macros, to the kernel's log.
//! **No program has a ring or a page of counters yet:** the servers get theirs in
//! a later step of C74a.

#![no_std]
#![forbid(unsafe_code)]

pub mod counters;
pub mod events;
pub mod fixed;
pub mod front;
pub mod read;
pub mod record;
pub mod ring;
pub mod text;
pub mod words;

pub use aspis_interfaces::aspis::log::v1::types::{Call, Date, Kept, Level, Trace, Written};
pub use counters::{Counter, Counters, Kind};
pub use fixed::Number;
pub use front::{Failed, Kernel, Line, Log, Setup};
pub use read::{Counts, Reader, Record, Round};
pub use ring::Ring;
pub use text::{Clean, Quoted};
pub use words::Words;
