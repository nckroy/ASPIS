// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's log (ADR 0042, rule 5; C74a): where a server writes down what
//! it does, and how somebody else reads that.
//!
//! **Each server has a ring of its own,** in memory that outlives its
//! crashes ([`ring`]). A line pushes out the server's own oldest line, and
//! nobody else's. The log service reads the ring ([`read`]), and trusts no
//! octet of it.
//!
//! The crate has no `unsafe`, no heap and no lock. It reaches shared memory
//! through [`Words`], so everything here runs on the host. **No program uses it yet:** the servers move to it in a
//! later step of C74a, which also gives them their rings.

#![no_std]
#![forbid(unsafe_code)]

pub mod read;
pub mod record;
pub mod ring;
pub mod text;
pub mod words;

pub use aspis_interfaces::aspis::log::v1::types::{Call, Date, Kept, Level, Trace, Written};
pub use read::{Counts, Reader, Record, Round};
pub use ring::Ring;
pub use text::{Clean, Quoted};
pub use words::Words;
