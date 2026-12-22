// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a node's key service stores, and what each of its keys is for
//! (C25; ADR 0021, rule 5; ADR 0069, rules 4 and 5).
//!
//! - [`slot`]: the genesis slot (ADR 0077, rule 4). It holds the node's
//!   genesis key, a wrapping key for each other key, and what tells this
//!   machine from a copy of its disk.
//! - [`row`]: a row of the key table. Its private key is encrypted under
//!   the row's own wrapping key, so taking that key out of the slot ends
//!   the row's.
//! - [`purpose`]: the one thing that a key signs, and the context that every
//!   signature by it has.
//! - [`secret`]: the octets that clear themselves and never print
//!   themselves.
//!
//! The types on the disk are `aspis.keys.record/1`'s, whose comments give
//! the format (`interfaces/aspis/keys/record/v1.idl`). This crate checks what
//! a field may hold beyond its type.
//!
//! **What isn't known is never written over.** A format version, a sealing
//! method, an algorithm, a state or a purpose that this version doesn't know
//! is an [`Unknown`], apart from damage.
//!
//! **No secret leaves by accident.** No error carries more than a number
//! from a record's head, and no type that holds a secret prints it. Every
//! copy that this crate makes of one is in a buffer that clears itself. What
//! `rsa` leaves in freed memory only the process's allocator can clear
//! (`aspis_rt::heap`), and what a function leaves on the stack only the
//! process can.

#![no_std]
// The records come from a disk that anybody may have written to (ADR 0068,
// rule 4): nothing here may index out of bounds or panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

extern crate alloc;

mod octets;
pub mod purpose;
pub mod row;
pub mod secret;
pub mod slot;

pub use octets::Unknown;
pub use purpose::Purpose;
pub use row::{About, Page, Row, RowError};
pub use secret::{PrivateKey, Record, WrappingKey};
pub use slot::{Signs, Slot, SlotError, WrappingKeys};

/// The rows of the key table.
pub const ROWS: usize = 8;

/// The version of both records that this crate reads and writes.
pub const FORMAT: u16 = 1;
