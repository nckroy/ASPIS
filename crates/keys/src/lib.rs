// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's key service, but for its threads, its messages and its memory:
//! what it stores, what each of its keys is for, and what it does (C25). The
//! design is in docs/decisions/0086-key-records-and-the-key-service.md and
//! docs/decisions/0087-restores-copies-and-a-nodes-new-authority.md.
//!
//! What it does is [`Keys`], which is one thread's. Its program calls it
//! for each message and whenever a wait ends:
//!
//! - [`service`]: the five phases, the start, and the methods of
//!   `aspis.keys` and `aspis.keys.manage`.
//! - [`decide`]: whether a start finds this machine's own disk (ADR 0087).
//! - [`world`]: the traits for all that is outside.
//! - [`job`]: how the search for a key is asked of a second thread.
//! - [`scheme`]: the signatures.
//!
//! What it holds for one session and never stores is the realm's root key
//! (`aspis.keys.root`).
//!
//! What it stores:
//!
//! - [`slot`]: the genesis slot (ADR 0086, rule 2). It holds the node's
//!   genesis key, a wrapping key for each other key, and what tells this
//!   machine from a copy of its disk.
//! - [`row`]: a row of the key table (ADR 0086, rule 3). Its private key is encrypted under
//!   the row's own wrapping key, so taking that key out of the slot ends
//!   the row's.
//! - [`root`]: the file in which a root key and the emergency secret are
//!   saved, outside the node.
//! - [`emergency`]: the public key that comes from that secret, in the slot.
//! - [`succession`]: the statement by which an operational key names the one
//!   after it.
//! - [`asking`]: what a new operational key says of its own request.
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
//! process can, but in two places that overwrite it themselves: where a root
//! key's file is encrypted and decrypted, and where the emergency secret
//! gives its public key.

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

pub mod asking;
pub mod decide;
pub mod emergency;
pub mod job;
mod octets;
pub mod purpose;
pub mod root;
pub mod row;
pub mod scheme;
pub mod secret;
pub mod service;
pub mod slot;
pub mod succession;
pub mod world;

pub use asking::{Asked, Asking};
pub use emergency::{Emergency, EmergencyDigest, EmergencyKey};
pub use octets::Unknown;
pub use purpose::Purpose;
pub use root::{AboutRoot, FileError, RootFile, RootSecrets};
pub use row::{About, Page, Row, RowError};
pub use scheme::{Composite, Scheme};
pub use secret::{EmergencySecret, PrivateKey, Record, RecoveryKey, WrappingKey};
pub use service::Keys;
pub use slot::{Signs, Slot, SlotError, WrappingKeys};
pub use succession::{EarlierKey, Succession};

/// The rows of the key table.
pub const ROWS: usize = 8;

/// The octets of the arena in which the program's thread that serves has the
/// open keys. Each takes 158,824, and seven are open at the most ([`service`]).
/// The fullest moment is a certificate by the genesis key beside six live ones.
/// In QEMU its blocks reached 1,414,075 octets of a new arena, with all else
/// that the thread holds.
///
/// Changes of keys leave gaps, so that isn't enough for long. **Seven eighths
/// of the arena have room for 200 changes** (`crates/rt/tests/heap_key.rs`),
/// and the last eighth is to spare. A service that runs out ends, and starts
/// again with a new arena.
pub const SERVER_HEAP: usize = 1920 << 10;
/// The octets of the arena of the thread that searches for a key's primes.
pub const SEARCH_HEAP: usize = 256 << 10;

/// The version of the three records that this crate reads and writes.
pub const FORMAT: u16 = 1;
