// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service's side of its two servers: [`Stored`] is
//! [`aspis_keys::world::Storage`] over sessions with the storage server, and
//! [`Drawn`] is [`aspis_keys::world::Entropy`] over one with the entropy
//! service (ADR 0086, rule 13; C25). And its side of its clients: [`wire`]
//! has the handlers. The program joins them with its clock, its other thread
//! and its log.
//!
//! **Each call has its own limit,** which the key service computes. It is
//! made apart from the request that the thread serves, so a client's hurry
//! can't leave a change half known.
//!
//! **An answer that got lost is an unknown outcome.** A change is said not to
//! be made only when the storage server says so, or when the kernel says that
//! the server never got the message. The runtime keeps that apart through its
//! own retries (ADR 0071, rule 3).
//!
//! **A server that started again** ended every session. The next call binds
//! another through the grant. A call that finds its session ended, and that
//! can't have run, is made once more on the new one. No other failure is
//! tried again here: the key service has its own rule for when to.
//!
//! **Secrets.** The slot's pieces and the entropy service's octets go through
//! message buffers in the open. After each, the session's copy and the
//! thread's IPC buffer are cleared. The stack is the program's to clear: it
//! passes a function that does, which runs after each piece. The storage
//! server and the disk's driver have the slot in the open too, and so has the
//! disk.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod drawn;
mod link;
mod mapped;
mod stored;
pub mod wire;

pub use drawn::{Drawn, NOT_KNOWN};
pub use link::now;
pub use mapped::Mapped;
pub use stored::{Clear, Grants, Page, Stored, TABLE_LEN};
