// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process's request IDs (ADR 0071, rule 1; docs/design/
//! call-language.md, "Request IDs").
//!
//! A process has one counter, whichever of its threads and channels makes
//! the call: [`PROCESS`]. `aspis_call::ids::IdSource` is the same source for
//! one owner; this one is shared, without a lock.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::header::RequestId;

/// Where a process's 8-octet ID prefix comes from. It is asked again for
/// each new call, since a process that is named after it starts gets a new
/// prefix. None stops the call, with nothing sent: there is no default,
/// because two processes with one prefix would share IDs.
pub type Prefix = fn() -> Option<[u8; 8]>;

/// A source of request IDs that threads may share: a prefix, then a counter
/// from 1.
#[derive(Debug)]
pub struct Ids(AtomicU64);

/// The process's.
pub static PROCESS: Ids = Ids::new();

impl Default for Ids {
    fn default() -> Self {
        Ids::new()
    }
}

impl Ids {
    pub const fn new() -> Ids {
        Ids(AtomicU64::new(1))
    }

    /// One whose counter has got this far, for tests.
    #[cfg(feature = "testing")]
    pub const fn at(next: u64) -> Ids {
        Ids(AtomicU64::new(next))
    }

    /// A new call's ID. None once the counter is used up: it stops there
    /// rather than wrap, since a server may still remember the first IDs.
    pub fn next(&self, prefix: [u8; 8]) -> Option<RequestId> {
        // Only the numbers matter, and each is given once whatever the order
        // of other memory.
        let mut n = self.0.load(Ordering::Relaxed);
        loop {
            let after = n.checked_add(1)?;
            match self
                .0
                .compare_exchange_weak(n, after, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(now) => n = now,
            }
        }
        let mut id = [0; 16];
        let (p, c) = id.split_at_mut(8);
        p.copy_from_slice(&prefix);
        c.copy_from_slice(&n.to_be_bytes());
        Some(RequestId(id))
    }
}
