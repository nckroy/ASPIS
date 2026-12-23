// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long a run waits, and for how long at most.

use crate::world::SECOND;

const MINUTE: u64 = 60 * SECOND;

/// How often a method that changes something is called at most, where the
/// answer can get lost.
pub(super) const TRIES: u32 = 3;

/// The longest that a run may still take after the first `found`.
const AFTER_FOUND: u64 = 20 * MINUTE;

/// The limits of a run, in nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// The run, from its start to the first `found`. A root key lives no
    /// longer than this, so it can't outlive its run.
    pub run: u64,
    /// The waits for the node's identity and for the authorization service's
    /// start, together.
    pub start: u64,
    /// The wait for public time servers.
    pub network: u64,
    /// A time that is confirmed, and stored.
    pub clock: u64,
    /// Each wait for a key to be found.
    pub key: u64,
    /// Each `found` and each `set_crl`.
    pub commit: u64,
    /// The wait for the authorization service's signature.
    pub signature: u64,
    /// Everything else: one call, or one wait.
    pub call: u64,
    /// A wait ends after this at the latest, and looks again.
    pub wake: u64,
}

impl Limits {
    /// A ceremony's.
    pub const USUAL: Self = Self {
        run: 180 * MINUTE,
        start: 20 * MINUTE,
        network: 5 * MINUTE,
        clock: 3 * MINUTE,
        key: 20 * MINUTE,
        commit: 3 * MINUTE,
        signature: 3 * MINUTE,
        call: MINUTE,
        wake: 5 * SECOND,
    };

    /// All of them a `part`th as long, for tests. A `part` of 0 counts as 1.
    pub const fn divided(self, part: u64) -> Self {
        let part = if part == 0 { 1 } else { part };
        Self {
            run: self.run / part,
            start: self.start / part,
            network: self.network / part,
            clock: self.clock / part,
            key: self.key / part,
            commit: self.commit / part,
            signature: self.signature / part,
            call: self.call / part,
            wake: self.wake / part,
        }
    }

    /// The longest that a run takes from the first `found` on. **It never
    /// turns away from a commit that may have happened,** so from there on the
    /// run's own limit doesn't count, but this one: each `found` with the wait
    /// for what became of it and a rest after it, the wait for the signature,
    /// and three calls that read the signed root and write the results.
    pub const fn after_found(&self) -> u64 {
        TRIES as u64 * (self.commit + self.call + self.wake) + self.signature + 3 * self.call
    }
}

const _: () = assert!(Limits::USUAL.after_found() <= AFTER_FOUND);
