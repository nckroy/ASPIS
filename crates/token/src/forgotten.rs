// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a manager has forgotten of the proofs that it took (ADR 0099, rule
//! 6). It remembers each for a while, so that none counts twice. A date may
//! step back, and a proof that had ended then holds again. So a forgotten
//! proof is refused by its end, whatever the date is.

use crate::date::{MAX_LEEWAY, Now};
use crate::{Kind, Proof, Reason};

/// The date until which a proof that ends at `end` is remembered.
pub(crate) const fn remember_until(end: u64) -> u64 {
    // Both are at most MAX_DATE + 60.
    end + MAX_LEEWAY
}

/// The proofs that a manager can't tell from used ones, because it forgot
/// them or never knew them. [`Checker::proof`](crate::Checker::proof) refuses
/// them all. A manager has one of these beside its memory of proofs, for as
/// long as it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forgotten {
    /// Each proof that is to be remembered until then, or for less.
    until: u64,
}

impl Forgotten {
    /// For a manager that starts at `now`, the first date that it gets. It
    /// doesn't know which proofs were used before, so it takes none that may
    /// have been made by then. A program's new proofs, of the longest life,
    /// are taken once [`MAX_LEEWAY`] and the leeway of `now` are over: 65
    /// seconds, if the clock is sure.
    pub const fn at_start(now: Now) -> Self {
        // A program whose clock was as unsure as may be made it just before,
        // and this clock may be behind.
        let end = now.latest() + MAX_LEEWAY + Kind::Proof.max_life();
        Self {
            until: remember_until(end),
        }
    }

    /// For tests: a manager that never forgot any.
    #[cfg(feature = "testing")]
    pub(crate) const fn nothing() -> Self {
        Self { until: 0 }
    }

    /// Call this whenever a used proof is forgotten. It is best forgotten at
    /// its [`remember_until`](Proof::remember_until), when no honest program
    /// notices. Earlier is safe too: then other proofs that end no later than
    /// this one are refused with it.
    pub fn forget(&mut self, proof: &Proof) {
        self.until = self.until.max(proof.remember_until());
    }

    /// Refuses a proof that ends at `end`, if it may be a forgotten one.
    pub(crate) const fn knows(&self, end: u64) -> Result<(), Reason> {
        if remember_until(end) > self.until {
            Ok(())
        } else {
            Err(Reason::Expired)
        }
    }
}
