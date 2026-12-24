// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When the root server hears that the network can be used, or no longer.
//!
//! **Anybody on the link can change that, as often as they like.** On a link
//! with no router one forged announcement does it, and another undoes it.
//! Each report is a call to the root server, which serves every process with
//! a small share of the processor, and the worker does nothing else during
//! it. So a network must be usable for [`SETTLE_MS`] before it is reported,
//! and after a report nothing more is said for [`GAP_MS`]. Then only how it
//! is by that time is said.

use aspis_call::limits::Timing;

/// How long the network must be usable before that is reported.
pub const SETTLE_MS: u64 = 1_000;
/// The least time from the end of one report to the next.
pub const GAP_MS: u64 = 5_000;

/// What the root server has heard, and when it may hear more. Times are the
/// clock's counts.
#[derive(Clone, Debug)]
pub struct Reports {
    settle: u64,
    gap: u64,
    usable: bool,
    /// When it became so.
    since: u64,
    /// What it was told last.
    told: Option<bool>,
    /// Nothing is said before this.
    next: u64,
}

impl Reports {
    /// Nothing was said yet, and the network isn't usable. That is the first
    /// report, which is due at once.
    pub fn new(timing: &Timing) -> Reports {
        Reports {
            settle: timing.counts(SETTLE_MS * 1_000_000),
            gap: timing.counts(GAP_MS * 1_000_000),
            usable: false,
            since: 0,
            told: None,
            next: 0,
        }
    }

    /// Notes how the network is.
    pub fn is(&mut self, usable: bool, now: u64) {
        if self.usable != usable {
            self.usable = usable;
            self.since = now;
        }
    }

    /// When the next report is due. None if there is nothing to say.
    pub fn due(&self) -> Option<u64> {
        let settle = if self.usable { self.settle } else { 0 };
        let settled = self.since.saturating_add(settle);
        (self.told != Some(self.usable)).then_some(settled.max(self.next))
    }

    /// What to report, if a report is due.
    pub fn take(&self, now: u64) -> Option<bool> {
        self.due()
            .is_some_and(|at| at <= now)
            .then_some(self.usable)
    }

    /// A report of `usable` ended at `now`. If the root server didn't take
    /// it, it is due again after the same time.
    pub fn sent(&mut self, usable: bool, taken: bool, now: u64) {
        let first = self.told.is_none();
        if taken {
            self.told = Some(usable);
        }
        // The first one is the server's own, and says nothing of the link.
        if !(first && taken) {
            self.next = now.saturating_add(self.gap);
        }
    }
}
