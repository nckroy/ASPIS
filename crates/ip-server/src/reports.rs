// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When the root server hears that the network can be used, or no longer.
//!
//! **Anybody on the link can change that, as often as they like.** On a link
//! with no router one forged announcement does it, and another undoes it.
//! Each report is a call to the root server, which serves every process with
//! a small share of the processor, and the worker does nothing else during
//! it. So a network must be usable for [`SETTLE_MS`] before it is reported,
//! and after a report nothing more is said for a while. Then only how it is
//! by that time is said.
//!
//! **That gap grows while the network comes and goes:** it is [`GAP_MS`] at
//! first, and each report that takes the last one back doubles it, up to
//! [`GAP_MOST_MS`]. Once the network has stayed as it is for that long, it
//! starts at [`GAP_MS`] again. So a link that changes all the time is about
//! six reports an hour. The price is that the root server can hear up to
//! [`GAP_MOST_MS`] late how the network is. The clients don't wait for it.

use aspis_call::limits::Timing;

/// How long the network must be usable before that is reported.
pub const SETTLE_MS: u64 = 1_000;
/// The least time from the end of one report to the next.
pub const GAP_MS: u64 = 5_000;
/// What that grows to, and how long the network must have stayed as it is
/// before it is [`GAP_MS`] again.
pub const GAP_MOST_MS: u64 = 600_000;

/// What the root server has heard, and when it may hear more. Times are the
/// clock's counts.
#[derive(Clone, Debug)]
pub struct Reports {
    settle: u64,
    least: u64,
    most: u64,
    /// How many reports took the one before back, since the network was last
    /// left alone for `most`.
    back: u32,
    /// When the last report ended that has a gap after it.
    last: Option<u64>,
    usable: bool,
    /// When it became so.
    since: u64,
    /// What it was told last.
    told: Option<bool>,
}

impl Reports {
    /// Nothing was said yet, and the network isn't usable. That is the first
    /// report, which is due at once.
    pub fn new(timing: &Timing) -> Reports {
        Reports {
            settle: timing.counts(SETTLE_MS * 1_000_000),
            least: timing.counts(GAP_MS * 1_000_000),
            most: timing.counts(GAP_MOST_MS * 1_000_000),
            back: 0,
            last: None,
            usable: false,
            since: 0,
            told: None,
        }
    }

    /// Notes how the network is.
    pub fn is(&mut self, usable: bool, now: u64) {
        if self.usable != usable {
            if now.saturating_sub(self.since) >= self.most {
                self.back = 0;
            }
            self.usable = usable;
            self.since = now;
        }
    }

    /// The least time after `last`: `least` once, and then twice as much each
    /// time.
    fn gap(&self) -> u64 {
        let times = 1u64.checked_shl(self.back.saturating_sub(1));
        self.least
            .saturating_mul(times.unwrap_or(u64::MAX))
            .min(self.most)
    }

    /// When the next report is due. None if there is nothing to say.
    pub fn due(&self) -> Option<u64> {
        let settle = if self.usable { self.settle } else { 0 };
        let settled = self.since.saturating_add(settle);
        let next = self.last.map_or(0, |at| at.saturating_add(self.gap()));
        (self.told != Some(self.usable)).then_some(settled.max(next))
    }

    /// What to report, if a report is due.
    pub fn take(&self, now: u64) -> Option<bool> {
        self.due()
            .is_some_and(|at| at <= now)
            .then_some(self.usable)
    }

    /// A report of `usable` ended at `now`. If the root server didn't take
    /// it, it is due again after the same gap.
    pub fn sent(&mut self, usable: bool, taken: bool, now: u64) {
        let first = self.told.is_none();
        if taken {
            self.told = Some(usable);
        }
        // The first one is the server's own, and says nothing of the link.
        if !(first && taken) {
            self.last = Some(now);
            self.back = self.back.saturating_add(u32::from(taken));
        }
    }
}
