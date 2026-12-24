// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How often something was done lately.

use crate::limits::Rate;

/// Counts against a [`Rate`], in one number: when all that was done so far is
/// used up, in nanoseconds. A burst is how far that may lie ahead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Meter(u64);

impl Meter {
    /// How long until `n` more may be done, 0 if they may be now. `n` is at
    /// most the burst.
    pub(crate) fn wait(self, now: u64, n: u32, rate: Rate) -> u64 {
        let ahead = u64::from(rate.burst).saturating_mul(rate.each());
        self.with(now, n, rate)
            .saturating_sub(now)
            .saturating_sub(ahead)
    }

    pub(crate) fn count(&mut self, now: u64, n: u32, rate: Rate) {
        self.0 = self.with(now, n, rate);
    }

    fn with(self, now: u64, n: u32, rate: Rate) -> u64 {
        let more = u64::from(n).saturating_mul(rate.each());
        self.0.max(now).saturating_add(more)
    }
}
