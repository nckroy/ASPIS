// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When a server that leaves calls unanswered has failed. The plan's module
//! docs have the rule ([`crate::plan`], "What the plan ends and starts by
//! itself"), for the asks whether a server still answers and for the
//! watchdog's pets alike.

use core::num::NonZeroU32;

use crate::plan::{ASK_MS, ASKS, HELD_MS, SILENT_TIMES};

/// The calls that a server left unanswered since its last answer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Unanswered {
    /// When the first of the row was given: of those since the boot thread was
    /// last held up.
    since: u64,
    /// How many the row has.
    failed: NonZeroU32,
    /// How many they are in all.
    in_all: NonZeroU32,
}

/// A call that the boot thread gave: at which time, how long after it was due,
/// and the longest that it may take.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Call {
    pub at: u64,
    pub held: u64,
    pub within: u64,
}

impl Unanswered {
    /// Whether the call belongs to the same row as the last one: the boot
    /// thread wasn't held up in between.
    fn goes_on(before: Option<Self>, call: Call) -> Option<Self> {
        before.filter(|_| call.held <= call.within / (ASK_MS / HELD_MS))
    }

    /// When the first call was given of the row that this one belongs to.
    pub fn since(before: Option<Self>, call: Call) -> u64 {
        Self::goes_on(before, call).map_or(call.at, |u| u.since)
    }

    /// The same with this call, which went unanswered too.
    pub fn and(before: Option<Self>, call: Call) -> Self {
        let more = |n: Option<NonZeroU32>| n.map_or(NonZeroU32::MIN, |n| n.saturating_add(1));
        Unanswered {
            since: Self::since(before, call),
            failed: more(Self::goes_on(before, call).map(|u| u.failed)),
            in_all: more(before.map(|u| u.in_all)),
        }
    }

    /// Whether the server has failed by `now`. `limit` is the longest that it
    /// may go without an answer, and each call may take `within`.
    pub fn has_failed(&self, now: u64, limit: u64, within: u64) -> bool {
        // One that failed at once stands for the time until the next.
        let in_all = u64::from(self.in_all.get()).saturating_mul(within);
        in_all >= limit.saturating_mul(SILENT_TIMES)
            || now.saturating_sub(self.since) >= limit && self.failed.get() >= ASKS
    }
}
