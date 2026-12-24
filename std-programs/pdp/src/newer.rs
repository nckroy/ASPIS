// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Callers that say they have seen a newer tree than the node's (`min_epoch`;
//! ADR 0092, proposed, rule 12).
//!
//! The replica then looks for a new root at once, in the server's next step.
//! **That such a tree exists is only what the caller says,** and a look can
//! take a second. So each caller that was wrong waits twice as long until it is
//! heard again. That is its own wait, so it can't shut out one that is right.

use core::{num::NonZeroU64, time::Duration};
use std::collections::BTreeMap;

use crate::cost::{NEWER, NEWER_MOST};

/// What a caller asked for last.
#[derive(Clone, Copy, Debug)]
struct Sought {
    /// The epoch that it had seen.
    least: NonZeroU64,
    /// When it is heard again.
    next: Duration,
    /// How long it waits after that.
    wait: Duration,
}

/// Who asked for a newer tree, by the number of its account.
#[derive(Clone, Debug, Default)]
pub(crate) struct Newer {
    by: BTreeMap<u16, Sought>,
    /// When the replica was last made to look, for anybody.
    last: Option<Duration>,
}

impl Newer {
    /// Whether the replica looks now, since this caller has seen `least`, and
    /// the tree here has the epoch `has`. And when the caller is heard again.
    pub(crate) fn asks(
        &mut self,
        caller: u16,
        least: NonZeroU64,
        has: NonZeroU64,
        now: Duration,
    ) -> (bool, Duration) {
        let new = Sought {
            least,
            next: now,
            wait: NEWER,
        };
        let its = self.by.entry(caller).or_insert(new);
        // It was right the last time.
        if its.least <= has {
            *its = new;
        }
        its.least = its.least.max(least);
        if now < its.next {
            return (false, its.next);
        }
        let soonest = self.last.map_or(now, |last| last.saturating_add(NEWER));
        if now < soonest {
            return (false, soonest);
        }
        self.last = Some(now);
        its.next = now.saturating_add(its.wait);
        its.wait = (its.wait * 2).min(NEWER_MOST);
        (true, its.next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn epoch(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }

    #[test]
    fn a_caller_that_is_wrong_waits_longer() {
        let mut newer = Newer::default();
        let mut at = S;
        for wait in [1, 2, 4, 8, 16, 30, 30] {
            let next = at + wait * S;
            assert_eq!(newer.asks(1, NonZeroU64::MAX, epoch(7), at), (true, next));
            // Another epoch changes nothing, and nor does a tree that is
            // still older than that.
            let early = newer.asks(1, epoch(9), epoch(8), next - S / 1_000);
            assert_eq!(early, (false, next));
            at = next;
        }
        // Another caller is heard at once, but not within a second.
        assert_eq!(newer.asks(1, NonZeroU64::MAX, epoch(8), at).0, true);
        assert_eq!(newer.asks(2, epoch(9), epoch(8), at), (false, at + S));
        assert_eq!(
            newer.asks(2, epoch(9), epoch(8), at + S),
            (true, at + 2 * S)
        );
        // The one that was right begins anew.
        assert_eq!(
            newer.asks(2, epoch(10), epoch(8), at + 2 * S),
            (true, at + 4 * S)
        );
        assert_eq!(
            newer.asks(2, epoch(11), epoch(10), at + 3 * S),
            (true, at + 4 * S)
        );
    }
}
