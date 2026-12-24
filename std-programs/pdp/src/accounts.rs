// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What callers used of the one thread's time (ADR 0092, proposed, rule 12).
//!
//! **All callers together get back one part in [`SHARE`] of the time that
//! passes,** those who used some of it in equal parts. So however many ask the
//! slowest questions without end, a part of the time is left for whoever used
//! little. The kernel hands out waiting calls by priority, and a caller that
//! was told to wait isn't waiting there.

use core::time::Duration;
use std::collections::BTreeMap;

use crate::cost::{ACCOUNT, SHARE};

/// The accounts, by the number that a bind grant has in the server.
#[derive(Clone, Debug, Default)]
pub(crate) struct Accounts {
    /// What each caller used and hasn't got back. Whoever isn't here has
    /// nothing to get back.
    used: BTreeMap<u16, Duration>,
    /// When the last was given back.
    at: Duration,
}

impl Accounts {
    /// Whether this caller may ask now. If not, how long until it may, if
    /// nobody else asks.
    ///
    /// It may if all together used less than [`ACCOUNT`], or if it used less
    /// than its part of that.
    pub(crate) fn look(&mut self, caller: u16, now: Duration) -> Result<(), Duration> {
        self.give_back(now);
        let Some(&own) = self.used.get(&caller) else {
            return Ok(());
        };
        let callers = u32::try_from(self.used.len()).unwrap_or(u32::MAX);
        let all: Duration = self.used.values().sum();
        let part = ACCOUNT / callers;
        if all < ACCOUNT || own < part {
            return Ok(());
        }
        // And a little, so that the next try finds something.
        let more = Duration::from_millis(1);
        let until_all = (all - ACCOUNT + more).saturating_mul(SHARE);
        let until_own = (own - part + more).saturating_mul(SHARE.saturating_mul(callers));
        Err(until_all.min(until_own))
    }

    /// Takes off what a call took, though that was more than there was.
    pub(crate) fn uses(&mut self, caller: u16, time: Duration) {
        if !time.is_zero() {
            let used = self.used.entry(caller).or_default();
            *used = used.saturating_add(time);
        }
    }

    /// Gives back for the time since the last look. Whoever has all of its own
    /// again leaves the rest to the others.
    fn give_back(&mut self, now: Duration) {
        let mut back = now.saturating_sub(self.at) / SHARE;
        self.at = self.at.max(now);
        // Each time but the last, one caller at least is done.
        while let Some(least) = self.used.values().min().copied() {
            let callers = u32::try_from(self.used.len()).unwrap_or(u32::MAX);
            let each = back / callers;
            let part = each.min(least);
            self.used.values_mut().for_each(|used| *used -= part);
            self.used.retain(|_, used| !used.is_zero());
            if each <= least {
                break;
            }
            back = back.saturating_sub(part * callers);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);
    const TICK: Duration = Duration::from_nanos(1);

    #[test]
    fn one_caller() {
        let mut all = Accounts::default();
        assert_eq!(all.look(1, S), Ok(()));
        all.uses(1, ACCOUNT - TICK);
        assert_eq!(all.look(1, S), Ok(()));
        all.uses(1, TICK);
        let after = all.look(1, S).unwrap_err();
        assert!(all.look(1, S + after).is_ok());
        // Ten seconds more than there were.
        all.uses(1, 10 * S);
        let after = all.look(1, S + after).unwrap_err();
        assert!(after > 19 * S && after <= 20 * S + S / 500, "{after:?}");
        // After a long rest it is as at the beginning, and no better.
        assert_eq!(all.look(1, 1_000 * S), Ok(()));
        assert!(all.used.is_empty());
        // The clock doesn't go back, and if it did, nothing would come of it.
        all.uses(1, ACCOUNT + S);
        let after = all.look(1, 1_000 * S).unwrap_err();
        assert_eq!(all.look(1, 900 * S), Err(after));
        assert_eq!(all.look(1, 1_000 * S), Err(after));
    }

    /// What passes is given back once, however many there are, and in equal
    /// parts.
    #[test]
    fn several() {
        let mut all = Accounts::default();
        for (caller, used) in [(1, 1), (2, 5), (3, 9)] {
            all.uses(caller, used * S);
        }
        // Six seconds: one each, and then three for the two that are left.
        all.give_back(12 * S);
        assert_eq!(all.used, BTreeMap::from([(2, 5 * S / 2), (3, 13 * S / 2)]));
        // They have 4 s each. The second is over that, and all are over 8.
        assert_eq!(all.look(2, 12 * S), Ok(()));
        assert_eq!(all.look(1, 12 * S), Ok(()), "it used nothing");
        // Until all are below 8, which comes first here.
        assert_eq!(all.look(3, 12 * S), Err(2 * (S + S / 1_000)));
        assert_eq!(all.look(3, 14 * S), Err(S / 500));
        assert_eq!(all.look(3, 14 * S + S / 500), Ok(()));

        // Until it is below its own part, if that comes first.
        let mut all = Accounts::default();
        all.uses(1, 5 * S);
        all.uses(2, 30 * S);
        assert_eq!(all.look(1, Duration::ZERO), Err(4 * (S + S / 1_000)));
        assert_eq!(all.look(1, 4 * S), Err(S / 250));
        assert_eq!(all.look(1, 4 * S + S / 250), Ok(()));
        assert!(all.look(2, 4 * S + S / 250).is_err());
    }

    /// How often anybody looks changes nothing, but for a rounding to the
    /// disadvantage of who used something.
    #[test]
    fn it_is_the_same_in_many_steps() {
        let mut once = Accounts::default();
        for (caller, used) in [(1, 3), (2, 4), (3, 20)] {
            once.uses(caller, used * S);
        }
        let mut often = once.clone();
        once.give_back(30 * S);
        for n in 1..=30_000 {
            often.give_back(n * S / 1_000);
        }
        for (caller, used) in &once.used {
            let other = often.used[caller];
            assert!(other >= *used && other - *used < S / 1_000, "{other:?}");
        }
        assert_eq!(once.used.len(), often.used.len());
    }
}
