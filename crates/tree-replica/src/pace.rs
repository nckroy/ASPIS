// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When to ask again.

use crate::source::{SECOND, Time};

/// When the owner should call `step` again. It may call sooner, and it does
/// when the service's eventcount advances.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Next {
    /// At once: there is more to read.
    Now,
    /// At this time.
    At(Time),
}

/// **Nothing may be decided now.** The tree, or the root, hasn't been
/// confirmed for as long as the realm allows, or it can't be trusted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stale {
    /// The time to the replica's next try, 1,000 to 30,000 ms (ADR 0065,
    /// rule 7).
    pub retry_after_ms: u32,
}

const MS: u64 = SECOND / 1000;
/// The shortest and the longest wait after a failure, in milliseconds.
const SHORTEST: u64 = 1_000;
const LONGEST: u64 = 30_000;

/// A wait between tries that doubles from 1 s to 30 s, with up to a quarter
/// more at random, so that many replicas don't come at one time.
#[derive(Clone, Debug)]
pub(crate) struct Pace {
    /// The next try.
    pub at: Time,
    /// The last wait without the random part, in milliseconds. 0 after a
    /// success.
    wait: u64,
    random: u64,
}

impl Pace {
    /// A try at once. `seed` is any number that differs between replicas.
    pub const fn new(seed: u64) -> Self {
        Self {
            at: Time(0),
            wait: 0,
            // Small seeds must not begin alike.
            random: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
        }
    }

    pub fn is_due(&self, now: Time) -> bool {
        now >= self.at
    }

    pub fn failed(&mut self, now: Time) {
        self.wait = (self.wait * 2).clamp(SHORTEST, LONGEST * 4 / 5);
        // xorshift64. It decides nothing but a wait.
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        let more = (self.random >> 16) % (self.wait / 4 + 1);
        self.at = now.after((self.wait + more) * MS);
    }

    /// It went well, and the next try is so much later.
    pub fn done(&mut self, now: Time, later: u64) {
        self.wait = 0;
        self.at = now.after(later);
    }

    /// The next try is due at once.
    pub fn hurry(&mut self) {
        self.at = Time(0);
    }
}

impl Next {
    /// What a client is told to wait.
    pub(crate) fn stale(self, now: Time) -> Stale {
        let ms = match self {
            Self::Now => 0,
            Self::At(at) => at.since(now).div_ceil(MS),
        };
        Stale {
            retry_after_ms: ms.clamp(SHORTEST, LONGEST) as u32,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn waits_double_from_one_second_to_thirty() {
        let mut different = false;
        for seed in 0..200 {
            let mut pace = Pace::new(seed);
            let mut now = Time(5 * SECOND);
            assert!(pace.is_due(now));
            for least in [1_000, 2_000, 4_000, 8_000, 16_000, 24_000, 24_000] {
                pace.failed(now);
                let wait = pace.at.since(now) / MS;
                assert!((least..=least * 5 / 4).contains(&wait), "{wait}");
                different |= wait != least;
                assert!(!pace.is_due(Time(pace.at.0 - 1)) && pace.is_due(pace.at));
                let told = Next::At(pace.at).stale(now).retry_after_ms;
                assert_eq!(u64::from(told), wait);
                now = pace.at;
            }
            pace.done(now, 30 * SECOND);
            assert_eq!(pace.at.since(now), 30 * SECOND);
            pace.failed(now);
            assert!(pace.at.since(now) <= SECOND * 5 / 4);
        }
        assert!(different);
        // What is due, or far away, is told within the bounds.
        assert_eq!(Next::Now.stale(Time(0)).retry_after_ms, 1_000);
        let far = Next::At(Time(90 * SECOND));
        assert_eq!(far.stale(Time(0)).retry_after_ms, 30_000);
        assert_eq!(far.stale(Time(91 * SECOND)).retry_after_ms, 1_000);
    }
}
