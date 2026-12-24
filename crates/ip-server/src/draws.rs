// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long one try to draw new random octets may take, and how long the
//! worker rests after one in vain.
//!
//! **When the entropy service was started again, a try has to hold a whole
//! bind,** and one that is cut off starts again from nothing. So on a slow
//! machine tries of one length could fail for ever. Each that runs out of time
//! makes the next twice as long, from [`TRY_MS`] to at most [`TRY_MOST_MS`],
//! and one that gives octets sets that back.
//!
//! **A client may wait for a try,** since the worker does nothing else during
//! it. So the rest after one is as long as the try was ([`rest`]), and a
//! client waits for at most half of the time.
//!
//! A bind that takes longer than [`TRY_MOST_MS`] never comes about. Only a
//! bind that goes on over several tries would help then.

/// How long the first try may take, in milliseconds.
pub const TRY_MS: u64 = 1_000;
/// What that grows to.
pub const TRY_MOST_MS: u64 = 4_000;
/// The least rest after a try, in milliseconds.
pub const REST_MS: u64 = 1_000;

/// The limits of the tries, one after the other.
#[derive(Clone, Copy, Debug)]
pub struct Tries {
    least: u64,
    most: u64,
    next: u64,
}

impl Tries {
    /// So many times shorter ones than the constants above say, for a test. 0
    /// counts as 1.
    pub fn divided_by(n: u64) -> Tries {
        let least = TRY_MS / n.max(1);
        Tries {
            least,
            most: TRY_MOST_MS / n.max(1),
            next: least,
        }
    }

    /// How long the next one may take, in milliseconds.
    pub fn limit_ms(&self) -> u64 {
        self.next
    }

    /// One ran out of time. One that failed for another reason changes
    /// nothing: more time wouldn't have helped it.
    pub fn late(&mut self) {
        self.next = self.next.saturating_mul(2).min(self.most);
    }

    /// One gave octets.
    pub fn done(&mut self) {
        self.next = self.least;
    }
}

/// How long to rest after a try that took `took`, if `least` is
/// [`REST_MS`] in the same unit.
pub fn rest(took: u64, least: u64) -> u64 {
    took.max(least)
}
