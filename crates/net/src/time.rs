// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Times, limits and random numbers. Time is a count of the node's counter,
//! and a caller gives it, as it gives the randomness.

use aspis_crypto::hash::Sha3_256;

/// How many counts a second has.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock(u64);

impl Clock {
    /// A counter with `counts` counts a second. One that stands still would
    /// make every wait endless, so it has at least 1.
    pub(crate) fn new(counts: u64) -> Self {
        Self(counts.max(1))
    }

    pub(crate) fn seconds(self, n: u64) -> u64 {
        self.0.saturating_mul(n)
    }

    /// Rounded up, so that a wait is never short.
    pub(crate) fn millis(self, n: u64) -> u64 {
        // Two values below 2^64 multiply within 128 bits.
        let counts = (u128::from(self.0) * u128::from(n)).div_ceil(1000);
        u64::try_from(counts).unwrap_or(u64::MAX)
    }

    /// So many counts in hundredths of a second, rounded down.
    pub(crate) fn hundredths(self, counts: u64) -> u64 {
        let hundredths = u128::from(counts) * 100 / u128::from(self.0);
        u64::try_from(hundredths).unwrap_or(u64::MAX)
    }
}

/// At most `N` of something in any stretch of time of one length: it keeps
/// the times of the last `N`.
#[derive(Clone, Debug)]
pub(crate) struct Limit<const N: usize> {
    times: [Option<u64>; N],
    /// The place of the earliest.
    first: usize,
}

impl<const N: usize> Limit<N> {
    pub(crate) const fn new() -> Self {
        Self {
            times: [None; N],
            first: 0,
        }
    }

    /// When the next may go: 0 if one may always go.
    pub(crate) fn ready(&self, within: u64) -> u64 {
        let earliest = self.times.get(self.first).copied().flatten();
        earliest.map_or(0, |at| at.saturating_add(within))
    }

    /// How many may go now.
    pub(crate) fn left(&self, now: u64, within: u64) -> usize {
        let over = |at: &Option<u64>| at.is_none_or(|at| at.saturating_add(within) <= now);
        self.times.iter().filter(|at| over(at)).count()
    }

    /// Counts one that goes now, in the place of the earliest.
    pub(crate) fn take(&mut self, now: u64) {
        if let Some(place) = self.times.get_mut(self.first) {
            *place = Some(now);
            self.first = (self.first + 1) % N;
        }
    }

    /// Counts one if it may go now, but for the last `kept`, and says so.
    pub(crate) fn allow(&mut self, now: u64, within: u64, kept: usize) -> bool {
        let may = self.left(now, within) > kept;
        if may {
            self.take(now);
        }
        may
    }
}

/// Random numbers from the 32 octets that a caller gave: SHA3-256 of them
/// and a number that goes up. So any count of numbers can come from them.
pub(crate) struct Random<'a> {
    seed: &'a [u8; 32],
    drawn: u32,
}

impl<'a> Random<'a> {
    pub(crate) const fn new(seed: &'a [u8; 32]) -> Self {
        Self { seed, drawn: 0 }
    }

    pub(crate) fn octets(&mut self) -> [u8; 8] {
        let mut hash = Sha3_256::new();
        hash.update(b"aspis-net random");
        hash.update(self.seed);
        hash.update(&self.drawn.to_be_bytes());
        self.drawn = self.drawn.wrapping_add(1);
        let [a, b, c, d, e, f, g, h, ..] = hash.finalize();
        [a, b, c, d, e, f, g, h]
    }

    /// A number from 0 to `most`. Its bias, under 1 in 2^64 for each value,
    /// doesn't matter for a delay.
    pub(crate) fn up_to(&mut self, most: u64) -> u64 {
        let n = u128::from(u64::from_be_bytes(self.octets()));
        // Under 2^64 times 2^64, so its upper half is at most `most`.
        ((n * (u128::from(most) + 1)) >> 64) as u64
    }
}
