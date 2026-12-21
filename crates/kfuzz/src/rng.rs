// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The generator's numbers: SplitMix64 (Steele, Lea and Flood, "Fast
//! splittable pseudorandom number generators", 2014), which is small, needs
//! no tables and gives the same numbers on every target. Nothing secret
//! comes from it.

/// SplitMix64's output function.
const fn finish(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// SplitMix64's increment.
const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

/// One number from two, such that neither near seeds nor near indexes give
/// related streams.
pub const fn mix(a: u64, b: u64) -> u64 {
    finish(finish(a.wrapping_add(GAMMA)) ^ b.wrapping_mul(GAMMA))
}

/// The seed of run `i` of the night whose seed is `night`. Nights are
/// numbered one after another, so a plain sum would give two nights in a
/// row the same runs.
pub const fn sub_seed(night: u64, i: u64) -> u64 {
    mix(night, i)
}

/// A stream of numbers.
#[derive(Clone, Copy, Debug)]
pub struct Rng(u64);

impl Rng {
    pub const fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    /// The next number.
    pub const fn word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(GAMMA);
        finish(self.0)
    }

    /// A number below `n`, or 0 when `n` is 0. The bias, under `n / 2^64`,
    /// doesn't matter here.
    pub const fn below(&mut self, n: u64) -> u64 {
        ((self.word() as u128 * n as u128) >> 64) as u64
    }

    /// A number from `lo` to `hi`, both included.
    pub const fn range(&mut self, lo: u64, hi: u64) -> u64 {
        match hi.saturating_sub(lo).checked_add(1) {
            Some(n) => lo.wrapping_add(self.below(n)),
            None => self.word(),
        }
    }

    /// True `num` times in `den`.
    pub const fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    /// One of `s`, unless it is empty.
    pub fn pick<'a, T>(&mut self, s: &'a [T]) -> Option<&'a T> {
        s.get(self.below(s.len() as u64) as usize)
    }
}

/// Numbers where limits and encodings change: the sizes, counts and bounds
/// the kernel's argument checks use, and their neighbors.
const EDGES: &[u64] = &[
    0,
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    10,
    12,
    16,
    31,
    32,
    47,
    48,
    63,
    64,
    127,
    128,
    255,
    256,
    511,
    512,
    960,
    1023,
    1024,
    4095,
    4096,
    0xffff,
    0x1_0000,
    1 << 26,
    0xffff_ffff,
    1 << 32,
    1 << 36,
    1 << 44,
    1 << 47,
    0xffff_ffff_f000,
    1 << 48,
    1 << 58,
    1 << 62,
    1 << 63,
    u64::MAX - 4095,
    u64::MAX - 1,
    u64::MAX,
];

/// A number likely to be a limit, near one, or of any size.
pub fn interesting(rng: &mut Rng) -> u64 {
    let edge = rng.pick(EDGES).copied().unwrap_or(0);
    match rng.below(8) {
        0..=3 => edge,
        4 => edge.wrapping_add(rng.range(1, 8)),
        5 => edge.wrapping_sub(rng.range(1, 8)),
        // Every length of number equally often.
        _ => rng.word() >> rng.below(64),
    }
}
