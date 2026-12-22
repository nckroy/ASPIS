// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share.
#![allow(dead_code)] // Each test file uses its own part of it.

pub mod check;
pub mod full;
pub mod lives;
pub mod model;
pub mod papers;
pub mod records;
pub mod shop;
pub mod sim;

use std::time::{Duration, Instant};

/// xorshift64*: seeded, so a failure repeats.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        // Neighbors must not begin alike.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Self((z ^ (z >> 31)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }

    /// Whether something that happens `n` times in 100 happens.
    pub fn percent(&mut self, n: u64) -> bool {
        self.below(100) < n
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = (self.next() >> 32) as u8;
        }
    }

    pub fn pick<'a, T>(&mut self, of: &'a [T]) -> Option<&'a T> {
        if of.is_empty() {
            return None;
        }
        of.get(self.below(of.len() as u64) as usize)
    }
}

/// `n` runs per change, times `AUTHZ_RUNS_SCALE`, or `KSCHED_RUNS_SCALE` as
/// the nightly workflow sets it for every crate.
pub fn runs(n: u64) -> u64 {
    let of = |name| std::env::var(name).ok()?.parse::<u64>().ok();
    let scale = of("AUTHZ_RUNS_SCALE").or_else(|| of("KSCHED_RUNS_SCALE"));
    n.saturating_mul(scale.unwrap_or(1).max(1))
}

/// The end of every loop of a test: so many steps, or so long.
pub struct Bound {
    left: u32,
    until: Instant,
}

impl Bound {
    pub fn new(steps: u32, seconds: u64) -> Self {
        Self {
            left: steps,
            until: Instant::now() + Duration::from_secs(seconds),
        }
    }

    #[track_caller]
    pub fn step(&mut self) {
        assert!(self.left > 0, "a loop took too many steps");
        assert!(Instant::now() < self.until, "a loop took too long");
        self.left -= 1;
    }
}
