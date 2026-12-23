// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random choices for the seeded tests, which are the same for each seed.

use super::card::{INFO, Lie, OPEN, RECEIVE, SEND, SENT};

/// A random number generator (SplitMix64).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Below `n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }

    /// Once in `n` times.
    pub fn once_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

impl Lie {
    /// One that can't be true, whatever the driver's slots are. What may be
    /// true is no lie that anybody could see.
    pub fn any(rng: &mut Rng) -> Lie {
        let none = rng.of(&[128, 200, u16::MAX]);
        let some = rng.below(33) as u16;
        let short = rng.of(&[0, 13]);
        let long = rng.of(&[1_515, 2_049, u16::MAX]);
        let method = rng.of(&[OPEN, INFO, RECEIVE, SEND, SENT]);
        match rng.below(18) {
            0 => Lie::Slots(0, some),
            1 => Lie::Slots(some, none),
            2 => Lie::ShortMemory,
            3 => Lie::ReadOnly,
            4 => Lie::OtherMemory,
            5 => Lie::OtherEvents,
            6 => Lie::NoCapabilities,
            7 => Lie::MaxFrame(rng.of(&[0, 13, 2_049, u16::MAX])),
            8 => Lie::Closed,
            9 => Lie::Frame(none, 60),
            10 => Lie::Frame(some, short),
            11 => Lie::Frame(some, long),
            12 => Lie::Twice,
            13 => Lie::Free(none),
            14 => Lie::FreeTwice,
            15 => Lie::Taken(1 + some),
            16 => Lie::Error(method, 1 + rng.below(3) as u16),
            _ => Lie::Garbage(method),
        }
    }
}

pub fn number(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

/// How many times as many seeds as for a change.
pub fn scale() -> u64 {
    number("KSCHED_RUNS_SCALE").unwrap_or(1).max(1)
}

/// Says which seed failed.
pub struct Named(pub u64);

impl Drop for Named {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("the failure is IP_SERVER_SEED={}", self.0);
        }
    }
}
