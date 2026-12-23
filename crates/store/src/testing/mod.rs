// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the crate's tests and the fuzz gate share. It needs std, and
//! panics when what it is asked to check is wrong.
//!
//! - [`disk`]: a simulated disk that loses, tears and reorders writes that
//!   were not flushed.
//! - [`keys`]: the test volumes' key, their lock, and seeded prefixes.
//! - [`ledger`]: every number that a block was sealed with.
//! - [`scan`]: the same numbers, and every block's kind, from the disk.
//! - [`roundtrip`]: that an accepted block encodes again to its octets.
//! - [`rig`]: memory for a volume, a reference model of a tree with seeded
//!   changes to both, and an audit of a mounted volume.
//! - [`objects`]: a reference model of a volume's objects, seeded calls on
//!   both, and a check of a mounted volume.
//! - [`samples`]: a sound block of every kind.
//! - [`plant`]: volumes that no honest writer makes, sealed with the test
//!   key.

pub mod disk;
pub mod keys;
pub mod ledger;
pub mod objects;
pub mod plant;
pub mod rig;
pub mod roundtrip;
pub mod samples;
pub mod scan;

pub use disk::{Image, Loss, SimDisk};
pub use keys::{KEY, LOCK, Seeded, format, mount, numbers, restart};
pub use objects::{Committed, Model, Op, Shape, Workload};
pub use rig::{Audit, Held, Room, TreeModel, audit};

/// A small seeded generator (SplitMix64), the same on every host.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// The generator of this seed.
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next 64 bits.
    pub fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n`, which isn't 0.
    pub fn below(&mut self, n: u64) -> u64 {
        self.draw() % n
    }

    /// True once in `n` times.
    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    /// Fills `out`.
    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let octets = self.draw().to_be_bytes();
            chunk.copy_from_slice(&octets[..chunk.len()]);
        }
    }
}

/// Whether a volume makes a checkpoint before a step that needs none, so
/// that a crash can find the volume between any two steps.
#[derive(Clone, Debug)]
pub enum Forced {
    /// Only when there are too few free blocks.
    Never,
    /// Before every step.
    Always,
    /// Before one in so many steps, by this generator.
    OneIn(u64, Rng),
}

impl Forced {
    pub(crate) fn now(&mut self) -> bool {
        match self {
            Self::Never => false,
            Self::Always => true,
            Self::OneIn(n, rng) => rng.one_in(*n),
        }
    }
}

/// `n` seeded runs, times `KSCHED_RUNS_SCALE`, which the nightly sets for
/// every crate's seeded tests.
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}
