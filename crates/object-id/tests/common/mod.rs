// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a small deterministic generator, so a failure
//! replays, and the repository's paths.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use aspis_object_id::ObjectId;

/// SplitMix64, seeded per test.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    pub fn octets<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        self.fill(&mut out);
        out
    }

    /// An ID of random octets, with a bias towards the edges of each
    /// octet's range, where order and hex digits change.
    pub fn id(&mut self) -> ObjectId {
        let mut o: [u8; 32] = self.octets();
        for b in &mut o {
            match self.below(8) {
                0 => *b = 0x00,
                1 => *b = 0xff,
                2 => *b = [0x09, 0x0a, 0x90, 0x9f, 0xa0, 0xaf][self.below(6) as usize],
                _ => {}
            }
        }
        ObjectId::from_octets(o)
    }
}

/// The repository's `grammars/` directory.
pub fn grammars() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../grammars")
}
