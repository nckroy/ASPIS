// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share.
#![allow(dead_code)] // Each test file uses its own part of it.

pub mod model;
#[cfg(feature = "root")]
pub mod roots;
pub mod store;
pub mod world;

use std::{fs, path::PathBuf};

use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_tree::Path;

/// xorshift64*: seeded, so a failure repeats.
pub struct Rng(pub u64);

impl Rng {
    /// The generator of one seeded run.
    pub fn seeded(seed: u64) -> Self {
        Self((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }

    pub fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len() as u64) as usize]
    }

    pub fn shuffle<T>(&mut self, of: &mut [T]) {
        for i in (1..of.len()).rev() {
            of.swap(i, self.below(i as u64 + 1) as usize);
        }
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn octets<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| (self.next() >> 56) as u8)
    }

    pub fn path(&mut self) -> Path {
        Path::new(self.below(16) as u8, self.octets()).unwrap()
    }
}

/// The number of seeded runs: 300 per change, times `KSCHED_RUNS_SCALE` if
/// it is set, as the nightly workflow sets it.
pub fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|s| s.parse::<u64>().ok());
    300 * scale.unwrap_or(1).max(1)
}

/// Reads a file of the repository.
pub fn read(path: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Octets as the golden file writes them.
pub fn octets(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    if let Some(text) = text.strip_prefix("text:") {
        return text.as_bytes().to_vec();
    }
    if let Some(n) = text.strip_prefix("mod251:") {
        return (0..n.parse().unwrap())
            .map(|i: u32| (i % 251) as u8)
            .collect();
    }
    assert!(text.len().is_multiple_of(2) && !text.is_empty(), "{text}");
    let octet = |i| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(octet).collect()
}

pub fn array<const N: usize>(text: &str) -> [u8; N] {
    octets(text).try_into().unwrap()
}

pub fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

/// An ID for tests, under a version 8 authority that `a` picks.
pub fn id(a: u8, sequence: u64, class: Class) -> ObjectId {
    let authority = Uuid::v8_from_hash(&[a; 16]);
    let random = Random::from_octets([a, 2, 3, 4, 5]);
    ObjectId::from_parts(authority, sequence, 1, class, random)
}
