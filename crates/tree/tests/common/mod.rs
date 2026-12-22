// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share.
#![allow(dead_code)] // Each test file uses its own part of it.

pub mod model;

use std::{fs, path::PathBuf};

use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_tree::Path;

/// xorshift64*: seeded, so a failure repeats.
pub struct Rng(pub u64);

impl Rng {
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

/// Reads a file of the repository.
pub fn read(path: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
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
