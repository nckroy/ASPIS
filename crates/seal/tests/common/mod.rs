// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: the golden octets, which `data/golden.py` works out
//! apart from the crate, and a small random sequence.

#![allow(dead_code)]

use aspis_seal::{DataKey, Error, Next, Nonce, Salt, SealCost, Step, UnlockKey, WrappingKey};

/// The golden octets called `name`.
pub fn golden(name: &str) -> Vec<u8> {
    named(include_str!("../data/golden.txt"), name)
}

/// The octets called `name` in the lines of a golden file.
pub fn named(text: &str, name: &str) -> Vec<u8> {
    let hex = text
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no golden {name}"));
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Golden octets of a fixed length.
pub fn array<const N: usize>(name: &str) -> [u8; N] {
    golden(name).try_into().unwrap()
}

/// A golden number.
pub fn number(name: &str) -> u32 {
    u32::from_be_bytes(array(name))
}

pub fn salt(n: u8) -> Salt {
    Salt::new([n; 16]).unwrap()
}

pub fn step(n: u8) -> Step {
    Step::new([n; 16]).unwrap()
}

pub fn nonce(n: u8) -> Nonce {
    Nonce::new([n; 12]).unwrap()
}

pub fn data_key(n: u8) -> DataKey {
    DataKey::new(&[n; 32]).unwrap()
}

pub fn wrapping_key(n: u8) -> WrappingKey {
    WrappingKey::new(&[n; 32]).unwrap()
}

/// An unlock key at the weak cost of tests.
pub fn weak_unlock_key(passphrase: &[u8], salt: &Salt) -> Result<UnlockKey, Error> {
    let cost = SealCost::weak_for_tests();
    UnlockKey::derive(passphrase, salt, cost, &mut cost.reserve()?)
}

/// The next envelope of an unlock key at the weak cost of tests.
pub fn weak_next(passphrase: &[u8], salt: Salt, step: Step) -> Next {
    let unlock = weak_unlock_key(passphrase, &salt).unwrap();
    Next::new(&unlock, SealCost::weak_for_tests(), salt, step)
}

/// SplitMix64: a fixed sequence for each seed.
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}
