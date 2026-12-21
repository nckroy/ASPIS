// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: octets of noise, and an executor whose windows and
//! clock are at fixed places.

#![allow(dead_code)]

use aspis_kfuzz::pool::{WINDOW_BYTES, Window};
use aspis_kfuzz::program::{Env, HEADER_BYTES, Program, RECORD_BYTES};
use aspis_kfuzz::rng::Rng;

pub fn noise_bytes(rng: &mut Rng, n: usize) -> Vec<u8> {
    (0..n).map(|_| rng.word() as u8).collect()
}

/// The records in a program's octets.
pub fn records_mut(b: &mut [u8]) -> &mut [[u8; RECORD_BYTES]] {
    b[HEADER_BYTES..].as_chunks_mut().0
}

pub fn encoded(p: &Program) -> Vec<u8> {
    let mut b = vec![0; p.encoded_len()];
    assert_eq!(p.encode(&mut b), Some(b.len()));
    b
}

/// The virtual count, which is also how many microseconds have passed.
pub const NOW: u64 = 1_000_000_000;
/// Where the first window is. Each is this far from the next.
pub const WINDOWS_AT: u64 = 0x1000_0000;

pub struct At;

impl Env for At {
    fn page(&self, w: Window, offset: u64) -> u64 {
        assert!(offset < WINDOW_BYTES);
        WINDOWS_AT * (1 + w as u64) + offset
    }

    fn deadline(&self, us: u64) -> u64 {
        NOW + us
    }
}
