// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis-crypto`'s Argon2id against rust-argon2, which was written apart
//! from RustCrypto's (ADR 0069, rule 8). It isn't part of
//! `crypto-differential`: libcrux, its oracle, has no Argon2, and a
//! derivation is too slow for a fuzz target.

use argon2::{Config, ThreadMode, Variant, Version, hash_raw};
use aspis_crypto::argon2::{Cost, KEY_LEN, Memory, derive};
use fuzz_gate::generate::SplitMix64;

/// 48 inputs from a fixed seed, at 8 to 263 KiB and 1 to 4 passes. The real
/// cost is held to OpenSSL's tag, in aspis-crypto's own tests.
#[test]
fn both_give_the_same_key_at_small_costs() {
    let mut random = SplitMix64(0x9106);
    let mut below = |n: u64| (random.next_u64() % n) as u32;
    for n in 0..48u32 {
        // Lengths around BLAKE2b's block of 128 octets come up too.
        let len = [below(200), 126 + below(5), n][n as usize % 3] as usize;
        let passphrase: Vec<u8> = (0..len).map(|_| below(256) as u8).collect();
        let salt: [u8; 16] = std::array::from_fn(|_| below(256) as u8);
        let (memory_kib, passes) = (8 + below(256), 1 + below(4));
        let config = Config {
            variant: Variant::Argon2id,
            version: Version::Version13,
            mem_cost: memory_kib,
            time_cost: passes,
            lanes: 1,
            thread_mode: ThreadMode::Sequential,
            secret: &[],
            ad: &[],
            hash_length: KEY_LEN as u32,
        };
        let theirs = hash_raw(&passphrase, &salt, &config).unwrap();
        let cost = Cost::new(memory_kib, passes).unwrap();
        let mut memory = Memory::new(cost).unwrap();
        let ours = derive(&passphrase, &salt, cost, &mut memory).unwrap();
        assert_eq!(
            ours.as_bytes()[..],
            theirs,
            "case {n}: {len} octets, {memory_kib} KiB, {passes} passes"
        );
    }
}
