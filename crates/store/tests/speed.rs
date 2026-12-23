// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a page's encryption costs, beside the SHA3-256 checksum that it took
//! the place of (ADR 0077, Consequences).
//!
//! It is a report, not a gate, and it says nothing of a Raspberry Pi 4: run
//! it by name, on a quiet machine, once in each of two profiles of the root
//! `Cargo.toml`. `speed-s` is the profile that user programs are built with,
//! for size. `speed-3` has the ciphers' and the hash's crates at
//! `opt-level = 3`. The flags are for the code that ships, in place of what
//! a host's processor has instructions for:
//!
//! ```text
//! export RUSTFLAGS='--cfg keccak_backend="soft" --cfg poly1305_backend="soft"'
//! for p in speed-s speed-3; do
//!     cargo test --locked --profile $p -p aspis-store --test speed -- --ignored --nocapture
//! done
//! ```
//!
//! **`speed-3` alone changes little.** The four crates' code is generic, so
//! it is compiled where `aspis-crypto` uses it, at that crate's level. To
//! see what a build for speed gives, add
//! `--config profile.speed-3.package.aspis-crypto.opt-level=3`.

use std::{hint::black_box, time::Instant};

use aspis_crypto::{
    aead::ChaCha20Poly1305Key,
    hash::{Sha3_256, sha3_256},
};
use aspis_store::{
    BLOCK_SIZE, Block,
    format::pointer::Pointer,
    testing::{
        KEY,
        samples::{self, a},
    },
};

const ROUNDS: usize = 41;
const PAGES: usize = 500;
/// The page's offset, address and birth.
const OFFSET: u64 = 7;
const PLACE: (u64, u64) = (300, 5);

/// What was hashed before a page, and is bound to it now.
fn bound() -> [u8; 80] {
    let mut out = [0; 80];
    out[..16].copy_from_slice(b"aspis-store-data");
    out[16..32].copy_from_slice(samples::UUID.as_octets());
    out[32..64].copy_from_slice(a().as_octets());
    out[64..72].copy_from_slice(&OFFSET.to_be_bytes());
    out[72..].copy_from_slice(&PLACE.1.to_be_bytes());
    out
}

/// The checksum as it was: one pass of SHA3-256.
fn hash(bound: &[u8; 80], page: &[u8; BLOCK_SIZE]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(bound);
    h.update(page);
    h.finalize()
}

/// What the store does to a page: the block's key, and one pass of
/// ChaCha20-Poly1305 in place.
fn seal(number: &[u8; 16], bound: &[u8; 80], page: &mut [u8; BLOCK_SIZE]) -> [u8; 16] {
    let mut of = [0; 72];
    of[..16].copy_from_slice(b"aspis-store-key1");
    of[16..48].copy_from_slice(&KEY);
    of[48..64].copy_from_slice(number);
    of[64..].copy_from_slice(&PLACE.0.to_be_bytes());
    let key = ChaCha20Poly1305Key::from_bytes(&sha3_256(&of));
    key.seal_in_place(&[0; 12], bound, page).expect("a page")
}

/// Runs `each` for so many pages in so many rounds, and prints the time of
/// one page: the middle round's, the fastest's and the slowest's.
fn time(what: &str, mut each: impl FnMut(usize)) {
    for page in 0..PAGES {
        each(page);
    }
    let mut rounds: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let start = Instant::now();
            for page in 0..PAGES {
                each(page);
            }
            start.elapsed().as_secs_f64() * 1e6 / PAGES as f64
        })
        .collect();
    rounds.sort_by(f64::total_cmp);
    let (low, middle, high) = (rounds[0], rounds[ROUNDS / 2], rounds[ROUNDS - 1]);
    println!("  {what:<36} {middle:5.2} µs ({low:.2} to {high:.2})");
}

#[test]
#[ignore = "a report of times: run it by name, in its two profiles"]
fn a_page_of_4_kib() {
    let exe = std::env::current_exe().expect("a path");
    let of = |name: &&str| exe.iter().any(|part| part == *name);
    let profile = ["speed-s", "speed-3"].into_iter().find(of);
    let profile = profile.expect("the profile speed-s or speed-3");
    let flags = option_env!("RUSTFLAGS").unwrap_or("");
    assert!(
        flags.contains("keccak_backend=\"soft\"") && flags.contains("poly1305_backend=\"soft\""),
        "without the flags that this file's first lines have, it isn't the code that ships"
    );

    let bound = bound();
    let open = Block(std::array::from_fn(|i| (i * 7) as u8));
    // It is what the store does, octet for octet.
    let (sealed, pointer): (_, Pointer) = samples::seal_page(&open, OFFSET, PLACE, 1);
    let mut page = open.0;
    let tag = seal(&samples::number(1), &bound, &mut page);
    assert!(page == *sealed && tag == pointer.seal.tag);

    println!("4 KiB, {profile}:");
    time("SHA3-256, as before", |_| {
        black_box(hash(black_box(&bound), black_box(&page)));
    });
    time("ChaCha20-Poly1305 with a block key", |n| {
        let number = samples::number(n as u32);
        black_box(seal(black_box(&number), &bound, black_box(&mut page)));
    });
    // With a copy of 4 KiB, since opening is in place.
    time("the same, opened by the store", |_| {
        page = **black_box(&sealed);
        let opened = pointer.open_page(&KEY, &samples::UUID, &a(), OFFSET, &mut page);
        assert_eq!(black_box(opened), Ok(()));
    });
    assert!(page == open.0);
}
