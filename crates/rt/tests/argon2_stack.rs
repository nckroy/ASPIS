// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a derivation with Argon2id leaves on the stack (ADR 0069, rule 5):
//! nothing under `aspis_crypto::argon2::derive`, and under the library alone
//! the last block of the memory, of which the key is a hash. And how deep a
//! derivation goes, which `aspis_crypto::argon2::STACK` must cover.

mod used_stack;

use std::collections::HashMap;
use std::hint::black_box;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use aspis_crypto::argon2::{Cost, DerivedKey, Memory, STACK, derive};
use blake2::{Blake2b512, Digest};
use used_stack::{depth, found, on_own_stack, want};

const PASSPHRASE: &[u8] = b"a phrase that this test looks for";
const SALT: [u8; 16] = *b"0123456789abcdef";
/// A weak cost: how much memory there is changes nothing on the stack.
const KIB: u32 = 256;

fn params() -> Params {
    // One pass, so the last block that is worked out is the one that the key
    // is a hash of.
    Params::new(KIB, 1, 1, Some(32)).unwrap()
}

/// Everything between passphrase and key that is worth finding, worked out
/// from RFC 9106, sections 3.2 and 3.3, in pieces of 16 octets. The first
/// hash and what follows from it by a few fast hashes let somebody test
/// guesses without the cost.
fn wanted(key: &[u8; 32]) -> HashMap<[u8; 16], String> {
    let mut out = HashMap::new();
    let mut add = |name: String, octets: &[u8]| want(&mut out, &name, octets);
    // H_0.
    let mut first = Blake2b512::new();
    for n in [1, 32, KIB, 1, 0x13, 2, PASSPHRASE.len() as u32] {
        first.update(n.to_le_bytes());
    }
    first.update(PASSPHRASE);
    first.update(16u32.to_le_bytes());
    first.update(SALT);
    first.update([0; 8]);
    let first = first.finalize();
    add("the first hash".into(), &first);
    // H' of it, which gives the first two blocks: V_1 to V_31, of which each
    // gives 32 octets.
    let mut starts = [[0; 1024]; 2];
    for (block, start) in (0u32..).zip(&mut starts) {
        let mut v = Blake2b512::new();
        v.update(1024u32.to_le_bytes());
        v.update(first);
        v.update(block.to_le_bytes());
        v.update(0u32.to_le_bytes());
        let mut v = v.finalize();
        for i in 1..=31 {
            add(format!("block {block}, V_{i}"), &v);
            // The last one gives all of its 64 octets.
            start[32 * (i - 1)..][..32].copy_from_slice(&v[..32]);
            if i == 31 {
                start[32 * i..].copy_from_slice(&v[32..]);
            }
            v = Blake2b512::digest(v);
        }
    }
    // The library's memory: its first two blocks are those, since a single
    // pass doesn't change them. One hash turns the last into the key.
    let mut blocks = vec![Block::new(); KIB as usize];
    let mut again = [0; 32];
    library(&mut blocks, &mut again);
    assert_eq!(&again, key);
    let octets =
        |b: &Block| -> Vec<u8> { b.as_ref().iter().flat_map(|w| w.to_le_bytes()).collect() };
    assert_eq!(octets(&blocks[0]), starts[0]);
    assert_eq!(octets(&blocks[1]), starts[1]);
    add("the last block".into(), &octets(&blocks[KIB as usize - 1]));
    add("the passphrase".into(), PASSPHRASE);
    add("the key".into(), key);
    out
}

fn library(blocks: &mut [Block], key: &mut [u8; 32]) {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params())
        .hash_password_into_with_memory(PASSPHRASE, &SALT, key, blocks)
        .unwrap();
}

fn derived() -> (Vec<u8>, DerivedKey) {
    let cost = Cost::new(KIB, 1).unwrap();
    let mut memory = Memory::new(cost).unwrap();
    let mut key = None;
    let stack = on_own_stack(|| key = derive(PASSPHRASE, &SALT, cost, &mut memory).ok());
    (stack, key.unwrap())
}

#[test]
fn a_derivation_leaves_nothing_on_the_stack_at_a_weak_cost() {
    let (stack, key) = derived();
    let wanted = wanted(key.as_bytes());
    assert_eq!(found(&stack, &wanted), Vec::<String>::new());
}

#[test]
fn the_library_alone_leaves_the_last_block_at_a_weak_cost() {
    // Why the wrapper wipes the stack, and that the search finds what is
    // there. If this ever fails, the library has begun to clear it. Whether
    // the first blocks' values are there too depends on how the compiler
    // lays out the later frames, which may cover them.
    let mut blocks = vec![Block::new(); KIB as usize];
    let mut key = [0; 32];
    let stack = on_own_stack(|| library(&mut blocks, &mut key));
    let found = found(&stack, &wanted(&key));
    let (last, other): (Vec<_>, Vec<_>) =
        found.iter().partition(|n| n.starts_with("the last block"));
    println!(
        "the library left {} pieces of the last block, and {other:?}",
        last.len()
    );
    assert!(!last.is_empty());
}

/// The search finds every kind of value, each put on the stack in turn: the
/// test above may not meet them all.
#[test]
fn the_search_finds_each_value_at_a_weak_cost() {
    let (_, key) = derived();
    let wanted = wanted(key.as_bytes());
    let first = wanted.iter().filter(|(_, n)| n.ends_with(", piece 0"));
    for (piece, name) in first {
        let stack = on_own_stack(|| leave(piece));
        assert_eq!(found(&stack, &wanted), std::slice::from_ref(name));
    }
}

/// Leaves `piece` in its frame.
#[inline(never)]
fn leave(piece: &[u8; 16]) {
    let mut frame = [0u8; 64];
    frame[24..40].copy_from_slice(piece);
    black_box(&mut frame);
}

#[test]
fn the_wipe_goes_twice_as_deep_as_a_derivation_at_a_weak_cost() {
    let mut blocks = vec![Block::new(); KIB as usize];
    let mut key = [0; 32];
    let used = depth(&on_own_stack(|| library(&mut blocks, &mut key)));
    let wiped = depth(&derived().0);
    println!("the library went {used} octets down, and derive {wiped}");
    assert!(used <= STACK / 2, "{used}");
    assert!(wiped >= STACK, "{wiped}");
}
