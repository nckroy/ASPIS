// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a derivation with Argon2id leaves on the stack (ADR 0069, rule 5):
//! nothing under `aspis_crypto::argon2::derive`, and under the library alone
//! the last block of the memory, of which the key is a hash. And how deep a derivation goes, which `aspis_crypto::argon2::STACK` must
//! cover.
//!
//! Each derivation runs on a thread whose stack is this test's own memory, so
//! that it can be read once the thread has ended. It runs below a large frame,
//! which keeps what the thread does at its end away from what is searched.

use std::alloc::{Layout, alloc, dealloc};
use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::hint::black_box;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use aspis_crypto::argon2::{Cost, DerivedKey, Memory, STACK, derive};
use blake2::{Blake2b512, Digest};

/// The whole stack, and what lies above the frames of interest.
const SIZE: usize = 1 << 20;
const ABOVE: usize = 128 << 10;
/// What the stack holds before it is used.
const PAINT: u8 = 0xA5;

const PASSPHRASE: &[u8] = b"a phrase that this test looks for";
const SALT: [u8; 16] = *b"0123456789abcdef";
/// A weak cost: how much memory there is changes nothing on the stack.
const KIB: u32 = 256;

/// At least a `pthread_attr_t` on macOS and Linux, which have 64 octets or
/// fewer.
#[repr(C, align(16))]
struct Attributes([u64; 16]);

unsafe extern "C" {
    fn pthread_attr_init(attr: *mut Attributes) -> c_int;
    fn pthread_attr_setstack(attr: *mut Attributes, low: *mut c_void, size: usize) -> c_int;
    fn pthread_attr_destroy(attr: *mut Attributes) -> c_int;
    fn pthread_create(
        thread: *mut *mut c_void,
        attr: *const Attributes,
        start: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(thread: *mut c_void, value: *mut *mut c_void) -> c_int;
}

/// What the thread runs, and where the frame that ran it lay.
struct Job<'a> {
    run: &'a mut dyn FnMut(),
    frame: usize,
}

extern "C" fn start(job: *mut c_void) -> *mut c_void {
    // SAFETY: `on_own_stack` gives a `Job` that outlives the thread, and
    // touches it again only after the join.
    let job = unsafe { &mut *job.cast::<Job<'_>>() };
    below_a_large_frame(job);
    std::ptr::null_mut()
}

#[inline(never)]
fn below_a_large_frame(job: &mut Job<'_>) {
    let mut above = [0u8; ABOVE];
    black_box(&mut above);
    job.frame = above.as_ptr().addr();
    (job.run)();
    black_box(&mut above);
}

/// Runs `run` on a stack of its own. Gives that stack's octets below the
/// large frame, lowest first.
fn on_own_stack(mut run: impl FnMut()) -> Vec<u8> {
    let layout = Layout::from_size_align(SIZE, 1 << 16).unwrap();
    let mut job = Job {
        run: &mut run,
        frame: 0,
    };
    // SAFETY: the block is this function's. While the thread runs, it is the
    // thread's stack and nobody else touches it, and it is read only after
    // the join, when every octet has been written. The layout is not empty.
    unsafe {
        let low = alloc(layout);
        assert!(!low.is_null());
        low.write_bytes(PAINT, SIZE);
        let mut attr = Attributes([0; 16]);
        assert_eq!(pthread_attr_init(&mut attr), 0);
        assert_eq!(pthread_attr_setstack(&mut attr, low.cast(), SIZE), 0);
        let mut thread = std::ptr::null_mut();
        let arg = (&raw mut job).cast();
        assert_eq!(pthread_create(&mut thread, &attr, start, arg), 0);
        assert_eq!(pthread_join(thread, std::ptr::null_mut()), 0);
        pthread_attr_destroy(&mut attr);
        let len = job.frame.checked_sub(low.addr()).unwrap();
        assert!((SIZE / 2..SIZE - ABOVE).contains(&len), "{len}");
        let stack = std::slice::from_raw_parts(low, len).to_vec();
        dealloc(low, layout);
        stack
    }
}

/// How far down the stack was used.
fn depth(stack: &[u8]) -> usize {
    stack.len() - stack.iter().position(|b| *b != PAINT).unwrap()
}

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
    let mut add = |name: String, octets: &[u8]| {
        for (i, piece) in octets.as_chunks::<16>().0.iter().enumerate() {
            out.insert(*piece, format!("{name}, piece {i}"));
        }
    };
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

/// What of `wanted` the stack holds, sorted.
fn found(stack: &[u8], wanted: &HashMap<[u8; 16], String>) -> Vec<String> {
    let mut names: Vec<String> = stack
        .array_windows::<16>()
        .filter_map(|w| wanted.get(w).cloned())
        .collect();
    names.sort();
    names.dedup();
    names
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
fn the_search_finds_each_value() {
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
