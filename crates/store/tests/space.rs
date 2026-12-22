// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The space map against a model, a set for each of its bitmaps.

use std::collections::BTreeSet;

use aspis_store::{
    format::DATA_START,
    space::Space,
    testing::{Rng, runs},
};

#[test]
fn a_map_needs_its_words() {
    // 2,049 blocks take 33 words a bitmap.
    assert_eq!(Space::words(2049), 99);
    assert!(!Space::new(&mut [0; 98]).reset(2049));
    assert!(Space::new(&mut [0; 99]).reset(2049));
}

#[test]
fn every_block_is_given_once_and_none_past_the_end() {
    for blocks in [2048, 2049, 2111, 2112] {
        // More words than it needs, with rubbish in them.
        let mut words = vec![0x5a5a; 200];
        let mut space = Space::new(&mut words);
        assert!(space.reset(blocks));
        assert_eq!(space.free(), blocks - DATA_START);
        for block in DATA_START..blocks {
            assert_eq!(space.allocate(), Some(block));
        }
        assert_eq!((space.allocate(), space.free()), (None, 0));
        for block in [0, 127, blocks, u64::MAX] {
            assert!(!space.mark(block));
            assert!(!space.release(block, true));
        }
        // The search wraps around, and finds the one there is.
        assert!(space.release(DATA_START + 3, true));
        assert!(!space.release(DATA_START + 3, true), "freed twice");
        assert_eq!(space.allocate(), Some(DATA_START + 3));
        assert_eq!(space.allocate(), None);
    }
}

#[test]
fn a_freed_block_is_held_for_two_checkpoints() {
    let mut words = vec![0; Space::words(2048)];
    let mut space = Space::new(&mut words);
    assert!(space.reset(2048));
    let block = space.allocate().unwrap();
    assert!(space.release(block, false));
    assert!(!space.release(block, false), "freed twice");
    for held in [true, true, false] {
        assert_eq!((space.is_held(block), space.is_taken(block)), (held, held));
        space.rotate();
    }
    // What only the older root record needs is held for one.
    assert!(space.mark_older(block) && !space.mark_older(block));
    assert!(space.is_held(block));
    space.rotate();
    assert!(!space.is_taken(block));
}

/// What a damaged or hostile older root record names can't take the last
/// free blocks, which the mount of the newer one needs.
#[test]
fn an_older_root_record_leaves_some_blocks_free() {
    let mut words = vec![0; Space::words(2048)];
    let mut space = Space::new(&mut words);
    assert!(space.reset(2048));
    let marked = (DATA_START..2048).filter(|&b| space.mark_older(b)).count();
    assert_eq!(marked as u64, 2048 - DATA_START - 64);
    assert_eq!(space.free(), 64);
    // A block of the newer one's is marked whatever is left.
    assert!(space.mark(2047));
    assert_eq!(space.free(), 63);
}

#[test]
fn matches_a_model() {
    for seed in 0..runs(20) {
        let mut rng = Rng::new(seed);
        let blocks = 2048 + rng.below(200);
        let mut words = vec![0; Space::words(blocks)];
        let mut space = Space::new(&mut words);
        assert!(space.reset(blocks));
        let (mut used, mut cur) = (BTreeSet::new(), BTreeSet::new());
        let mut prev = BTreeSet::new();
        let mut hold_all = false;
        for _ in 0..6000 {
            match rng.below(104) {
                100 | 101 => {
                    // What recovery still needs, however it was marked.
                    let block = DATA_START + rng.below(blocks - DATA_START);
                    space.keep(block);
                    cur.remove(&block);
                    prev.remove(&block);
                    used.insert(block);
                }
                102 | 103 => {
                    let block = DATA_START + rng.below(blocks - DATA_START);
                    let new = space.free() > 64 && !space.is_taken(block);
                    assert_eq!(space.mark_older(block), new);
                    if new {
                        prev.insert(block);
                    }
                }
                0 => {
                    space.rotate();
                    prev = std::mem::take(&mut cur);
                }
                1 => {
                    hold_all = !hold_all;
                    space.hold_all(hold_all);
                }
                2..60 => {
                    let taken = used.len() + cur.len() + prev.len();
                    let full = taken as u64 == blocks - DATA_START;
                    let block = space.allocate();
                    assert_eq!(block.is_none(), full);
                    if let Some(b) = block {
                        assert!(!cur.contains(&b) && !prev.contains(&b));
                        assert!(used.insert(b));
                    }
                }
                _ => {
                    let from = rng.below(blocks);
                    if let Some(&b) = used.range(from..).next() {
                        let unnamed = rng.one_in(2);
                        assert!(space.release(b, unnamed));
                        used.remove(&b);
                        if hold_all || !unnamed {
                            cur.insert(b);
                        }
                    }
                }
            }
            let taken = (used.len() + cur.len() + prev.len()) as u64;
            assert_eq!(space.free(), blocks - DATA_START - taken);
        }
        for b in DATA_START..blocks {
            let held = cur.contains(&b) || prev.contains(&b);
            assert_eq!(space.is_held(b), held);
            assert_eq!(space.is_taken(b), held || used.contains(&b));
        }
    }
}
