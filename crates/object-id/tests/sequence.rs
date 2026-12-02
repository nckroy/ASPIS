// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sequence blocks (ADR 0001, rule 4; ADR 0070, rule 7): numbers start at
//! 2^16, strictly increase, never repeat across crashes, and never wrap.

mod common;

use std::collections::BTreeSet;

use aspis_object_id::{Block, Class, Counter, ObjectId, Random, SequenceError, Uuid};
use common::Rng;

const FIRST: u64 = ObjectId::FIRST_MINTED;

fn v8() -> Uuid {
    "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90".parse().unwrap()
}

fn drain(block: &mut Block) -> Vec<u64> {
    std::iter::from_fn(|| block.issue()).collect()
}

#[test]
fn the_first_block_starts_at_2_16() {
    let mut c = Counter::new();
    let p = c.reserve(3).unwrap();
    assert_eq!((p.first(), p.last()), (FIRST, FIRST + 2));
    let mut b = p.recorded();
    assert_eq!(b.remaining(), 3);
    assert_eq!(b.bounds(), Some((FIRST, FIRST + 2)));
    assert_eq!(drain(&mut b), [FIRST, FIRST + 1, FIRST + 2]);
    assert_eq!(b.remaining(), 0);
    assert_eq!(b.bounds(), None);
    assert_eq!(b.issue(), None);
    // A counter resumed from a value below 2^16 still starts at 2^16.
    let mut c = Counter::resume(Some(5));
    assert_eq!(c.reserve(1).unwrap().first(), FIRST);
}

#[test]
fn reservations_never_overlap() {
    // Two reservations with no record between them.
    let mut c = Counter::new();
    let a = c.reserve(10).unwrap();
    let b = c.reserve(10).unwrap();
    assert_eq!(b.first(), a.last() + 1);
    assert_eq!(c.reserved_last(), Some(b.last()));
}

#[test]
fn size_zero_is_refused() {
    let mut c = Counter::new();
    assert_eq!(c.reserve(0), Err(SequenceError::ZeroSize));
    assert_eq!(c.reserved_last(), None);
}

#[test]
fn the_counter_never_wraps() {
    let mut c = Counter::resume(Some(u64::MAX - 5));
    let p = c.reserve(100).unwrap();
    assert_eq!((p.first(), p.last()), (u64::MAX - 4, u64::MAX));
    let mut b = p.recorded();
    assert_eq!(b.remaining(), 5);
    assert_eq!(drain(&mut b).last(), Some(&u64::MAX));
    assert_eq!(c.reserve(1), Err(SequenceError::Exhausted));
    assert_eq!(
        Counter::resume(Some(u64::MAX)).reserve(1),
        Err(SequenceError::Exhausted)
    );
    // The largest block a counter can give.
    let mut c = Counter::new();
    let b = c.reserve(u64::MAX).unwrap().recorded();
    assert_eq!(b.remaining(), u64::MAX - FIRST + 1);
}

/// A holder that crashes at random points. Storage keeps only what was
/// recorded; a pending block, and the unissued rest of a recorded one,
/// are lost. No number is ever issued twice, and each is larger than the
/// last.
#[test]
fn crashes_never_reissue_a_number() {
    let mut rng = Rng(0x7365_7175);
    let mut stored: Option<u64> = None;
    let mut issued = BTreeSet::new();
    let mut highest = 0;
    for _ in 0..2_000 {
        let mut c = Counter::resume(stored);
        let mut block = None;
        for _ in 0..rng.below(20) {
            match rng.below(4) {
                // Reserve a block and, unless the holder crashes first,
                // record it.
                0 | 1 => {
                    let p = c.reserve(1 + rng.below(50)).unwrap();
                    if rng.below(5) == 0 {
                        break;
                    }
                    stored = Some(p.mark(stored));
                    block = Some(p.recorded());
                }
                // Issue some numbers.
                _ => {
                    if let Some(b) = block.as_mut() {
                        for _ in 0..rng.below(30) {
                            let Some(n) = b.issue() else { break };
                            assert!(n >= FIRST);
                            assert!(n > highest, "{n} after {highest}");
                            assert!(issued.insert(n), "{n} issued twice");
                            highest = n;
                        }
                    }
                }
            }
        }
    }
    assert!(issued.len() > 1_000, "only {} issued", issued.len());
}

#[test]
fn the_mark_never_goes_down() {
    let mut c = Counter::new();
    let p = c.reserve(4).unwrap();
    assert_eq!(p.mark(None), p.last());
    assert_eq!(p.mark(Some(p.last() - 1)), p.last());
    assert_eq!(p.mark(Some(p.last() + 7)), p.last() + 7);
}

/// Two blocks pending at once, recorded in reverse order: the later block
/// is recorded and issues a number, then the earlier block's record lands,
/// and the holder crashes. Recording the earlier block's raw last number
/// would lower the record and reissue the number on resume; the mark
/// keeps it (ADR 0001, rule 4; ADR 0070, rule 7).
#[test]
fn records_out_of_order_never_reissue_a_number() {
    let mut c = Counter::new();
    let a = c.reserve(10).unwrap();
    let b = c.reserve(10).unwrap();
    assert_eq!((a.first(), b.first()), (FIRST, FIRST + 10));

    let mut stored = Some(b.mark(None));
    let issued = b.recorded().issue().unwrap();
    assert_eq!(issued, FIRST + 10);
    // The hazard the mark prevents: the raw last number of the earlier
    // block, written over the later one's, resumes below `issued`.
    let lowered = Counter::resume(Some(a.last())).reserve(1).unwrap();
    assert_eq!(lowered.first(), issued);
    stored = Some(a.mark(stored));
    let _ = a.recorded();
    // Crash, and resume from storage.
    let mut c = Counter::resume(stored);
    let n = c.reserve(1).unwrap().recorded().issue().unwrap();
    assert!(n > issued, "{n} after {issued}");
}

/// A holder with several blocks pending at once, whose records land in a
/// random order before it crashes at random points. With each record
/// written as the mark, no number is ever issued twice.
#[test]
fn crashes_with_blocks_pending_never_reissue_a_number() {
    let mut rng = Rng(0x6d61_726b);
    let mut stored: Option<u64> = None;
    let mut issued = BTreeSet::new();
    for _ in 0..2_000 {
        let mut c = Counter::resume(stored);
        let mut pending = Vec::new();
        let mut blocks: Vec<Block> = Vec::new();
        for _ in 0..rng.below(30) {
            match rng.below(3) {
                0 => pending.push(c.reserve(1 + rng.below(20)).unwrap()),
                // Record any pending block, not only the oldest.
                1 if !pending.is_empty() => {
                    let p = pending.swap_remove(rng.below(pending.len() as u64) as usize);
                    stored = Some(p.mark(stored));
                    blocks.push(p.recorded());
                }
                _ if !blocks.is_empty() => {
                    let k = rng.below(blocks.len() as u64) as usize;
                    for _ in 0..rng.below(8) {
                        let Some(n) = blocks[k].issue() else { break };
                        assert!(n >= FIRST);
                        assert!(issued.insert(n), "{n} issued twice");
                    }
                }
                _ => {}
            }
        }
        // The crash loses every pending block and the unissued rest of
        // every recorded one.
    }
    assert!(issued.len() > 1_000, "only {} issued", issued.len());
}

#[test]
fn minting_takes_numbers_from_the_block() {
    let mut c = Counter::new();
    let mut b = c.reserve(2).unwrap().recorded();
    let random = Random::from_octets([9, 8, 7, 6, 5]);
    let id = ObjectId::mint(v8(), &mut b, Class::FILE, random).unwrap();
    assert_eq!(id.authority(), v8());
    assert_eq!(id.sequence(), FIRST);
    assert_eq!(id.version(), ObjectId::VERSION_1);
    assert_eq!(id.class(), Class::FILE);
    assert_eq!(id.random(), random);
    assert!(!id.is_well_known());
    // Refusals take no number.
    assert_eq!(ObjectId::mint(Uuid::MAX, &mut b, Class::FILE, random), None);
    assert_eq!(ObjectId::mint(Uuid::NIL, &mut b, Class::FILE, random), None);
    // Version 8, but RFC 9562's variant 110, not 10 (section 4.1).
    let variant_110: Uuid = "0e8a3c1f-5b7d-8e2a-dc4f-6d1b3a5e7c90".parse().unwrap();
    assert_eq!(
        ObjectId::mint(variant_110, &mut b, Class::FILE, random),
        None
    );
    assert_eq!(ObjectId::mint(v8(), &mut b, Class(0), random), None);
    assert_eq!(ObjectId::mint(v8(), &mut b, Class(0x7777), random), None);
    // The node object's ID and a node service's ID are always well-known
    // IDs, never minted from a block (ADR 0070, rules 3 and 5).
    assert_eq!(ObjectId::mint(v8(), &mut b, Class::NODE, random), None);
    assert_eq!(
        ObjectId::mint(v8(), &mut b, Class::NODE_SERVICE, random),
        None
    );
    let id = ObjectId::mint(v8(), &mut b, Class::DIRECTORY, random).unwrap();
    assert_eq!(id.sequence(), FIRST + 1);
    // The block is used up.
    assert_eq!(ObjectId::mint(v8(), &mut b, Class::FILE, random), None);
}
