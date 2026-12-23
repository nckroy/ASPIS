// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The decoders on what nobody wrote (ADR 0068, rules 2 and 5): random
//! octets, and sound blocks with random changes that were sealed again after
//! them. None panics, and what is accepted encodes again to the
//! same octets, which [`roundtrip`] checks.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, as for the other seeded tests.

mod common;

use aspis_store::{
    format::{
        Refusal,
        key::Key,
        log::{LogRef, Transaction},
        node::{NodeMut, NodeRef},
        root::{ROOT_LEN, Root},
    },
    testing::{Rng, roundtrip, runs},
};
use common::*;

/// Changes a few octets, mostly in the first `dense` octets, where the
/// fields are, and mostly by a little.
fn mutate(rng: &mut Rng, octets: &mut [u8], dense: usize) {
    for _ in 0..1 + rng.below(4) {
        let within = if rng.one_in(10) { octets.len() } else { dense };
        let at = rng.below(within as u64) as usize;
        match rng.below(5) {
            0 => octets[at] = 0,
            1 => octets[at] = 0xff,
            2 => octets[at] ^= 1 << rng.below(8),
            3 => octets[at] = octets[at].wrapping_add(1),
            _ => {
                // An entry's worth moved over another.
                let len = [1, 8, 48, 92, 96, 112][rng.below(6) as usize];
                let from = rng.below(dense as u64) as usize;
                let len = len.min(octets.len() - at.max(from));
                octets.copy_within(from..from + len, at);
            }
        }
    }
}

/// What the accessors and edits do with a node that nobody checked.
fn use_unchecked(rng: &mut Rng, block: &mut Octets) {
    let node = NodeRef::new(block);
    let key = Key::new(a(), aspis_store::format::key::Part::Page(1), true);
    let _ = (node.search(&key), node.route(&key), node.entries().count());
    let index = rng.below(100) as usize;
    let _ = (node.entry(index), node.child(index), node.record(index));
    let mut other = block.clone();
    let mut n = NodeMut::new(block);
    let _ = n.remove(index);
    let _ = n.put_child(&key, &pointer(300, 1, 1));
    let page = aspis_store::format::record::Value::Page(pointer(300, 1, 1));
    let _ = n.put_record(&key, &page);
    let _ = n.set_pointer(index, &pointer(300, 1, 1));
    let _ = n.merge(&NodeRef::new(&other));
    let _ = n.share(&mut NodeMut::new(&mut other));
}

#[test]
fn nodes() {
    let mut rng = Rng::new(1);
    let (mut accepted, mut refused) = (0, 0);
    for run in 0..runs(20_000) {
        let mut block = if run % 2 == 0 { leaf() } else { interior() };
        mutate(&mut rng, &mut *block, 800);
        match roundtrip::node(&*block) {
            Ok(()) => accepted += 1,
            Err(_) => refused += 1,
        }
        use_unchecked(&mut rng, &mut block);
    }
    assert!(accepted > 100 && refused > 100, "{accepted}, {refused}");
}

#[test]
fn roots() {
    let mut rng = Rng::new(2);
    let (mut accepted, mut refused) = (0, 0);
    let samples = [root(), root_kept()];
    for run in 0..runs(5_000) {
        let mut octets = *samples[(run % 2) as usize].octets();
        mutate(&mut rng, &mut octets, 280);
        match roundtrip::root(&octets, 1) {
            Ok(()) => accepted += 1,
            Err(_) => refused += 1,
        }
        // Reading and printing one that nobody checked.
        let mut root = Box::new(Root::ZERO);
        *root.octets_mut() = octets;
        let _ = (root.log(), root.counters().count(), root.seed());
        let _ = (root.genesis().len(), format!("{root:?}"));
    }
    assert!(accepted > 100 && refused > 100, "{accepted}, {refused}");
}

#[test]
fn log_blocks() {
    let mut rng = Rng::new(3);
    let (mut accepted, mut refused) = (0, 0);
    let samples = logs();
    for run in 0..runs(20_000) {
        let (block, position) = &samples[(run % 3) as usize];
        let mut block = block.clone();
        mutate(&mut rng, &mut *block, 280);
        match roundtrip::log(&*block, &VOLUME, position) {
            Ok(()) => {
                accepted += 1;
                let log = LogRef::check(&*block, &VOLUME, position).unwrap();
                let _ = Transaction::new().add(&log);
            }
            Err(_) => refused += 1,
        }
    }
    assert!(accepted > 100 && refused > 100, "{accepted}, {refused}");
}

/// Octets of no block at all, of every length around the right one.
#[test]
fn noise() {
    let mut rng = Rng::new(4);
    let position = root().log();
    let mut octets = vec![0; ROOT_LEN + 1];
    for run in 0..runs(500) {
        rng.fill(&mut octets);
        // What a node, a log block and a root record begin with.
        for (at, start, len) in [
            (0, &[0; 32][..], 4096),
            (16, &[1, 0], 4096),
            (0, b"ASPISTOR", ROOT_LEN),
        ] {
            if run % 4 != 0 {
                octets[at..at + start.len()].copy_from_slice(start);
            }
            for len in [0, rng.below(len as u64) as usize, len - 1, len, len + 1] {
                let input = &octets[..len];
                assert!(roundtrip::node(input).is_err());
                assert!(roundtrip::root(input, 0).is_err());
                assert!(roundtrip::disk_root(input, 0).is_err());
                assert!(roundtrip::log(input, &VOLUME, &position).is_err());
            }
        }
        let mut block = blank();
        block.copy_from_slice(&octets[..4096]);
        use_unchecked(&mut rng, &mut block);
    }
    assert_eq!(roundtrip::node(&[]), Err(Refusal::Length));
}
