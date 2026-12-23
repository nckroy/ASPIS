// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of [`Random`]: a service that opens, reseeds, pauses, falls
//! silent, ends its sessions and advances its counts at will, and a process
//! that draws from it. After each `fill`:
//!
//! - octets came from a seed of the generation and the restore that hold
//!   now, or there are none, and no state either;
//! - it took no longer than its limit, and asked no more than its rounds
//!   allow;
//! - no two came to the same.
//!
//! The number of runs is per change, times `KSCHED_RUNS_SCALE` nightly. A
//! failure prints its seed.

mod common;

use std::collections::BTreeSet;

use aspis_random::{BLOCK, Error, ROUNDS, SLICE_S};
use common::{Asked, Kept, World};

const RUNS: u64 = 150;
const STEPS: u32 = 60;

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ z >> 31) % n
    }
}

/// What may happen to the service.
fn happens(w: &World, what: u64) {
    match what {
        0 | 1 if !w.c.open.get() => w.c.open(),
        2 | 3 if w.c.open.get() => w.c.reseed(),
        4 if w.c.open.get() => w.c.restore(),
        5 => w.c.restless.set(!w.c.restless.get()),
        _ => {}
    }
}

fn run(seed: u64) -> u64 {
    let mut rng = Rng(seed);
    let w = World::new();
    let kept = Kept::new();
    let mut r = w.random(&kept);
    let mut seen = BTreeSet::new();
    let mut answers = true;
    let mut filled = 0;
    for _ in 0..STEPS {
        match rng.below(10) {
            0 => {
                answers = !answers;
                if answers { w.answers() } else { w.stops() }
            }
            1 if answers => w.ends_sessions(),
            n => happens(&w, n),
        }
        // Something in the middle of the fill: at a time, or between two
        // blocks.
        let what = rng.below(8);
        let c = w.c.clone();
        let later = move || match what {
            0 if !c.open.get() => c.open(),
            1 | 2 if c.open.get() => c.reseed(),
            3 | 4 if c.open.get() => c.restore(),
            _ => {}
        };
        let begun = w.node.now();
        if rng.below(2) == 0 {
            w.node.at(begun + rng.below(5_000), later);
        } else {
            kept.after(1 + rng.below(2) as u32, later);
        }
        let mut out = vec![7; 16 + rng.below(3) as usize * BLOCK];
        let by = begun + [0, 50, 2_000, 70_000][rng.below(4) as usize];
        let asked = w.c.asked.borrow().len();
        let slices = r.slices();
        let got = r.fill(&mut out, Some(by));
        let took = w.node.now() - begun;
        assert!(
            w.node.now() <= by,
            "{took} ms for a limit of {}",
            by - begun
        );
        let asked = w.c.asked.borrow().len() - asked;
        let slices = r.slices() - slices;
        assert!(slices <= took / (SLICE_S * 1_000));
        // The two methods before the first seed, and one block's rounds. A
        // block that is served asks once more at most.
        let most = (slices as usize + 1) * ROUNDS as usize + 3 * 4;
        assert!(asked <= most, "asked {asked} times in {slices} slices");
        match got {
            Ok(()) => {
                filled += 1;
                let from = w.c.child.get().unwrap();
                // What happened after the last block doesn't count, so only
                // the seed's own word is sure: it was drawn with no restore
                // that the service hadn't reseeded after.
                assert!(from.restores <= w.c.restores());
                assert!(seen.insert(out[..16].to_vec()), "the same octets twice");
                if out.len() > BLOCK {
                    let last = out[out.len() - 16..].to_vec();
                    assert!(seen.insert(last), "the same octets twice");
                }
            }
            Err(e) => {
                assert!(matches!(e, Error::NotYet(_) | Error::Late), "{e:?}");
                assert!(out.iter().all(|&o| o == 0), "octets after {e:?}");
                assert!(kept.is_empty(), "a state after {e:?}");
            }
        }
        // A fill right after it, with nothing in between: its state is of
        // what holds now, if there is one.
        kept.after(1, || {});
        if answers && r.fill(&mut [0; 8], Some(w.node.now() + 1)).is_ok() {
            let from = w.c.child.get().unwrap();
            assert_eq!(from.restores, w.c.restores(), "from before a restore");
            assert_eq!(from.generation, w.c.generation.get());
        }
    }
    assert_eq!(w.c.count(Asked::Generate), 0);
    drop(r);
    if answers {
        w.check();
    }
    filled
}

#[test]
fn random_services() {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let mut filled = 0;
    for seed in 0..RUNS * scale {
        let r = std::panic::catch_unwind(|| run(seed));
        match r {
            Ok(n) => filled += n,
            Err(e) => {
                eprintln!("the seed is {seed}");
                std::panic::resume_unwind(e);
            }
        }
    }
    // Most sequences get past the gate, or the runs say nothing.
    assert!(filled > RUNS * scale * 10, "{filled} fills had octets");
}
