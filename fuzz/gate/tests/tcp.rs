// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis-nts`'s TCP client against smoltcp's TCP, over a link that loses,
//! repeats, delays and reorders: 1,000 seeds of at most 5,000 turns (C34c).

use aspis_nts::tcp::{End, MAX_RECEIVED, MAX_SENT};
use fuzz_gate::nts_targets::against_smoltcp;

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn both_streams_arrive_whole() {
    let (mut closed, mut timed_out) = (0, 0);
    for seed in 0..1_000u64 {
        let mut rng = Rng((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        // From a good link to one that loses every other segment.
        let bad = rng.below(5);
        let decisions: Vec<u8> = (0..rng.below(600))
            .map(|_| {
                let octet = rng.next() as u8;
                match bad {
                    0 => 7,
                    4 if octet < 128 => 0,
                    n if rng.below(4) < n => octet,
                    _ => 7,
                }
            })
            .collect();
        let (ours, theirs) = (rng.below(MAX_SENT + 1), rng.below(MAX_RECEIVED + 1));
        let run = std::panic::catch_unwind(|| against_smoltcp(ours, theirs, &decisions));
        match run {
            Ok(End::Closed) => closed += 1,
            Ok(End::TimedOut) => {
                assert_ne!(bad, 0, "seed {seed}: on a good link");
                timed_out += 1;
            }
            Ok(other) => panic!("seed {seed}: {other:?}"),
            Err(e) => {
                eprintln!("both_streams_arrive_whole: seed {seed}");
                std::panic::resume_unwind(e);
            }
        }
    }
    println!("{closed} closed, {timed_out} timed out");
    assert!(closed >= 700 && timed_out >= 5, "{closed}, {timed_out}");
}
