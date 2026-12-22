// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fuzz target `net-stack`'s reader of inputs: its seeds pass, and
//! together they bring about everything that it can tell apart. Random
//! inputs pass too.

use std::collections::BTreeSet;

use aspis_net::testing::{
    script::{INPUT_MAX, KINDS, run, seeds},
    watch::Rng,
};

#[test]
fn seeds_reach_every_kind() {
    let mut met = BTreeSet::new();
    for (name, input) in seeds() {
        println!("{name}");
        assert!(input.len() <= INPUT_MAX, "{name}");
        met.extend(run(&input));
    }
    let all: BTreeSet<_> = KINDS.iter().copied().collect();
    assert_eq!(met, all);
}

/// Random steps, and the seeds with random octets changed.
#[test]
fn random_inputs() {
    let seeds = seeds();
    for seed in 0..2000 {
        println!("seed {seed}");
        let mut rng = Rng::seeded(seed);
        let mut input = rng.pick(&seeds).1.clone();
        input.truncate(4000);
        if seed % 2 == 0 {
            input.truncate(20);
            input.extend(rng.octets::<600>());
        }
        for _ in 0..1 + rng.below(8) {
            let at = rng.below(input.len() as u64) as usize;
            input[at] = rng.draw() as u8;
        }
        run(&input);
    }
}
