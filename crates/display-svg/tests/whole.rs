// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of both halves with a window manager, clients and a person,
//! against a plain model of who is to see what (`run`).

mod common;
mod run;

use std::collections::BTreeMap;

use common::Rng;
use run::{Run, SEEN};

/// Steps of a run.
const STEPS: u64 = 500;

fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale: u64 = scale.map_or(1, |s| s.parse().expect("a number"));
    200 * scale
}

#[test]
fn everybody_sees_what_a_plain_model_says() {
    let mut seen: BTreeMap<&str, u64> = BTreeMap::new();
    for seed in 0..runs() {
        // It says which seed failed.
        let told = std::panic::catch_unwind(|| {
            let mut run = Run::new(Rng::new(seed), None);
            for step in 0..STEPS {
                run.step();
                if step % 50 == 49 {
                    run.rest();
                }
            }
            run.seen().clone()
        });
        let Ok(of_run) = told else {
            panic!("seed {seed}")
        };
        for (what, n) in of_run {
            *seen.entry(what).or_default() += n;
        }
    }
    println!("{seen:#?}");
    // The runs reach every rule, many times each.
    assert!(seen.keys().eq(SEEN), "{seen:?}");
    assert!(seen.values().all(|n| *n > 10), "{seen:?}");
}
