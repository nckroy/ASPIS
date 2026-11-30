// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded random runs of the pager protocol over the host model, larger
//! than the traces': kvm's invariants and the model's accounting after
//! every step, and at the end every page wait ended once the pager stops
//! and time runs on (ADR 0057, rule 6). `KSCHED_RUNS_SCALE` scales the runs.

mod common;

use common::pager_actions::{Act, Consts, Harness, St};
use common::{Lcg, runs};

#[test]
fn random_runs_keep_the_invariants() {
    for seed in 0..runs(40) {
        let mut rng = Lcg(0x5eed_0000 + seed);
        let k = Consts {
            nt: 1 + (seed % 4) as usize,
            np: 1 + seed % 4,
            pool: 1 + seed % 3,
            t: 1 + seed % 3,
            with_evict: seed % 2 == 0,
            with_destroy: seed % 5 == 0,
            with_unset: seed % 3 == 0,
            ct: (seed % 3) as usize % (1 + (seed % 4) as usize),
            cpool: seed % 2,
            with_cut: seed % 2 == 1,
        };
        let mut h = Harness::new(k);
        for _ in 0..200 {
            let Some(a) = h.pick(&mut rng) else {
                break;
            };
            h.apply(a, &mut rng);
            h.check();
        }
        // Every wait ends: time passes and every due timeout fires.
        for _ in 0..1000 {
            if !h.st.contains(&St::Wait) {
                break;
            }
            let a = h
                .enabled()
                .into_iter()
                .find(|a| matches!(a, Act::Expire(_) | Act::WorkUnit | Act::Tick))
                .expect("a waiter's wait can always progress");
            h.apply(a, &mut rng);
            h.check();
        }
        assert!(!h.st.contains(&St::Wait), "seed {seed}: a wait never ended");
    }
}
