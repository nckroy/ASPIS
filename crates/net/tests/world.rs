// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The seeded link model (`aspis_net::testing::world`): two nodes, two
//! routers, two other hosts and an attacker, on a link that loses, delays,
//! repeats and reorders frames, and may filter multicast.
//!
//! 2,000 seeds for each change, 500 of each kind; `KSCHED_RUNS_SCALE` times
//! as many nightly, as for the other seeded crates. A failure names its seed,
//! and `NET_SEED` runs that one alone.

use std::collections::BTreeMap;

use aspis_net::testing::world::{Kind, World};

/// The seeds of each kind.
fn seeds() -> std::ops::Range<u64> {
    let number = |name| {
        let value = std::env::var(name).ok();
        value.and_then(|s| s.parse::<u64>().ok())
    };
    if let Some(seed) = number("NET_SEED") {
        return seed..seed + 1;
    }
    0..500 * number("KSCHED_RUNS_SCALE").unwrap_or(1).max(1)
}

/// Says which seed failed.
struct Named(Kind, u64);

impl Drop for Named {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("the failure is {:?}'s NET_SEED={}", self.0, self.1);
        }
    }
}

/// For each thing that a run came to: how many, and the most in one run.
type Came = BTreeMap<&'static str, (u64, u64)>;

fn add(all: &mut Came, what: &'static str, sum: u64, most: u64) {
    let old = all.entry(what).or_default();
    *old = (old.0 + sum, old.1.max(most));
}

/// How many threads share the seeds of a kind. Four kinds run at once, but
/// those with an attacker take several times as long as the others.
const THREADS: u64 = 4;

/// Every [`THREADS`]th seed of a kind, from the `first` on.
fn share(kind: Kind, first: u64) -> Came {
    let mut all = Came::new();
    for seed in seeds().skip(first as usize).step_by(THREADS as usize) {
        let _named = Named(kind, seed);
        let once = || {
            let mut world = World::new(kind, seed);
            world.run();
            world
        };
        let world = once();
        // The same seed gives the same frames.
        if seed % 50 == 0 {
            assert_eq!(world.digest, once().digest);
        }
        for (what, n) in world.came_to() {
            add(&mut all, what, n, n);
        }
    }
    all
}

/// Runs every seed of a kind. All of `reached` must happen in some of them:
/// a model that never gets there would show nothing.
fn run(kind: Kind, reached: &[&str]) {
    let mut all = Came::new();
    std::thread::scope(|s| {
        let shares: Vec<_> = (0..THREADS)
            .map(|i| s.spawn(move || share(kind, i)))
            .collect();
        for share in shares {
            for (what, (sum, most)) in share.join().expect("a seed failed") {
                add(&mut all, what, sum, most);
            }
        }
    });
    println!("{kind:?}, the sum and the most: {all:?}");
    if seeds().start == 0 {
        for what in reached {
            assert!(all.get(what).is_some_and(|n| n.0 > 0), "no {what}");
        }
    }
}

#[test]
fn calm() {
    run(
        Kind::Calm,
        &[
            "collision",
            "failed",
            "loops",
            "router-gone",
            "parked",
            "filtered",
            "leases",
            "second-servers-leases",
            "renewals",
            "settings",
        ],
    );
}

#[test]
fn healing() {
    run(
        Kind::Healing,
        &[
            "collision",
            "router-gone",
            "given-up",
            "leases",
            "second-servers-leases",
            "settings",
        ],
    );
}

const ATTACKED: [&str; 32] = [
    "recoveries",
    "deaths-noticed",
    "newcomers",
    "full-tables",
    "filtered",
    "dropped",
    "loops",
    "routers-refused",
    "prefixes-refused",
    "unanswered",
    "neighbors-replaced",
    "given-up",
    "collision",
    "defended",
    "failed",
    "router-gone",
    "managed",
    "leases",
    "second-servers-leases",
    "renewals",
    "declines",
    "rests",
    "dropped-answers",
    "refused-offers",
    "rogue-leases",
    "settings",
    "rogue-answers",
    "offers-with-no-grant",
    "changing-names",
    "forged-answers",
    "flood",
    "lease-objections",
];

#[test]
fn attack() {
    run(Kind::Attack, &ATTACKED);
}

#[test]
fn attack_and_loss() {
    run(Kind::AttackAndLoss, &ATTACKED);
}
