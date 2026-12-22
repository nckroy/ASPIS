// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The seeded link model (`aspis_net::testing::world`): two nodes, two
//! routers and an attacker, on a link that loses, delays, repeats and
//! reorders frames.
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

/// Runs every seed of a kind. All of `reached` must happen in some of them:
/// a model that never gets there would show nothing.
fn run(kind: Kind, reached: &[&str]) {
    let mut sums = BTreeMap::new();
    let mut most = BTreeMap::new();
    for seed in seeds() {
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
            *sums.entry(what).or_insert(0) += n;
            let most = most.entry(what).or_insert(0);
            *most = n.max(*most);
        }
    }
    println!("{kind:?}: {sums:?}, at most {most:?}");
    if seeds().start == 0 {
        for what in reached {
            assert!(sums.get(what).is_some_and(|n| *n > 0), "no {what}");
        }
    }
}

#[test]
fn calm() {
    run(
        Kind::Calm,
        &["collision", "failed", "loops", "router-gone", "parked"],
    );
}

#[test]
fn healing() {
    run(Kind::Healing, &["collision", "router-gone", "given-up"]);
}

const ATTACKED: [&str; 13] = [
    "recoveries",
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
];

#[test]
fn attack() {
    run(Kind::Attack, &ATTACKED);
}

#[test]
fn attack_and_loss() {
    run(Kind::AttackAndLoss, &ATTACKED);
}
