// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two nodes that need each other get new certificates, over a network that
//! loses, delays, repeats and reorders what they send: one of them, both at
//! once, or one again before its peer has seen the last one. Some come back
//! from a backup, with an older certificate and nothing of what they held
//! (C36).
//!
//! In the end they have **one** connection, the same at both ends, on which
//! both have shown the certificate that they have now. What both had
//! confirmed is lost only with a node that comes back from a backup.
//!
//! 200 seeds per change, with a stand-in for TLS, and eight with real TLS.
//! `KSCHED_RUNS_SCALE` multiplies both. A failure names its seed, and
//! `SEED=7 cargo test` runs that one alone and shows it.

mod nodes;

use std::panic::{AssertUnwindSafe, catch_unwind};

use aspis_rpc::peers::limits::SECOND;
use aspis_rpc::peers::{Answer, Event};
use nodes::stand_in::StandIn;
use nodes::{MS, NODE, PEER, Real, Rng, Sort, World, lock, renewed};

const RUNS: u64 = 200;
const REAL_RUNS: u64 = 8;
/// By then all is well: a wait of a minute, a handshake, and the time that
/// the second connection has, once again if the other end dialed too.
const GOOD: u64 = 300 * SECOND;

fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

fn one() -> Option<u64> {
    std::env::var("SEED").ok()?.parse().ok()
}

/// What the runs have seen.
#[derive(Debug, Default)]
struct Seen {
    alone: u32,
    together: u32,
    again: u32,
    backups: u32,
    equal_dates: u32,
    cuts: u32,
    most_steps: usize,
}

/// One node's certificates: how far they are, and what it had first.
struct Has {
    minutes: i64,
    serial: u8,
}

impl Has {
    /// The next one: with later dates, or with the same and a greater serial
    /// number. With a smaller one it wouldn't be the later certificate, and
    /// a connection that has shown the greater one would stay.
    fn next(&mut self, rng: &mut Rng, seen: &mut Seen) {
        if rng.below(4) == 0 {
            seen.equal_dates += 1;
            self.serial += 1;
        } else {
            self.minutes += 1;
        }
    }
}

fn run<S: Sort>(seed: u64, seen: &mut Seen) {
    let mut world = World::<S>::pair(seed);
    world.trace = one().is_some();
    let mut rng = Rng::new(!seed);
    world.loss = [0, 2, 10, 20][rng.below(4) as usize];
    world.repeats = [0, 5, 20][rng.below(3) as usize];
    world.latency = (MS, MS * [2, 20, 200][rng.below(3) as usize]);
    for host in &mut world.hosts {
        let most = SECOND * [0, 1, 3][rng.below(3) as usize];
        host.replies = Box::new(move |rng, _, answer| {
            let most = match answer {
                Answer::Tree(_) => most,
                _ => most / 5,
            };
            vec![(rng.below(most + 1), answer)]
        });
    }
    world.hold(0, 1);
    world.hold(1, 0);
    assert!(
        world.run_until(GOOD, |w| w.is_new(0, 1)),
        "{}",
        world.shown(0)
    );

    let golden = [&*NODE, &*PEER];
    let mut has = [0, 1].map(|_| Has {
        minutes: 0,
        serial: 0,
    });
    let mut from_backup = false;
    for _ in 0..1 + rng.below(4) {
        let first = rng.below(2) as usize;
        let mut renew = |world: &mut World<S>, rng: &mut Rng, host: usize, seen: &mut Seen| {
            has[host].next(rng, seen);
            let Has { minutes, serial } = has[host];
            world.renew(host, renewed(golden[host], minutes, serial));
        };
        renew(&mut world, &mut rng, first, seen);
        match rng.below(5) {
            0 => seen.alone += 1,
            1 | 2 => {
                // The other one too, now or while the first one's connection
                // begins.
                seen.together += 1;
                let time = [0, 100, 2000][rng.below(3) as usize];
                world.run_for(rng.below(time + 1) * MS);
                renew(&mut world, &mut rng, 1 - first, seen);
            }
            3 => {
                seen.again += 1;
                let time = [0, 100, 2000][rng.below(3) as usize];
                world.run_for(rng.below(time + 1) * MS);
                renew(&mut world, &mut rng, first, seen);
            }
            _ => {
                // It comes back as it was at first, or nearly so. The dates
                // of its next one are later than any that it had.
                seen.backups += 1;
                from_backup = true;
                world.run_for(rng.below(10_000) * MS);
                world.hosts[first].who = golden[first];
                world.restart(first);
                world.hold(first, 1 - first);
            }
        }
        if rng.below(4) == 0 {
            // Nothing gets through for a while, for less than half of the
            // idle timeout.
            seen.cuts += 1;
            world.run_for(rng.below(3000) * MS);
            world.cut.insert((0, 1));
            world.run_for(rng.below(10_000) * MS);
            world.cut.clear();
        }
        world.run_for(rng.below(30_000) * MS);
    }
    let settled = world.run_until(GOOD, |w| w.is_new(0, 1));
    assert!(settled, "{}and {}", world.shown(0), world.shown(1));
    let link = world.standing(0, 1);
    let lost = world.run_until(100 * SECOND, |w| !w.is_new(0, 1));
    assert!(!lost, "{}and {}", world.shown(0), world.shown(1));
    assert_eq!(link, world.standing(0, 1), "it changes for nothing");
    for host in [0, 1] {
        let events = world.events(host);
        let ended = |e: &Event| matches!(e, Event::Ended { .. });
        assert!(from_backup || !events.iter().any(ended), "{host} lost it");
    }
    seen.most_steps = seen.most_steps.max(world.steps);
}

/// Runs every seed, and names those that fail. Eight threads share them.
fn every<S: Sort>(runs: u64, threads: u64) -> Seen {
    let part = |thread: u64| {
        let mut seen = Seen::default();
        let mut failed = Vec::new();
        for seed in (thread..runs).step_by(threads as usize) {
            if catch_unwind(AssertUnwindSafe(|| run::<S>(seed, &mut seen))).is_err() {
                failed.push(seed);
                break;
            }
        }
        (seen, failed)
    };
    let mut all = Seen::default();
    let mut failed = Vec::new();
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..threads).map(|t| scope.spawn(move || part(t))).collect();
        for thread in threads {
            let (seen, mut bad) = thread.join().unwrap();
            failed.append(&mut bad);
            all.alone += seen.alone;
            all.together += seen.together;
            all.again += seen.again;
            all.backups += seen.backups;
            all.equal_dates += seen.equal_dates;
            all.cuts += seen.cuts;
            all.most_steps = all.most_steps.max(seen.most_steps);
        }
    });
    assert!(failed.is_empty(), "these seeds failed: {failed:?}");
    println!("{runs} runs: {all:?}");
    all
}

#[test]
fn new_certificates_leave_one_connection() {
    if let Some(seed) = one() {
        return run::<StandIn>(seed, &mut Seen::default());
    }
    let runs = runs(RUNS);
    let seen = every::<StandIn>(runs, 8);
    let least = u32::try_from(runs / 5).unwrap();
    assert!(seen.alone > least && seen.together > least);
    assert!(seen.again > least && seen.backups > least);
    assert!(seen.equal_dates > least && seen.cuts > least);
}

#[test]
fn and_so_do_they_with_real_tls() {
    let _lock = lock();
    if let Some(seed) = one() {
        return run::<Real>(seed, &mut Seen::default());
    }
    every::<Real>(runs(REAL_RUNS), 1);
}
