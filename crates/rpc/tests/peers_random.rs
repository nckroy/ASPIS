// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two nodes that both want a connection, over a bad network, with slow
//! servers behind them, which are started again now and then, and which lose
//! their certificates for a moment (C29).
//!
//! In the end they have **one** connection, which is the same at both ends.
//! And what both ends had confirmed is never lost, unless one of them was
//! started again or they were cut off from each other for longer than a
//! connection lives without traffic.
//!
//! 2,000 seeds per change, with a stand-in for TLS, and two dozen with real
//! TLS. `KSCHED_RUNS_SCALE` multiplies both, as for the other seeded tests.
//! A failure names its seed.

mod nodes;

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use aspis_rpc::peers::Answer;
use aspis_rpc::peers::limits::SECOND;
use nodes::stand_in::StandIn;
use nodes::{MS, Real, Rng, Sort, World, lock};

/// The runs per change with the stand-in, and with real TLS.
const RUNS: u64 = 2_000;
const REAL_RUNS: u64 = 24;
/// How long the network and the nodes are bad.
const BAD: u64 = 90 * SECOND;
/// By then all is well, however bad it was: an idle timeout, a wait of a
/// minute before the next attempt, a handshake, and the time that the second
/// connection has.
const GOOD: u64 = 250 * SECOND;

fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// The only seed to run, if there is one: `SEED=879 cargo test`.
fn one() -> Option<u64> {
    std::env::var("SEED").ok()?.parse().ok()
}

/// What a run has seen, so that one that never sees anything is noticed.
#[derive(Default)]
struct Seen {
    restarts: AtomicU64,
    cuts: AtomicU64,
    /// Times that a node had no certificates for a while.
    without: AtomicU64,
    /// Moments with two connections at one end.
    doubles: AtomicU64,
    /// Numbers that both ends had confirmed.
    agreed: AtomicU64,
    most_steps: AtomicU64,
}

fn run<S: Sort>(seed: u64, seen: &Seen) {
    let mut world = World::<S>::pair(seed);
    world.trace = one().is_some();
    let mut rng = Rng::new(!seed);
    world.loss = [0, 2, 10, 20][rng.below(4) as usize];
    world.latency = (MS, MS * [2, 20, 200][rng.below(3) as usize]);
    for host in &mut world.hosts {
        let most = SECOND * [0, 1, 5][rng.below(3) as usize];
        host.replies = Box::new(move |rng, _, answer| {
            let most = match answer {
                Answer::Tree(_) => most,
                _ => most / 5,
            };
            vec![(rng.below(most + 1), answer)]
        });
    }
    let first = rng.below(2) as usize;
    world.hold(first, 1 - first);
    world.run_for(rng.below(3000) * MS);
    world.hold(1 - first, first);

    let end = world.now + BAD;
    let mut next = world.now + rng.below(20 * SECOND);
    let mut healed = None;
    let mut calm = 0;
    let mut held = Held::default();
    let mut doubled = false;
    while world.now < end {
        world.step(end.min(next));
        if healed.is_some_and(|at| world.now >= at) {
            world.cut.clear();
            healed = None;
            held.cut = false;
            // Two short cuts in a row are a long one.
            calm = world.now + 15 * SECOND;
        }
        if world.now >= next {
            next = world.now + SECOND + rng.below(20 * SECOND);
            match rng.below(5) {
                0 => {
                    let host = rng.below(2) as usize;
                    if world.trace {
                        println!("{:>8} ms, {host} starts again", world.now / MS);
                    }
                    world.restart(host);
                    world.hold(host, 1 - host);
                    held.excused = true;
                    seen.restarts.fetch_add(1, Ordering::Relaxed);
                }
                1 if healed.is_none() && world.now >= calm => {
                    // Up to half an idle timeout, or well over one. A
                    // connection may have been quiet for 10 s before.
                    let long = rng.below(2) == 0;
                    let time = if long { 35 } else { 1 };
                    healed = Some(world.now + (time + rng.below(14)) * SECOND);
                    world.cut.insert((0, 1));
                    if world.trace {
                        println!("{:>8} ms, cut until {healed:?}", world.now / MS);
                    }
                    held.cut = long;
                    held.excused |= long;
                    seen.cuts.fetch_add(1, Ordering::Relaxed);
                }
                2 => {
                    // It is renewed, or its key is gone for a while.
                    let host = rng.below(2) as usize;
                    let time = [0, 10, 100, 2000][rng.below(4) as usize];
                    let back = world.now + rng.below(time + 1) * MS;
                    if world.trace {
                        println!("{:>8} ms, {host} has no certificates", world.now / MS);
                    }
                    world.credentials(host, false);
                    world.run_until(back - world.now, |w| {
                        held.look(w, seen);
                        false
                    });
                    world.credentials(host, true);
                    seen.without.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            if let Some(at) = healed {
                next = next.min(at);
            }
        }
        held.look(&world, seen);
        let confirmed = |host| {
            let links = world.links(host).into_iter();
            links.filter(|l| l.stage.is_confirmed()).count()
        };
        doubled |= confirmed(0) > 1 || confirmed(1) > 1;
    }
    world.cut.clear();
    if held.excused {
        // What a cut has not ended yet, an idle timeout may still end.
        world.run_until(35 * SECOND, |w| {
            held.look(w, seen);
            false
        });
        held.cut = false;
    }
    let settled = world.run_until(GOOD, |w| {
        held.look(w, seen);
        w.is_one(0, 1)
    });
    assert!(settled, "{}and {}", world.shown(0), world.shown(1));
    // And so it stays: for longer than a second connection has.
    held.excused = false;
    let lost = world.run_until(100 * SECOND, |w| {
        held.look(w, seen);
        !w.is_one(0, 1)
    });
    assert!(!lost, "{}and {}", world.shown(0), world.shown(1));
    seen.doubles.fetch_add(doubled.into(), Ordering::Relaxed);
    seen.most_steps
        .fetch_max(world.steps as u64, Ordering::Relaxed);
}

/// The numbers that both ends have confirmed: node 0's and node 1's.
type Pair = ([u8; 16], [u8; 16]);

/// What both ends had, and whether they may lose it.
#[derive(Default)]
struct Held {
    agreed: Option<Pair>,
    excused: bool,
    /// A long cut goes on, which may still end what they have.
    cut: bool,
}

impl Held {
    fn look<S: Sort>(&mut self, world: &World<S>, seen: &Seen) {
        let [zero, one] = &world.hosts[..] else {
            panic!("two nodes")
        };
        let a = zero.peers.numbers(&one.who.id);
        let b = one.peers.numbers(&zero.who.id);
        let same = a.filter(|(x, y)| b == Some((*y, *x)));
        if self.agreed.is_some() && same != self.agreed {
            assert!(
                self.excused,
                "both had {:?}, and now {a:?} and {b:?}, at {}",
                self.agreed, world.now
            );
        }
        if same.is_some() && same != self.agreed {
            self.agreed = same;
            self.excused = self.cut;
            seen.agreed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Runs every seed, on all processors, and names the first that fails.
fn every<S: Sort>(runs: u64, threads: usize) -> Seen {
    let seen = Seen::default();
    let next = AtomicU64::new(0);
    let failed = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= runs || !failed.lock().unwrap().is_empty() {
                        break;
                    }
                    let run = std::panic::AssertUnwindSafe(|| run::<S>(seed, &seen));
                    if std::panic::catch_unwind(run).is_err() {
                        failed.lock().unwrap().push(seed);
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(failed.is_empty(), "these seeds failed: {failed:?}");
    println!(
        "{runs} runs: {:?} restarts, {:?} cuts, {:?} times without certificates, {:?} with two connections at once, {:?} agreements, at most {:?} steps",
        seen.restarts, seen.cuts, seen.without, seen.doubles, seen.agreed, seen.most_steps
    );
    seen
}

#[test]
fn two_nodes_that_dial_at_once_keep_one_connection() {
    if let Some(seed) = one() {
        return run::<StandIn>(seed, &Seen::default());
    }
    let runs = runs(RUNS);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let seen = every::<StandIn>(runs, threads);
    assert!(seen.doubles.into_inner() > runs / 20);
    assert!(seen.restarts.into_inner() > runs / 2);
    assert!(seen.cuts.into_inner() > runs / 2);
    assert!(seen.without.into_inner() > runs / 2);
}

#[test]
fn and_so_do_they_with_real_tls() {
    let _lock = lock();
    if let Some(seed) = one() {
        return run::<Real>(seed, &Seen::default());
    }
    every::<Real>(runs(REAL_RUNS), 1);
}
