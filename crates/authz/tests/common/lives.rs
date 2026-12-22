// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whole lives of the service, from seeds. `life.rs` says what they show.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Instant,
};

use super::{Rng, model::*, records::*, shop::Shop, sim::*};
use aspis_authz::{Scheme, SetError, error::ReadError, service::Phase, world::SECOND};
use aspis_tree::{Proof, proof::Answer};

const STEPS: u64 = 300;

/// How often the machine makes trouble, in 100,000 calls.
#[derive(Clone, Copy)]
struct Weather {
    call: u64,
    page: u64,
}

/// The fate of each call, by the weather.
fn fates(mut rng: Rng, weather: Weather) -> impl FnMut(usize, Op) -> Fate + 'static {
    move |_, op| {
        let page = matches!(op, Op::Read(_) | Op::Write(_));
        let usual = if page {
            rng.below(SECOND / 1000)
        } else {
            rng.below(SECOND / 20)
        };
        let often = if page { weather.page } else { weather.call };
        if rng.below(100_000) >= often {
            return Fate::Well(usual);
        }
        let (done, power) = (rng.percent(50), rng.percent(50));
        match rng.below(8) {
            0 | 1 => Fate::Crash { done, power },
            2 | 3 => Fate::Silent { done },
            4 => Fate::Refused,
            // Slow, up to past every limit.
            5 | 6 => Fate::Well(rng.below(40 * SECOND)),
            _ if op == Op::Sign => Fate::Wrong,
            _ if matches!(op, Op::Resize(_) | Op::Create(_)) => Fate::Full,
            _ => Fate::Refused,
        }
    }
}

/// What the lives met, so that a run shows that it met all of it.
#[derive(Default)]
struct Met {
    epochs: AtomicU64,
    starts: AtomicU64,
    unfinished: AtomicU64,
    unsigned: AtomicU64,
    refused: AtomicU64,
    broken: AtomicU64,
    idle: AtomicU64,
}

fn more(count: &AtomicU64) {
    count.fetch_add(1, Ordering::Relaxed);
}

/// Reads something, and compares it with the plain map.
fn read<S: Scheme>(life: &mut Life<S>, rng: &mut Rng) {
    let paths: Vec<_> = life.plain.records.keys().copied().collect();
    let Some(path) = rng.pick(&paths).copied() else {
        return;
    };
    let want = life.plain.records[&path].clone();
    let (epoch, plain) = (life.epoch, life.plain.clone());
    match rng.below(4) {
        0 => {
            let done = life.turn(|s| s.record(&REPLICA, epoch, path.octets(), 0));
            if let Done::Well(Ok(answer)) = done {
                assert_eq!(answer.length as usize, want.len());
                assert_eq!(answer.part, want[..want.len().min(8192)]);
            }
        }
        1 => {
            let done = life.turn(|s| s.prove(&REPLICA, path.octets()));
            // The newest signed epoch may be an older one, whose tree the
            // plain map doesn't have.
            if let Done::Well(Ok(proved)) = done
                && proved.epoch == epoch
            {
                let state = life.machine.look().durable_state().unwrap();
                let tree = state.realm.unwrap().body.contents().tree;
                let proof = Proof::decode(&proved.proof).unwrap();
                let answer = proof.check(&tree, &path).unwrap();
                assert!(matches!(answer, Answer::Present { .. }), "{answer:?}");
                assert_eq!(proved.record, (want.len() <= 3072).then_some(want));
            }
        }
        2 => {
            let asked = 1 + rng.below(epoch);
            let done = life.turn(|s| s.changes(&REPLICA, asked, 0));
            if let Done::Well(done) = done {
                assert!(matches!(done, Ok(_) | Err(ReadError::NotNow)), "{done:?}");
            }
        }
        _ => {
            let done = life.turn(|s| s.list(&REPLICA, epoch, &[], None));
            if let Done::Well(Ok((items, more))) = done {
                assert!(!items.is_empty());
                assert!(items.len() <= 8192);
                let few = plain.records.len() + plain.markers.len() < 5;
                assert!(more || !few || items.len() > 100);
            }
        }
    }
}

/// Sends one of the writers' sets, and learns what became of it.
fn write<S: Scheme>(life: &mut Life<S>, shop: &mut Shop, rng: &mut Rng, met: &Met) {
    let wish = shop.wish(rng, life.next());
    let set = wish.set.clone();
    let done = life.turn(|s| set.submit(s, &wish.caller));
    let stored = life.settle(&set);
    if stored {
        *shop = wish.then.clone();
        more(&met.epochs);
        assert!(!wish.broken && !wish.idle, "{set:?}");
    }
    match done {
        Done::Crashed => {}
        Done::Well(Ok((epoch, changed))) => {
            assert_eq!((epoch, changed), (life.epoch, stored));
            assert_eq!(wish.idle, !changed);
            if wish.idle {
                more(&met.idle);
            }
        }
        Done::Well(Err(e)) => match e {
            SetError::Unsigned(epoch) => {
                assert_eq!((epoch, stored), (life.epoch, true));
                more(&met.unsigned);
            }
            SetError::Unfinished => {
                assert_eq!(life.service.phase(), Phase::Starting);
                more(&met.unfinished);
            }
            SetError::NotNow(_) | SetError::NoSpace => {
                assert!(!stored);
                more(&met.refused);
            }
            SetError::Conflict(_) | SetError::Moved(_) => {
                assert!(wish.broken && !stored, "{e:?}: {set:?}");
                more(&met.broken);
            }
            _ => panic!("{e:?}: {set:?}"),
        },
    }
}

fn live<S: Scheme>(seed: u64, signer: Signer, met: &Met) {
    let mut rng = Rng::new(seed);
    let mut life = Life::<S>::founded(seed, signer);
    let mut shop = Shop::default();
    let weather = [
        Weather { call: 0, page: 0 },
        Weather {
            call: 1_000,
            page: 20,
        },
        Weather {
            call: 5_000,
            page: 100,
        },
        Weather {
            call: 20_000,
            page: 20,
        },
    ][rng.below(4) as usize];
    let own = Rng::new(rng.next());
    life.machine.sim().reset(fates(own, weather));
    let mut starts = life.starts;
    for _ in 0..1 + rng.below(STEPS) {
        match rng.below(100) {
            0..70 => write(&mut life, &mut shop, &mut rng, met),
            70..92 => read(&mut life, &mut rng),
            92..98 => life.machine.sim().now += rng.below(120 * SECOND),
            power => life.restart(power == 98),
        }
        // The program calls this after every message, unless the next one
        // waits already.
        for _ in 0..rng.below(8) {
            life.turn(|s| s.background());
        }
        // Each step moves the clock on a little.
        life.machine.sim().now += rng.below(10 * SECOND);
        assert_ne!(
            life.service.phase(),
            Phase::Damaged,
            "{:?}",
            life.machine.look().notes
        );
        if life.starts != starts {
            starts = life.starts;
            life.check();
        }
    }
    met.starts.fetch_add(life.starts.into(), Ordering::Relaxed);
    life.recover();
    life.check();
    assert_eq!(life.listed(), life.plain, "as a replica has it");
    // Whoever starts next finds the same.
    life.restart(true);
    life.recover();
    life.check();
}

/// So many lives, from as many seeds, or the one of `AUTHZ_SEED`.
pub fn lives<S: Scheme>(lives: u64, signer: fn(usize) -> Signer) {
    let met = Met::default();
    if let Ok(seed) = std::env::var("AUTHZ_SEED") {
        let seed: u64 = seed.parse().unwrap();
        return live::<S>(seed, signer(seed as usize % 12), &met);
    }
    let (seeds, next) = (lives, AtomicU64::new(0));
    let threads = thread::available_parallelism().map_or(4, |n| n.get().min(6));
    let began = Instant::now();
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= seeds {
                        return;
                    }
                    // Its number is what a failure is found again by.
                    let failed = std::panic::catch_unwind(|| {
                        live::<S>(seed, signer(seed as usize % 12), &met)
                    });
                    if let Err(e) = failed {
                        eprintln!("AUTHZ_SEED={seed}");
                        next.store(seeds, Ordering::Relaxed);
                        std::panic::resume_unwind(e);
                    }
                }
            });
        }
    });
    let count = |n: &AtomicU64| n.load(Ordering::Relaxed);
    println!(
        "{seeds} lives in {:?}: {} epochs, {} starts, {} unfinished, {} unsigned, {} refused, \
         {} broken, {} that changed nothing",
        began.elapsed(),
        count(&met.epochs),
        count(&met.starts),
        count(&met.unfinished),
        count(&met.unsigned),
        count(&met.refused),
        count(&met.broken),
        count(&met.idle),
    );
    // Each of these came up often, or the lives aren't what they say.
    if seeds < 100 {
        return;
    }
    for met in [
        &met.epochs,
        &met.starts,
        &met.unfinished,
        &met.unsigned,
        &met.refused,
        &met.broken,
        &met.idle,
    ] {
        assert!(count(met) >= seeds / 10);
    }
}
