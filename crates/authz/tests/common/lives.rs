// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whole lives of the service, from seeds. `life.rs` says what they show.
//! aspis-tree-replica's seeded test makes its lives from the same pieces.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Instant,
};

use super::{Rng, model::*, papers::*, records::*, shop::Shop, sim::*};
use aspis_authz::{Scheme, SetError, error::ReadError, service::Phase, world::SECOND};
use aspis_tree::{Key, Proof, proof::Answer};

const STEPS: u64 = 300;

/// How often the machine makes trouble, in 100,000 calls.
#[derive(Clone, Copy)]
pub struct Weather {
    pub call: u64,
    pub page: u64,
}

/// The fate of each call, by the weather.
pub fn fates(mut rng: Rng, weather: Weather) -> impl FnMut(usize, Op) -> Fate + 'static {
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
pub struct Met {
    epochs: AtomicU64,
    starts: AtomicU64,
    unfinished: AtomicU64,
    unsigned: AtomicU64,
    refused: AtomicU64,
    broken: AtomicU64,
    idle: AtomicU64,
    keys: AtomicU64,
    crls: AtomicU64,
    moves: AtomicU64,
    clocks: AtomicU64,
    collected: AtomicU64,
    removed: AtomicU64,
    erased: AtomicU64,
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
                let erased = life.log.made[&asked] <= life.log.erased;
                match done {
                    Ok(_) => assert!(!erased),
                    Err(e) => assert!(e == ReadError::NotNow || erased && e == ReadError::Gone),
                }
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
pub fn write<S: Scheme>(life: &mut Life<S>, shop: &mut Shop, rng: &mut Rng, met: &Met) {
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
        Done::Well(Err(SetError::Conflict(_) | SetError::Moved(_))) => {
            assert!(wish.broken && !stored, "{set:?}");
            more(&met.broken);
        }
        Done::Well(Err(e)) => refused(life, e, stored, met),
    }
}

/// Why a set that isn't at fault wasn't made, or not all of it.
fn refused<S: Scheme>(life: &Life<S>, e: SetError, stored: bool, met: &Met) {
    match e {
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
        // What the root signed isn't valid at the date that the node has.
        SetError::Invalid { index: None, .. } if life.machine.look().wrong != 0 => {
            assert!(!stored);
            more(&met.refused);
        }
        _ => panic!("{e:?}"),
    }
}

/// The first day of what the root signs now. There are few, so that many
/// lives use the same papers.
fn issued<S: Scheme>(life: &Life<S>) -> i64 {
    let today = life.machine.look().today().unwrap();
    today - (today - MADE) % (30 * 86_400)
}

/// The root's work: a new key with one of the writers' sets, or a newer CRL.
pub struct Roots {
    signer: fn(usize) -> Signer,
    key: usize,
    generation: u32,
    crl: u64,
    /// The CRL's octets, since a number has one list.
    list: &'static [u8],
    /// How long the realm keeps its log.
    keep: u32,
    /// The disk has moved, and no new key has come since. Then nothing is
    /// signed.
    pub restored: bool,
}

impl Roots {
    /// Those of a realm that was just founded.
    pub fn new(signer: fn(usize) -> Signer) -> Self {
        Self {
            signer,
            key: TREE,
            generation: 1,
            crl: 1,
            list: EMPTY_CRL,
            keep: 365,
            restored: false,
        }
    }

    pub fn new_key<S: Scheme>(
        &mut self,
        life: &mut Life<S>,
        shop: &mut Shop,
        rng: &mut Rng,
        met: &Met,
    ) {
        let wish = shop.wish(rng, life.next());
        if wish.broken || wish.idle {
            return;
        }
        let keys = [TREE, NEXT, LATER];
        let key = keys[(self.generation as usize) % keys.len()];
        let generation = self.generation + 1;
        let from = issued(life);
        let (number, list) = match rng.below(2) {
            0 => (self.crl, self.list),
            _ => (self.crl + 1, crl_from(self.crl + 1, from, 90, &[])),
        };
        // The key service has made a new key, and keeps the old one until
        // the new one is taken.
        life.machine.sim().signer = (self.signer)(key);
        let certificate = tree_from(ROOT_CER, generation, key, from, 90);
        let mut set = wish.set.clone();
        let keep = *rng.pick(&[7, 20, 365]).unwrap();
        if keep != self.keep && set.changes.len() < 64 {
            let record = |keep| realm_record(realm(), keep);
            let change = Ask::put(Key::Realm.path(), record(keep), Some(record(self.keep)));
            set = Asks {
                next: set.next,
                ..Asks::new(set.changes.into_iter().chain([change]))
            };
        }
        let done = life.turn(|s| replace_key(s, &CEREMONY, &set, certificate, list));
        if life.settle(&set) {
            *shop = wish.then.clone();
            (self.key, self.generation) = (key, generation);
            (self.crl, self.list, self.keep) = (number, list, life.plain.keeps() as u32);
            self.restored = false;
            more(&met.keys);
            assert!(matches!(
                done,
                Done::Crashed
                    | Done::Well(Ok(_) | Err(SetError::Unsigned(_) | SetError::Unfinished))
            ));
        } else {
            life.machine.sim().signer = (self.signer)(self.key);
            if let Done::Well(done) = done {
                refused(life, done.unwrap_err(), false, met);
            }
        }
    }

    pub fn new_crl<S: Scheme>(&mut self, life: &mut Life<S>, met: &Met) {
        let list = crl_from(self.crl + 1, issued(life), 90, &[]);
        let done = life.turn(|s| set_crl(s, &CEREMONY, list));
        let stored = life.settle(&Asks::default());
        if stored {
            (self.crl, self.list) = (self.crl + 1, list);
            more(&met.crls);
        }
        if let Done::Well(Err(e)) = done {
            refused(life, e, stored, met);
        }
    }
}

/// The disk goes into another node, whose key service knows whose it was.
pub fn moves<S: Scheme>(life: &mut Life<S>, roots: &mut Roots, met: &Met) {
    {
        let mut sim = life.machine.sim();
        // What the last move left half done has to come first.
        let id = sim.state_id();
        if !sim.durable.contains_key(&id) {
            return;
        }
        let was = sim.identity.node;
        let next = (1..=9).find(|n| authority(*n) != was).unwrap();
        sim.crash(true);
        sim.moves(next, Some(was));
    }
    life.restart(true);
    roots.restored = true;
    more(&met.moves);
}

/// All goes well from now on, and a new key comes if one is needed.
pub fn end_well<S: Scheme>(life: &mut Life<S>, shop: &mut Shop, roots: &mut Roots, met: &Met) {
    life.machine.sim().all_well();
    life.machine.sim().wrong = 0;
    life.idle();
    shop.collected(&life.collected);
    let mut rng = Rng::new(1);
    let mut bound = super::Bound::new(100, 60);
    while life.service.phase() == Phase::Restored {
        bound.step();
        life.machine.sim().now += 30 * SECOND;
        roots.new_key(life, shop, &mut rng, met);
    }
    life.recover();
    // A piece of upkeep that failed is tried again in a minute.
    life.machine.sim().now += 60 * SECOND;
    life.idle();
}

fn live<S: Scheme>(seed: u64, signer: fn(usize) -> Signer, met: &Met) {
    let mut rng = Rng::new(seed);
    let mut life = Life::<S>::founded(seed, signer(TREE));
    let mut roots = Roots::new(signer);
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
    // In some lives a part of the log gets old.
    let quiet = *rng.pick(&[2, 20, 80]).unwrap();
    let own = Rng::new(rng.next());
    life.machine.sim().reset(fates(own, weather));
    let mut starts = life.starts;
    for _ in 0..1 + rng.below(STEPS) {
        let restored = life.service.phase() == Phase::Restored;
        match rng.below(100) {
            0..30 if restored => roots.new_key(&mut life, &mut shop, &mut rng, met),
            0..66 => write(&mut life, &mut shop, &mut rng, met),
            66 | 67 => roots.new_key(&mut life, &mut shop, &mut rng, met),
            68 => roots.new_crl(&mut life, met),
            69 if rng.percent(30) => moves(&mut life, &mut roots, met),
            // The node's clock is wrong for a while.
            69 => {
                let wrong = rng.below(800 * 86_400) as i64 - 400 * 86_400;
                life.machine.sim().wrong = wrong;
                more(&met.clocks);
            }
            70..92 => read(&mut life, &mut rng),
            92..96 => life.machine.sim().now += rng.below(120 * SECOND),
            // Days in which nobody comes. The clock is right by then, since a
            // date that goes on evenly for a day is taken for the true one.
            96 | 97 => {
                let mut sim = life.machine.sim();
                sim.wrong = 0;
                sim.now += rng.below(quiet * 86_400) * SECOND;
            }
            power => life.restart(power == 98),
        }
        // The program calls this after every message, unless the next one
        // waits already.
        for _ in 0..rng.below(8) {
            life.turn(|s| s.background());
        }
        shop.collected(&life.collected);
        met.collected
            .fetch_add(life.collected.len() as u64, Ordering::Relaxed);
        life.collected.clear();
        // Each step moves the clock on a little.
        life.machine.sim().now += rng.below(10 * SECOND);
        assert_ne!(
            life.service.phase(),
            Phase::Damaged,
            "{:?}",
            life.machine.look().notes
        );
        let phase = life.service.phase();
        let signs = matches!(phase, Phase::Serving | Phase::Unsigned);
        assert!(!(roots.restored && signs), "{phase:?} after a move");
        if life.starts != starts {
            starts = life.starts;
            life.check();
        }
    }
    met.starts.fetch_add(life.starts.into(), Ordering::Relaxed);
    end_well(&mut life, &mut shop, &mut roots, met);
    life.check();
    life.all_removed();
    met.removed
        .fetch_add(life.log.removed.len() as u64, Ordering::Relaxed);
    met.erased.fetch_add(life.log.erased, Ordering::Relaxed);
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
        return live::<S>(seed, signer, &met);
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
                    let failed = std::panic::catch_unwind(|| live::<S>(seed, signer, &met));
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
         {} broken, {} that changed nothing, {} new keys, {} new CRLs, {} moves, {} wrong clocks, \
         {} collected, {} swept, {} erased",
        began.elapsed(),
        count(&met.epochs),
        count(&met.starts),
        count(&met.unfinished),
        count(&met.unsigned),
        count(&met.refused),
        count(&met.broken),
        count(&met.idle),
        count(&met.keys),
        count(&met.crls),
        count(&met.moves),
        count(&met.clocks),
        count(&met.collected),
        count(&met.removed),
        count(&met.erased),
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
        &met.keys,
        &met.crls,
        &met.moves,
        &met.clocks,
        &met.collected,
        &met.removed,
        &met.erased,
    ] {
        assert!(count(met) >= seeds / 10);
    }
}
