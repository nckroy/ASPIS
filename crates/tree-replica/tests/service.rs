// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The replica against the real service, `aspis-authz`, over whole lives of
//! it from seeds: crashes, a storage and a key service that fail, new keys and
//! CRLs, and disks that move into another node. The signatures are real, since
//! a replica believes no others.
//!
//! What must hold at every step, whatever happens:
//!
//! - The tree that a replica shows is that of a signed epoch, and its root is
//!   the one that the disk has.
//! - It is shown until the realm's bound after the last request whose answer
//!   confirmed it, or an epoch before it, and not a millisecond longer.
//! - After a restore, until a new key comes, nothing is confirmed, and a
//!   replica that starts gets no root (Claude's default for a question that is
//!   open for the project owner: `aspis_authz::restore`).

mod common;

use std::{
    cell::RefCell,
    collections::BTreeMap,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Instant,
};

use aspis_authz::{Caller, Composite, error::ReadError, service::Phase};
use aspis_interfaces::aspis::tree::v1::types::FileKind;
use aspis_tree::{Hash, Item, Path, Prefix, root::SignedRoot};
use aspis_tree_replica::{
    Certificates, Next, Pins, Problem, Replica, Roots, Seen, Time, Tree,
    source::{Clock, Newest, Page, Part, Proved, Refused, Source, Trust},
};
use aspis_x509::EnterpriseNumber;
use common::{
    MS, SECOND,
    authz::{
        Bound, Rng,
        check::Plain,
        lives::{self, Met, Weather},
        model::*,
        papers::*,
        records::*,
        runs,
        shop::Shop,
        sim::{Fate, Op},
    },
    model::root_of,
    rest,
};

const STEPS: u64 = 200;

/// The realm's bound, which no set changes.
const BOUND: u64 = 600 * SECOND;

/// The service, and what it has answered.
struct Inner {
    life: Life<Composite>,
    caller: &'static Caller<'static>,
    /// How often in 100 a call gets no answer, though it was made.
    lost: u64,
    rng: Rng,
    /// When the last request went out whose answer said that this epoch is the
    /// newest, and that no later one waits.
    confirmed: BTreeMap<u64, u64>,
    /// The tree of each epoch that was seen.
    trees: BTreeMap<u64, Plain>,
    roots_in_restored: u32,
}

#[derive(Clone)]
struct Service(Rc<RefCell<Inner>>);

fn refused(e: ReadError) -> Refused {
    match e {
        ReadError::NotYours => panic!("the role is too small"),
        ReadError::NotNow => Refused::NotNow,
        ReadError::Moved(newest) => Refused::Moved(newest),
        ReadError::Gone => Refused::Gone,
        ReadError::NoRecord | ReadError::NoFile | ReadError::NoEntry => Refused::Absent,
    }
}

impl Service {
    fn new(life: Life<Composite>, caller: &'static Caller<'static>, rng: Rng) -> Self {
        Self(Rc::new(RefCell::new(Inner {
            life,
            caller,
            lost: 0,
            rng,
            confirmed: BTreeMap::new(),
            trees: BTreeMap::new(),
            roots_in_restored: 0,
        })))
    }

    fn at(&self) -> std::cell::RefMut<'_, Inner> {
        self.0.borrow_mut()
    }

    fn now(&self) -> Time {
        Time(self.at().life.machine.look().now)
    }

    /// One call, which takes a while. The service may crash in it, and the
    /// answer may be lost.
    fn call<T>(
        &self,
        act: impl FnOnce(
            &mut aspis_authz::Authz<common::authz::sim::Machine, Composite>,
            &Caller<'_>,
        ) -> Result<T, ReadError>,
    ) -> Result<T, Refused> {
        let mut inner = self.at();
        let Inner { life, caller, .. } = &mut *inner;
        let done = life.turn(|s| act(s, caller));
        let slow = inner.rng.below(200 * MS);
        inner.life.machine.sim().now += slow;
        let lost = inner.lost;
        match done {
            Done::Crashed => Err(Refused::NotNow),
            Done::Well(_) if inner.rng.percent(lost) => Err(Refused::NotNow),
            Done::Well(done) => done.map_err(refused),
        }
    }
}

impl Source for Service {
    fn newest(&mut self) -> Result<Newest, Refused> {
        let before = self.now().0;
        let newest = self.call(|s, caller| {
            let newest = s.newest(caller)?;
            Ok(Newest {
                root: newest.root.map(<[u8]>::to_vec),
                current: newest.current,
                crl_number: newest.crl_number,
            })
        })?;
        let mut inner = self.at();
        if let Some(root) = newest.root.as_ref().filter(|_| newest.current) {
            let epoch = SignedRoot::decode(root).unwrap().body().epoch();
            inner.confirmed.insert(epoch.get(), before);
        }
        let restored = inner.life.service.phase() == Phase::Restored;
        inner.roots_in_restored += u32::from(restored && newest.root.is_some());
        Ok(newest)
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        self.call(|s, caller| {
            let trust = s.trust(caller)?;
            Ok(Trust {
                certificate: trust.certificate,
                crl_number: trust.crl_number,
                crl_length: trust.crl_length,
            })
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        self.call(|s, caller| s.file(caller, which, from).map(part))
    }

    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused> {
        self.call(|s, caller| s.changes(caller, epoch, from).map(part))
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        let (items, more) = self.call(|s, caller| s.list(caller, epoch, &[], after))?;
        Ok(Page { items, more })
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        self.call(|s, caller| s.record(caller, epoch, path.octets(), from).map(part))
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        self.call(|s, caller| {
            let proved = s.prove(caller, path.octets())?;
            Ok(Proved {
                epoch: proved.epoch,
                record: proved.record,
                proof: proved.proof,
            })
        })
    }
}

impl Clock for Service {
    fn date(&mut self) -> Option<i64> {
        self.at().life.machine.look().today()
    }
}

fn part(answer: aspis_authz::service::Answer) -> Part {
    Part {
        octets: answer.part,
        length: answer.length,
    }
}

fn roots(service: &Service, seen: Seen, seed: u64) -> Roots<Service> {
    let pins = Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen,
    };
    Roots::new(
        service.clone(),
        Some(EnterpriseNumber::example()),
        &pins,
        seed,
    )
    .unwrap()
}

fn plain(tree: &Tree) -> Plain {
    let mut out = Plain::default();
    for item in tree.items(Prefix::from_octets(0, [0; 33]).unwrap(), None) {
        match item.unwrap() {
            (Item::Leaf { path, .. }, Some(record)) => {
                out.records.insert(path, record.to_vec());
            }
            (Item::Marker { prefix, epoch }, None) => {
                out.markers.insert(prefix, epoch);
            }
            other => panic!("{other:?}"),
        }
    }
    out
}

/// What the runs met.
#[derive(Default)]
struct Counts {
    shown: AtomicU64,
    stale: AtomicU64,
    epochs: AtomicU64,
    restored: AtomicU64,
    calls: AtomicU64,
}

fn add(count: &AtomicU64, n: u64) {
    count.fetch_add(n, Ordering::Relaxed);
}

/// A replica, and what the test knows of it.
struct Watched {
    replica: Replica<Service>,
    /// The last root that was looked at.
    looked: Option<Hash>,
}

impl Watched {
    fn new(service: &Service, seen: Seen, seed: u64) -> Self {
        Self {
            replica: Replica::new(roots(service, seen, seed), seed),
            looked: None,
        }
    }

    /// All that must hold, now.
    fn check(&mut self, service: &Service, counts: &Counts) {
        let now = service.now();
        let inner = service.at();
        let sim = inner.life.machine.look();
        let tree = match self.replica.decide_on(now) {
            Ok(tree) => tree,
            Err(stale) => {
                assert!((1_000..=30_000).contains(&stale.retry_after_ms));
                return add(&counts.stale, 1);
            }
        };
        add(&counts.shown, 1);
        let body = tree.root().body();
        assert_eq!(tree.epoch(), body.epoch().get());
        assert_eq!(sim.bodies[&tree.epoch()], body.octets(), "not the disk's");
        // At this time somebody last heard that the tree has all there is.
        let heard = inner.confirmed.range(..=tree.epoch()).map(|(_, at)| *at);
        let heard = heard.max().expect("nobody confirmed it");
        assert!(now.0 < heard + BOUND, "older than the realm allows");
        let end = tree.stands_until().unwrap();
        assert!(end.0 <= heard + BOUND && end > now);
        assert!(self.replica.decide_on(Time(end.0 - MS)).is_ok());
        assert!(self.replica.decide_on(end).is_err());

        if self.looked != Some(*tree.root().hash()) {
            self.looked = Some(*tree.root().hash());
            add(&counts.epochs, 1);
            let plain = plain(tree);
            assert_eq!(root_of(&plain), body.contents().tree);
            if let Some(there) = inner.trees.get(&tree.epoch()) {
                assert_eq!(plain, *there);
            }
        }
    }

    fn step(&mut self, service: &Service, steps: u64, counts: &Counts) {
        for _ in 0..steps {
            let now = service.now();
            if matches!(self.replica.next(now), Next::At(then) if then > now) {
                break;
            }
            self.replica.step(now);
            add(&counts.calls, 1);
            self.check(service, counts);
        }
    }
}

/// Runs one life of the service, with a replica that reads from it.
fn live(seed: u64, counts: &Counts) {
    let mut rng = Rng::new(seed);
    let met = Met::default();
    let life = Life::<Composite>::founded(seed, real(TREE));
    let service = Service::new(life, &REPLICA, Rng::new(rng.next()));
    let mut papers = lives::Roots::new(real);
    let mut shop = Shop::default();
    let mut watched = Watched::new(&service, Seen::default(), rng.next());
    let call = *rng.pick(&[0, 1_000, 5_000, 20_000]).unwrap();
    let weather = Weather { call, page: 20 };
    let own = Rng::new(rng.next());
    service
        .at()
        .life
        .machine
        .sim()
        .reset(lives::fates(own, weather));
    service.at().lost = *rng.pick(&[0, 2, 20]).unwrap();

    for _ in 0..20 + rng.below(STEPS) {
        {
            let mut inner = service.at();
            let life = &mut inner.life;
            let restored = life.service.phase() == Phase::Restored;
            match rng.below(100) {
                0..15 if restored => papers.new_key(life, &mut shop, &mut rng, &met),
                0..50 => lives::write(life, &mut shop, &mut rng, &met),
                50..53 => papers.new_key(life, &mut shop, &mut rng, &met),
                53 | 54 => papers.new_crl(life, &met),
                55 => lives::moves(life, &mut papers, &met),
                56..75 => life.machine.sim().now += rng.below(90 * SECOND),
                75 | 76 => life.machine.sim().now += rng.below(2 * BOUND),
                77 => life.restart(rng.percent(50)),
                _ => {}
            }
            for _ in 0..rng.below(6) {
                life.turn(|s| s.background());
            }
            shop.collected(&life.collected);
            life.collected.clear();
            life.machine.sim().now += rng.below(3 * SECOND);
            let (epoch, plain) = (life.epoch, life.plain.clone());
            inner.trees.insert(epoch, plain);
        }
        watched.check(&service, counts);
        if rng.percent(3) {
            // The replica's program starts again, with what it had seen or as
            // a new one, on a day when all papers are in force.
            let seen = watched.replica.roots().seen();
            watched = Watched::new(&service, seen, rng.next());
        }
        // The eventcount advances with each epoch, and a program may be slow
        // to see it.
        if rng.percent(60) {
            watched.replica.changed();
        }
        watched.step(&service, rng.below(12), counts);

        if service.at().life.service.phase() == Phase::Restored {
            add(&counts.restored, 1);
            let mut new = Watched::new(&service, Seen::default(), rng.next());
            new.step(&service, 4, counts);
            assert!(new.replica.roots().newest().is_none());
        }
        assert_eq!(service.at().roots_in_restored, 0, "a root in `restored`");
    }

    // All goes well from now on, with new papers.
    {
        let mut inner = service.at();
        inner.lost = 0;
        let life = &mut inner.life;
        lives::end_well(life, &mut shop, &mut papers, &met);
        // The last of the service's own work deleted things too.
        shop.collected(&life.collected);
        papers.new_crl(life, &met);
        let before = life.epoch;
        let mut bound = Bound::new(100, 60);
        while life.epoch == before {
            bound.step();
            life.machine.sim().now += 30 * SECOND;
            papers.new_key(life, &mut shop, &mut rng, &met);
        }
        life.recover();
        life.check();
    }
    let pins = Watched::new(&service, Seen::default(), rng.next());
    for mut watched in [watched, pins] {
        watched.replica.changed();
        let mut bound = Bound::new(5_000, 60);
        loop {
            bound.step();
            let now = service.now();
            match watched.replica.next(now) {
                Next::At(then) if then > now => {
                    let problem = watched.replica.problem();
                    if watched.replica.decide_on(now).is_ok() && problem.is_none() {
                        break;
                    }
                    service.at().life.machine.sim().now = then.0;
                }
                _ => watched.step(&service, 1, counts),
            }
        }
        let inner = service.at();
        let now = Time(inner.life.machine.look().now);
        let tree = watched.replica.decide_on(now).unwrap();
        assert_eq!(tree.epoch(), inner.life.epoch);
        assert_eq!(plain(tree), inner.life.plain);
    }
}

/// So many lives, or the one of `REPLICA_SEED`.
#[test]
fn it_never_shows_what_wasnt_signed_or_is_too_old() {
    let counts = Counts::default();
    if let Ok(seed) = std::env::var("REPLICA_SEED") {
        return live(seed.parse().unwrap(), &counts);
    }
    let (seeds, next) = (runs(24), AtomicU64::new(0));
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
                    let failed = std::panic::catch_unwind(|| live(seed, &counts));
                    if let Err(e) = failed {
                        eprintln!("REPLICA_SEED={seed}");
                        next.store(seeds, Ordering::Relaxed);
                        std::panic::resume_unwind(e);
                    }
                }
            });
        }
    });
    let count = |n: &AtomicU64| n.load(Ordering::Relaxed);
    println!(
        "{seeds} lives in {:?}: {} times a tree, {} times stale, {} epochs, {} steps, {} in \
         `restored`",
        began.elapsed(),
        count(&counts.shown),
        count(&counts.stale),
        count(&counts.epochs),
        count(&counts.calls),
        count(&counts.restored),
    );
    for met in [
        &counts.shown,
        &counts.stale,
        &counts.epochs,
        &counts.restored,
    ] {
        assert!(count(met) >= seeds, "the lives don't meet it");
    }
}

/// The disk went into another node. What runs keeps its tree until the bound,
/// and what starts gets none, until a new key comes.
#[test]
fn a_restored_disk_confirms_nothing() {
    let life = Life::<Composite>::founded(1, real(TREE));
    let service = Service::new(life, &REPLICA, Rng::new(1));
    let counts = Counts::default();
    let mut runs = Watched::new(&service, Seen::default(), 1);
    runs.step(&service, 100, &counts);
    let last = runs.replica.roots().confirmed().unwrap();
    assert!(runs.replica.decide_on(service.now()).is_ok());

    let mut papers = lives::Roots::new(real);
    lives::moves(&mut service.at().life, &mut papers, &Met::default());
    service.at().life.idle();
    assert_eq!(service.at().life.service.phase(), Phase::Restored);
    let mut starts = Watched::new(&service, Seen::default(), 2);
    let mut bound = Bound::new(200, 60);
    while service.now() < last.after(BOUND + 60 * SECOND) {
        bound.step();
        for replica in [&mut starts, &mut runs] {
            replica.replica.changed();
            replica.step(&service, 5, &counts);
        }
        assert_eq!(starts.replica.problem(), Some(Problem::NoRoot));
        let now = service.now();
        assert!(starts.replica.decide_on(now).is_err());
        let shown = runs.replica.decide_on(now).is_ok();
        assert_eq!(shown, now < last.after(BOUND));
        service.at().life.machine.sim().now += 20 * SECOND;
    }

    service.at().life.machine.sim().signer = real(NEXT);
    let from = service.at().life.machine.look().today().unwrap();
    let key = tree_from(ROOT_CER, 2, NEXT, from, 90);
    let list = crl_from(2, from, 90, &[]);
    let epoch = service.at().life.new_key(&Asks::default(), key, list);
    assert_eq!(epoch, Ok(2));
    for replica in [&mut starts, &mut runs] {
        replica.replica.changed();
        replica.step(&service, 100, &counts);
        let tree = replica.replica.decide_on(service.now()).unwrap();
        assert_eq!(tree.epoch(), 2);
    }
}

/// C29's role is enough for what it asks, the realm's record included.
#[test]
fn the_network_servers_role_is_enough() {
    let life = Life::<Composite>::founded(1, real(TREE));
    let service = Service::new(life, &NETWORK, Rng::new(1));
    let mut asker = Certificates::new(roots(&service, Seen::default(), 1), 1);
    let node = aspis_x509::Certificate::decode(include_bytes!("../../x509/tests/data/node.cer"));
    let rpc = aspis_x509::Certificate::decode(include_bytes!("../../x509/tests/data/rpc-ca.cer"));
    let (node, rpc) = (node.unwrap(), rpc.unwrap());
    let root = aspis_x509::Certificate::decode(ROOT_CER).unwrap();
    let anchor = aspis_x509::TrustAnchor::from_root(&root, &domain()).unwrap();
    let path = aspis_x509::path::validate(
        &node,
        &[rpc.as_der()],
        &anchor,
        &domain(),
        aspis_x509::path::Purpose::RpcNode,
        aspis_x509::UnixTime::new(MADE).unwrap(),
    )
    .unwrap();
    let before = service.now();
    let status = asker.ask(&path.lookup(), before).unwrap();
    assert_eq!(status.epoch, 1);
    assert_eq!(status.stands_until, before.after(BOUND));
    // The tree has none of them yet.
    assert!(path.resolve(status.statuses).is_err());
}

/// While the service reads back a commit whose answer was lost, it says that
/// something may wait, and not that its disk is an older one.
#[test]
fn a_lost_commit_is_waited_for() {
    let life = Life::<Composite>::founded(1, real(TREE));
    let set = Asks::new([Ask::put(person_path(1), person_record(1, true), None)]);
    life.machine.sim().reset(|_, op| match op {
        Op::Commit => Fate::Silent { done: true },
        _ => Fate::Well(MS),
    });
    let service = Service::new(life, &REPLICA, Rng::new(1));
    let mut roots = roots(&service, Seen::default(), 1);
    assert_eq!(rest(&mut roots, service.now()), None);
    let done = service.at().life.send(&REGISTRY, &set);
    assert_eq!(done, Err(aspis_authz::SetError::Unfinished));
    roots.changed();
    assert_eq!(rest(&mut roots, service.now()), Some(Problem::Waiting));
    assert_eq!(roots.newest().unwrap().body().epoch().get(), 1);
    assert!(service.at().life.settle(&set));
    service.at().life.recover();
    roots.changed();
    assert_eq!(rest(&mut roots, service.now()), None);
    assert_eq!(roots.newest().unwrap().body().epoch().get(), 2);
}
