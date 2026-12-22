// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap the authorization service takes (C30a), for its program's
//! row: a start, the largest sets and every call that reads, on the tree of
//! 30,000 nodes with scattered free slots that `crates/authz/tests/limits.rs`
//! counts pages on, with real signatures. It is here since counting needs an
//! allocator, which needs `unsafe`, and `fuzz-alloc` is one.
//!
//! What the model of the machine allocates isn't the service's, nor are the
//! octets of a request, which are in its message.

use std::{cell::Cell, rc::Rc};

use aspis_authz::{
    Authz, Caller, Composite, SetError,
    service::{Next, Phase},
    world::*,
};
use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_interfaces::aspis::authz::v1::methods::submit;
use aspis_object_id::ObjectId;
use aspis_tree::root::Date;
use aspis_x509::EnterpriseNumber;
use fuzz_alloc::{Bounded, live, peak, reset_peak};
use idl_rt::view::{Bytes, Seq, Unknown};

#[allow(clippy::duplicate_mod)]
#[path = "../../../crates/authz/tests/common/mod.rs"]
mod authz;

use authz::{Bound, full::*, model::*, papers::*, records::*, sim::Machine};

#[global_allocator]
static ALLOC: Bounded = Bounded::mib(1024);

/// The heap of the service's program (`aspis_rt::heap`), and the most that
/// may be used of it: a quarter is for what the program itself keeps, and
/// for the holes between blocks.
const HEAP: usize = 512 * 1024;
const MOST: usize = HEAP / 4 * 3;
/// The most of its stack that the service may have used when it calls out, of
/// the program's 256 KiB.
const STACK: usize = 64 * 1024;

/// What is live, and whose it is.
#[derive(Clone, Default)]
struct Meter(Rc<Counts>);

#[derive(Default)]
struct Counts {
    /// The octets that aren't the service's.
    others: Cell<usize>,
    /// The most that were the service's.
    most: Cell<usize>,
    /// Where the turn's stack begins, and how deep a call to the world was.
    stack: Cell<usize>,
    depth: Cell<usize>,
}

/// About where the stack ends now.
#[inline(never)]
fn stack_now() -> usize {
    let here = 0u8;
    std::ptr::from_ref(std::hint::black_box(&here)).addr()
}

impl Meter {
    fn look(&self) {
        let own = peak().saturating_sub(self.0.others.get());
        self.0.most.set(self.0.most.get().max(own));
    }

    /// A call that leaves the service. What it allocates is another's, except
    /// for the `given` octets that it gives the service.
    fn outside<T>(&self, call: impl FnOnce() -> T, given: impl FnOnce(&T) -> usize) -> T {
        self.look();
        let depth = self.0.stack.get().saturating_sub(stack_now());
        self.0.depth.set(self.0.depth.get().max(depth));
        let before = live();
        let out = call();
        let others = self.0.others.get() + live() - before - given(&out);
        self.0.others.set(others);
        reset_peak();
        out
    }
}

/// The model's machine, with each call to it left out of the count.
struct Apart(Machine, Meter);

/// The octets in a box that may have been given.
fn boxed<const N: usize, E>(given: &Result<Box<[u8; N]>, E>) -> usize {
    given.as_ref().map_or(0, |_| N)
}

impl Clock for Apart {
    fn now(&mut self) -> Time {
        self.0.now()
    }
}

impl Entropy for Apart {
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), NoEntropy> {
        self.1.outside(|| self.0.generate(out, until), |_| 0)
    }
}

impl Calendar for Apart {
    fn date(&mut self, until: Time) -> Option<Date> {
        self.1.outside(|| self.0.date(until), |_| 0)
    }
}

impl Files for Apart {
    fn revert(&mut self, until: Time) -> Result<(), StoreError> {
        self.1.outside(|| self.0.revert(until), |_| 0)
    }

    fn open(&mut self, file: File, id: &ObjectId, until: Time) -> Result<Option<u64>, StoreError> {
        self.1.outside(|| self.0.open(file, id, until), |_| 0)
    }

    fn close(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.1.outside(|| self.0.close(file, until), |_| 0)
    }

    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        until: Time,
    ) -> Result<ObjectId, StoreError> {
        let make = || self.0.create(file, random, size, until);
        self.1.outside(make, |_| 0)
    }

    fn delete(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.1.outside(|| self.0.delete(file, until), |_| 0)
    }

    fn resize(&mut self, file: File, size: u64, until: Time) -> Result<(), StoreError> {
        self.1.outside(|| self.0.resize(file, size, until), |_| 0)
    }

    fn read(&mut self, file: File, at: u64, out: &mut [u8]) {
        self.1.outside(|| self.0.read(file, at, out), |()| 0);
    }

    fn write(&mut self, file: File, at: u64, octets: &[u8]) {
        self.1.outside(|| self.0.write(file, at, octets), |()| 0);
    }

    fn commit(&mut self, files: &[File], until: Time) -> Result<(), StoreError> {
        self.1.outside(|| self.0.commit(files, until), |_| 0)
    }
}

impl KeyService for Apart {
    fn identity(&mut self, until: Time) -> Result<Identity, NoKey> {
        self.1.outside(|| self.0.identity(until), |_| 0)
    }

    fn public_key(&mut self, until: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        self.1.outside(|| self.0.public_key(until), boxed)
    }

    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        until: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        self.1.outside(|| self.0.sign(digest, until), boxed)
    }
}

impl Watcher for Apart {
    fn changed(&mut self) {
        self.1.outside(|| self.0.changed(), |()| 0);
    }

    fn note(&mut self, note: Note) {
        self.1.outside(|| self.0.note(note), |()| 0);
    }
}

/// A service whose heap is measured.
struct Measured {
    machine: Machine,
    meter: Meter,
    service: Authz<Apart, Composite>,
    /// What it keeps between turns.
    own: usize,
    /// What must be on the disk. Its own service isn't used.
    life: Life<Composite>,
}

impl Measured {
    fn new(life: Life<Composite>) -> Self {
        let machine = &life.machine;
        let meter = Meter::default();
        let apart = Apart(machine.clone(), meter.clone());
        let before = live();
        let service = Authz::new(apart, Some(EnterpriseNumber::example()));
        Self {
            own: live() - before,
            machine: machine.clone(),
            meter,
            service,
            life,
        }
    }

    /// One turn, and the most heap in it. What the turn gives is still there
    /// at its end, and gone after.
    fn turn<T, U>(
        &mut self,
        act: impl FnOnce(&mut Authz<Apart, Composite>) -> T,
        then: impl FnOnce(T) -> U,
    ) -> (U, usize) {
        self.machine.sim().begin_turn();
        self.meter.0.others.set(live() - self.own);
        self.meter.0.most.set(0);
        self.meter.0.stack.set(stack_now());
        reset_peak();
        let done = then(act(&mut self.service));
        self.meter.look();
        self.own = live() - self.meter.0.others.get();
        self.machine.sim().end_turn();
        self.life.follow();
        (done, self.meter.0.most.get())
    }

    fn show<T, U>(
        &mut self,
        what: &str,
        act: impl FnOnce(&mut Authz<Apart, Composite>) -> T,
        then: impl FnOnce(T) -> U,
    ) -> U {
        let (done, most) = self.turn(act, then);
        self.held(what, most);
        done
    }

    fn held(&self, what: &str, most: usize) {
        let kib = |octets: usize| octets.div_ceil(1024);
        println!("{what}: {} KiB, then {} KiB", kib(most), kib(self.own));
        assert!(most <= MOST, "{what} takes {most} octets");
    }

    /// The service's own work, until it has none.
    fn idle(&mut self, what: &str) {
        let mut bound = Bound::new(20_000, 60);
        let mut most = 0;
        loop {
            bound.step();
            let (next, took) = self.turn(|s| s.background(), |next| next);
            most = most.max(took);
            match next {
                Next::Now => {}
                Next::At(Time(at)) => self.machine.sim().now = at,
                Next::Idle(_) => break,
            }
        }
        self.held(what, most);
        assert_eq!(self.service.phase(), Phase::Serving);
    }

    fn submit(
        &mut self,
        what: &str,
        caller: &Caller<'_>,
        set: &Asks,
    ) -> Result<(u64, bool), SetError> {
        self.machine.sim().now += set.takes();
        let (changes, records) = (set.types(), set.records());
        let request = submit::Request {
            changes: Seq::from(&changes[..]),
            records: Bytes::from(&records[..]),
            next: None,
            actor: None,
            unknown_: Unknown::default(),
        };
        self.show(what, |s| s.submit(caller, &request), |done| done)
    }
}

#[test]
fn the_largest_sets_fit_in_the_heap() {
    let (life, policies) = full::<Composite>(real(TREE));
    life.machine.sim().crash(true);
    let mut service = Measured::new(life);
    service.idle("a start");

    // The sets of `limits.rs`.
    let some = |i: u32| i * (policies / 64);
    let long = Asks::new((0..64).map(|i| {
        let (path, old) = small(some(i));
        Ask::put(path, longer(some(i), 131_072 / 64 - 40), Some(old))
    }));
    let done = service.submit("64 records of 2 KB", &POLICY, &long);
    assert_eq!(done, Ok((service.life.epoch + 1, true)));
    service.life.stored(&long);

    let gone = |weeks: std::ops::Range<u32>| {
        Asks::new(weeks.map(|week| {
            let (path, record) = deep(week);
            Ask::delete(path, &record)
        }))
    };
    // More nodes than a writer's set may take, and more pages than the root's.
    let done = service.submit("64 deep deletions, refused", &CA, &gone(0..WEEKS));
    assert_eq!(done, Err(SetError::NoSpace));
    let signer = std::mem::replace(&mut service.machine.sim().signer, real(NEXT));
    let from = service.machine.look().today().unwrap();
    let key = tree_from(ROOT_CER, 2, NEXT, from - from % 86_400, 30);
    let done = service.show(
        "64 of them with a new key, refused",
        |s| replace_key(s, &CEREMONY, &gone(0..WEEKS), key, EMPTY_CRL),
        |done| done,
    );
    assert_eq!(done, Err(SetError::Spread));
    service.machine.sim().signer = signer;
    let set = gone(0..WEEKS / 2);
    let done = service.submit("32 deep deletions", &CA, &set);
    assert_eq!(done, Ok((service.life.epoch + 1, true)));
    service.life.stored(&set);
    // The long records' room is free again after this.
    let set = Asks::new((0..64).map(|i| {
        let path = small(some(i)).0;
        Ask::delete(path, &longer(some(i), 131_072 / 64 - 40))
    }));
    let done = service.submit("64 deletions", &POLICY, &set);
    assert_eq!(done, Ok((service.life.epoch + 1, true)));
    service.life.stored(&set);
    // So is that of enough nodes for the next one.
    for n in 10..18 {
        let set = Asks::new((0..64).map(|i| {
            let (path, record) = small(some(i) + n);
            Ask::delete(path, &record)
        }));
        let done = service.submit("64 deletions", &POLICY, &set);
        assert_eq!(done, Ok((service.life.epoch + 1, true)));
        service.life.stored(&set);
    }
    // As many octets as a call carries, and as many nodes too.
    let mut both = gone(WEEKS / 2..WEEKS).changes;
    both.extend((0..32).map(|i| {
        let (path, old) = small(some(i) + 2);
        Ask::put(path, longer(some(i) + 2, 131_072 / 32 - 40), Some(old))
    }));
    let both = Asks::new(both);
    let octets = both.records().len();
    assert!((126_000..=131_072).contains(&octets), "{octets}");
    let done = service.submit("32 of them, with 32 records of 4 KB", &ALL, &both);
    assert_eq!(done, Ok((service.life.epoch + 1, true)));
    service.life.stored(&both);
    // The branches that a revocation leaves are swept.
    let marks = Asks::new((0..64).map(|i| Ask::Revoke(small(some(i) + 1).0.octets().to_vec())));
    let done = service.submit("64 revocations", &POLICY, &marks);
    assert_eq!(done, Ok((service.life.epoch + 1, true)));
    service.life.stored(&marks);
    service.idle("the work after them");

    // What reads.
    let epoch = service.life.epoch;
    let path = small(some(3) + 5).0.octets();
    let list = service.show(
        "list",
        |s| s.list(&REPLICA, epoch, &[], None),
        |r| r.map(|(items, more)| (items.len(), more)),
    );
    assert!(list.is_ok_and(|(len, more)| len > 0 && more));
    let record = |s: &mut Authz<Apart, _>| s.record(&REPLICA, epoch, path, 0);
    assert!(service.show("record", record, |r| r.is_ok()));
    let prove = |s: &mut Authz<Apart, _>| s.prove(&REPLICA, path);
    assert!(service.show("prove", prove, |r| r.is_ok_and(|p| p.record.is_some())));
    // A long entry, of which a part is given.
    let changes = |s: &mut Authz<Apart, _>| s.changes(&REPLICA, epoch - 1, 0);
    let len = service.show("changes", changes, |r| r.map(|a| a.part.len()));
    assert_eq!(len, Ok(8_192));
    let links = |s: &mut Authz<Apart, _>| s.links(1);
    assert_eq!(service.show("links", links, |r| r.map(|l| l.len())), Ok(64));
    let entry = |s: &mut Authz<Apart, _>| s.entry(epoch - 1, true, 0);
    assert!(service.show("entry", entry, |r| r.is_ok()));

    // A year later much has expired, and the log is old.
    let was = service.life.collected.len();
    for _ in 0..60 {
        let days = if service.life.log.erased == 0 { 700 } else { 0 };
        service.machine.sim().now += (days * 86_400 + 60) * SECOND;
        service.idle("collection and erasure");
    }
    assert!(service.life.collected.len() - was > 1_000);
    assert!(service.life.log.erased > 0);
    // The stack at the calls to the world. What a check of a signature takes
    // isn't in it.
    let depth = service.meter.0.depth.get();
    println!("the stack: {} KiB", depth.div_ceil(1024));
    assert!(depth > 0 && depth <= STACK, "{depth} octets of the stack");
    let mut life = service.life;

    // All of it was on the disk.
    life.restart(true);
    life.recover();
    life.check();
}
