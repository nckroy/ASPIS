// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service on a machine of the model, and one life of it.

use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::LazyLock,
};

use aspis_authz::{
    Authz, Caller, Scheme, SetError,
    log::Entry,
    service::{Next, Phase},
    state::State,
    world::*,
};
use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey, PRIVATE_KEY_LEN};
use aspis_interfaces::aspis::{
    audit::v1::types::{Erased, RemovedItem, What, u1 as logged},
    tree::v1::{MINOR, types::Item},
};
use aspis_tree::{
    Path, Prefix, record,
    root::{RootBody, TreeKey},
};
use aspis_x509::EnterpriseNumber;
use idl_rt::wire::{DecodeCx, Mode, Reader};

use super::{
    Bound,
    check::{self, Gone, Plain, Seen},
    papers,
    records::*,
    sim::*,
};

/// Whether a record's end was a day ago, or for a certificate the end of its
/// week.
fn is_over(record: &[u8], today: i64) -> bool {
    const WEEK: i64 = 604_800;
    let end = match record::decode(record).unwrap() {
        record::Entry::Grant(grant) => grant.expires.unwrap().seconds,
        record::Entry::Certificate(c) => (c.not_after.seconds / WEEK + 1) * WEEK,
        other => panic!("{other:?} never expires"),
    };
    end + 86_400 <= today
}

/// The keys of aspis-x509's tests (`crates/x509/tests/data/README.md`).
pub static KEYS: LazyLock<Vec<CompositeSigningKey>> = LazyLock::new(|| {
    let text = include_str!("../../../x509/tests/data/keys.json");
    let field = |name: &str| -> Vec<Vec<u8>> {
        let start = format!("\"{name}\": \"");
        let all = text.split(&start).skip(1);
        all.map(|rest| hex(rest.split('"').next().unwrap()))
            .collect()
    };
    let open = |(private, public): (Vec<u8>, Vec<u8>)| {
        let private: [u8; PRIVATE_KEY_LEN] = private.try_into().unwrap();
        let public = CompositeVerifyingKey::from_bytes(&public).unwrap();
        CompositeSigningKey::from_bytes(&private, &public).unwrap()
    };
    let keys: Vec<_> = field("private")
        .into_iter()
        .zip(field("public"))
        .map(open)
        .collect();
    assert_eq!(keys.len(), 14);
    keys
});

fn hex(s: &str) -> Vec<u8> {
    let octet = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
    (0..s.len()).step_by(2).map(octet).collect()
}

/// The `n`th test key, with a stand-in's signatures.
pub fn cheap(n: usize) -> Signer {
    Signer::Cheap(Box::new(KEYS[n].verifying_key().clone()))
}

/// The `n`th test key, with real ones.
pub fn real(n: usize) -> Signer {
    Signer::Real(&KEYS[n])
}

/// A service that has just started, with the enterprise number that stands
/// for ASPIS's in tests.
pub fn started<S: Scheme>(machine: &Machine) -> Authz<Machine, S> {
    Authz::new(machine.clone(), Some(EnterpriseNumber::example()))
}

/// How a call to the service ended.
#[derive(Debug)]
pub enum Done<T> {
    Well(T),
    /// The program ended in the middle, and another one has started.
    Crashed,
}

impl<T> Done<T> {
    #[track_caller]
    pub fn well(self) -> T {
        match self {
            Self::Well(done) => done,
            Self::Crashed => panic!("the program ended"),
        }
    }
}

/// A service on its machine, and what must be on the disk.
pub struct Life<S: Scheme> {
    pub machine: Machine,
    pub service: Authz<Machine, S>,
    pub plain: Plain,
    pub seen: Seen,
    /// The newest epoch that the disk has.
    pub epoch: u64,
    pub starts: u32,
    /// What the log says.
    pub log: Log,
    /// What revocations cut off, which the log must say sometime.
    pub gone: Vec<Gone>,
    /// What the service has deleted since somebody asked.
    pub collected: Vec<Path>,
}

/// What a reader of the log has learned, from entries that may be erased by
/// now.
#[derive(Default)]
pub struct Log {
    /// The number of the newest entry.
    pub newest: u64,
    /// How many commits were looked at.
    commits: u64,
    /// The true date of each entry, unless the node had none.
    pub dates: BTreeMap<u64, i64>,
    /// The number of the entry that made each epoch.
    pub made: BTreeMap<u64, u64>,
    pub removed: Vec<Gone>,
    /// The last entry that was erased, and the last that was folded.
    pub erased: u64,
    pub folded: u64,
}

impl<S: Scheme> Life<S> {
    /// A service on a new disk of a new node.
    pub fn new(seed: u64, signer: Signer) -> Self {
        let machine = Machine::new(seed, signer);
        let mut life = Self {
            service: started(&machine),
            machine,
            plain: Plain::default(),
            seen: Seen::default(),
            epoch: 0,
            starts: 0,
            log: Log::default(),
            gone: Vec::new(),
            collected: Vec::new(),
        };
        life.idle();
        assert_eq!(life.service.phase(), Phase::NoRealm);
        life
    }

    /// One that has a realm, at epoch 1.
    pub fn founded(seed: u64, signer: Signer) -> Self {
        let mut life = Self::new(seed, signer);
        life.found();
        life
    }

    pub fn found(&mut self) {
        let set = genesis();
        let done = self.turn(|s| set.found(s)).well();
        assert_eq!(done, Ok(1));
        self.stored(&set);
        assert_eq!(self.service.phase(), Phase::Serving);
    }

    /// The key service's key, of this generation.
    pub fn key(&self, generation: u32) -> TreeKey {
        let key = self.machine.look().signer.public().clone();
        TreeKey::new(NonZeroU32::new(generation).unwrap(), key)
    }

    /// A new key for the tree, with changes, when all goes well.
    pub fn new_key(&mut self, set: &Asks, certificate: &[u8], crl: &[u8]) -> Result<u64, SetError> {
        let done = self.turn(|s| papers::replace_key(s, &CEREMONY, set, certificate, crl));
        let done = done.well();
        if let Ok(epoch) = done {
            self.stored(set);
            assert_eq!(epoch, self.epoch);
        }
        done
    }

    /// A newer CRL, when all goes well.
    pub fn new_crl(&mut self, crl: &[u8]) -> Result<u64, SetError> {
        let done = self.turn(|s| papers::set_crl(s, &CEREMONY, crl)).well();
        if let Ok(epoch) = done {
            self.stored(&Asks::default());
            assert_eq!(epoch, self.epoch);
        }
        done
    }

    /// One turn. A crash in it starts the next program.
    pub fn turn<T>(&mut self, act: impl FnOnce(&mut Authz<Machine, S>) -> T) -> Done<T> {
        self.machine.sim().begin_turn();
        let done = catch_unwind(AssertUnwindSafe(|| act(&mut self.service)));
        self.machine.sim().end_turn();
        self.follow();
        match done {
            Ok(done) => Done::Well(done),
            Err(payload) => match payload.downcast::<Crash>() {
                Ok(crash) => {
                    self.restart(crash.power);
                    Done::Crashed
                }
                Err(payload) => resume_unwind(payload),
            },
        }
    }

    /// The program or the machine ends, and starts again.
    pub fn restart(&mut self, power: bool) {
        self.machine.sim().crash(power);
        self.service = started(&self.machine);
        self.starts += 1;
    }

    /// The set was stored as the next epoch.
    pub fn stored(&mut self, set: &Asks) {
        self.epoch += 1;
        self.gone.extend(self.plain.apply(set, self.epoch));
    }

    /// Reads the entry of the last turn's commit, if there was one, and
    /// learns from it what the service did of itself.
    pub fn follow(&mut self) {
        let sim = self.machine.look();
        let commits = sim.stored;
        if commits == std::mem::replace(&mut self.log.commits, commits) {
            return;
        }
        let state = sim.durable_state().unwrap();
        let newest = state.realm.unwrap().newest.number;
        let before = std::mem::replace(&mut self.log.newest, newest);
        if newest == before {
            return;
        }
        assert_eq!(newest, before + 1, "one entry for each commit");
        let (link, octets) = check::newest(&sim, &state);
        let entry = Entry::decode(&octets).unwrap();
        // When it was in truth, whatever the service's clock said.
        let at = entry.who.at.as_ref().map(|at| at.seconds - sim.wrong);
        let today = at.or_else(|| sim.today());
        self.log.dates.extend(today.map(|at| (newest, at)));
        drop(sim);
        let own = entry.who.role.0 == 0;
        assert_eq!(own, entry.who.label.is_empty());
        match &entry.what {
            What::ChangeSet(set) if own => {
                self.epoch += 1;
                for change in set.changes.iter() {
                    let logged::Change::Delete(gone) = change else {
                        panic!("{change:?} by the service");
                    };
                    let path: Vec<u8> = gone.path.0.iter().collect();
                    let path = Path::from_octets(path.try_into().unwrap()).unwrap();
                    let record = self.plain.records.remove(&path).unwrap();
                    assert!(is_over(&record, today.unwrap()), "{path:?} is needed");
                    self.collected.push(path);
                }
            }
            What::Removed(removed) => {
                assert!(own && !removed.items.is_empty());
                for item in removed.items.iter() {
                    self.log.removed.push(match item {
                        RemovedItem::Leaf(leaf) => {
                            let path: Vec<u8> = leaf.path.0.iter().collect();
                            let hash: Vec<u8> = leaf.hash.0.iter().collect();
                            Gone::Leaf(path.try_into().unwrap(), hash.try_into().unwrap())
                        }
                        RemovedItem::Marker(marker) => {
                            Gone::Marker(marker.prefix.to_vec(), marker.epoch)
                        }
                        other => panic!("{other:?}"),
                    });
                }
            }
            What::Erased(erased) => {
                assert!(own);
                self.erased(erased, today, &state);
            }
            _ => assert!(!own),
        }
        let makes = matches!(link.kind, 1 | 3 | 4);
        assert_eq!(link.epoch, self.epoch + u64::from(makes && !own));
        if makes {
            assert!(self.log.made.insert(link.epoch, newest).is_none());
        }
    }

    /// Only what is old enough goes, and all of it in order.
    fn erased(&mut self, erased: &Erased<'_>, today: Option<i64>, state: &State) {
        let log = &mut self.log;
        let folded = state.realm.unwrap().folded.number;
        if erased.first == 0 {
            assert_eq!(erased.last, 0);
            assert!(erased.folded.is_some(), "an entry about nothing");
        } else {
            assert_eq!(erased.first, log.erased + 1);
            log.erased = erased.last;
            // An entry without a date counts from the next one with a date.
            let (_, date) = log.dates.range(erased.last..).next().unwrap();
            let kept = self.plain.keeps() * 86_400;
            assert!(*date + kept < today.unwrap(), "erased too early");
        }
        assert!((1..=log.erased).all(|n| state.segment_of(n).is_none()));
        assert!(state.segment_of(log.erased + 1).is_some());
        if let Some(point) = &erased.folded {
            assert!(point.number == folded && folded > log.folded && folded <= log.erased);
        }
        assert_eq!(erased.folded.is_some(), folded != log.folded);
        log.folded = folded;
    }

    /// Whatever was cut off is in the log, once, when nothing waits.
    #[track_caller]
    pub fn all_removed(&mut self) {
        let state = self.machine.look().durable_state().unwrap();
        assert!(state.sweeps.is_empty());
        self.gone.sort();
        self.log.removed.sort();
        assert_eq!(self.gone, self.log.removed, "what was removed");
    }

    /// Somebody said that there never was a realm on this disk.
    pub fn forget(&mut self) {
        (self.epoch, self.plain, self.seen) = Default::default();
        (self.gone, self.log.removed) = Default::default();
        self.log = Log {
            commits: self.log.commits,
            ..Log::default()
        };
        self.machine.sim().bodies.clear();
    }

    /// Whatever became of a set, the disk says it. Gives whether it was
    /// stored.
    pub fn settle(&mut self, set: &Asks) -> bool {
        let state = self.machine.look().durable_state();
        let epoch = state.map_or(0, |s| s.epoch());
        assert!(epoch == self.epoch || epoch == self.epoch + 1);
        let stored = epoch != self.epoch;
        if stored {
            self.stored(set);
        }
        stored
    }

    /// Lets the service do its own work until it has none, over as much time
    /// as it wants.
    pub fn idle(&mut self) {
        let mut bound = Bound::new(20_000, 60);
        loop {
            bound.step();
            match self.turn(|s| s.background()) {
                Done::Crashed | Done::Well(Next::Now) => {}
                Done::Well(Next::At(Time(at))) => {
                    let mut sim = self.machine.sim();
                    assert!(at > sim.now, "a wait for what is past");
                    sim.now = at;
                }
                Done::Well(Next::Idle(_)) => return,
            }
        }
    }

    /// The service starts again, all goes well, and it has done none of its
    /// own work yet but to sign.
    pub fn begin(&mut self) {
        self.restart(true);
        self.machine.sim().all_well();
        let mut bound = Bound::new(100, 60);
        while self.service.phase() != Phase::Serving {
            bound.step();
            self.turn(|s| s.background()).well();
        }
    }

    /// Everything goes well from now on, and the service serves.
    pub fn recover(&mut self) {
        self.machine.sim().all_well();
        self.idle();
        assert_eq!(self.service.phase(), Phase::Serving);
    }

    /// The disk is right, and so is what the service has in memory.
    #[track_caller]
    pub fn check(&mut self) {
        let sim = self.machine.look();
        check::disk(&sim, &self.plain, &mut self.seen);
        let durable = sim.durable_state().unwrap();
        assert_eq!(durable.epoch(), self.epoch);
        if matches!(self.service.phase(), Phase::Serving | Phase::Unsigned) {
            assert_eq!(self.service.state(), Some(&durable), "in memory");
        }
        if let Ok(newest) = self.service.newest(&REPLICA)
            && let Some(root) = newest.root
        {
            let body = &root[..root.len() - aspis_crypto::composite::SIGNATURE_LEN];
            let epoch = RootBody::decode(body).unwrap().epoch().get();
            assert_eq!(sim.bodies[&epoch], body, "another root than the disk's");
            assert_eq!(newest.current, epoch == self.epoch);
        }
    }

    /// Sends a set when all goes well.
    pub fn send(&mut self, caller: &Caller<'_>, set: &Asks) -> Result<(u64, bool), SetError> {
        let done = self.turn(|s| set.submit(s, caller)).well();
        if let Ok((epoch, true)) = done {
            self.stored(set);
            assert_eq!(epoch, self.epoch);
        }
        done
    }

    /// Sends a set that must be taken.
    #[track_caller]
    pub fn make(&mut self, caller: &Caller<'_>, set: &Asks) {
        // Sets come no faster than anybody may send them.
        self.machine.sim().now += set.takes();
        let done = self.send(caller, set);
        assert_eq!(done, Ok((self.epoch, true)));
    }

    /// The newest tree as a replica gets it, page by page.
    pub fn listed(&mut self) -> Plain {
        let mut got = Plain::default();
        let mut after = None;
        let mut bound = Bound::new(20_000, 60);
        loop {
            bound.step();
            let epoch = self.epoch;
            let page = self.turn(|s| s.list(&REPLICA, epoch, &[], after)).well();
            let (items, more) = page.unwrap();
            let mut rest = Reader::new(&items);
            while !rest.is_empty() {
                let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
                match Item::decode(&mut rest, &mut cx).unwrap() {
                    Item::Leaf(leaf) => {
                        let path: Vec<u8> = leaf.path.0.iter().collect();
                        let path: [u8; 33] = path.try_into().unwrap();
                        let record = match leaf.record {
                            Some(record) => record.to_vec(),
                            None => self.whole_record(path, leaf.length),
                        };
                        assert_eq!(record.len(), leaf.length as usize);
                        after = Some(path);
                        got.records.insert(Path::from_octets(path).unwrap(), record);
                    }
                    Item::Marker(marker) => {
                        let mut path = [0; 33];
                        path[..marker.prefix.len()].copy_from_slice(&marker.prefix);
                        let bits = marker.prefix.len() as u16 * 8;
                        let prefix = Prefix::from_octets(bits, path).unwrap();
                        after = Some(path);
                        got.markers.insert(prefix, marker.epoch);
                    }
                    other => panic!("{other:?}"),
                }
            }
            if !more {
                return got;
            }
        }
    }

    /// A record in as many parts as it takes.
    fn whole_record(&mut self, path: [u8; 33], length: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let mut bound = Bound::new(20, 10);
        while out.len() < length as usize {
            bound.step();
            let (epoch, from) = (self.epoch, out.len() as u32);
            let part = self.turn(|s| s.record(&REPLICA, epoch, path, from));
            out.extend(part.well().unwrap().part);
        }
        out
    }

    /// What the next epoch is.
    pub fn next(&self) -> u64 {
        self.epoch + 1
    }
}
