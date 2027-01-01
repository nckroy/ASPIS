// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **A realm that the ceremony founded, with the real services on its first
//! node:** the registry and its CA, the authorization service, a replica of
//! its tree, and the key service with the CA's key and the tree's. Modeled are
//! the disks, the clock, the date and the random octets, and the decision
//! point asks no policy but its own rule on who may ask.
//!
//! Each call that the registry makes can fail, lose its answer, or be the last
//! one before a crash.

#![allow(dead_code)] // Each test file uses its own part of it.

/// The authorization service's own model: its disk and its papers.
#[path = "../../../authz/tests/common/mod.rs"]
#[allow(unused_imports)]
pub mod authz;
/// The key service's.
#[path = "../../../keys/tests/common/model.rs"]
pub mod model;
/// The TEST keys, with signatures that are remembered.
#[path = "../../../ceremony/tests/node/scheme.rs"]
pub mod scheme;

mod behind;
pub mod node;

use std::{
    cell::{RefCell, RefMut},
    collections::{BTreeMap, HashSet},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    rc::Rc,
    sync::LazyLock,
};

use aspis_authz::{
    Authz, Caller, Composite, SetError,
    error::ReadError,
    service::{Next as Later, Phase},
};
use aspis_ceremony::genesis;
use aspis_crypto::composite::PREHASH_LEN;
use aspis_interfaces::aspis::{
    authz::v1::{
        methods::found,
        types::{self, u1},
    },
    tree::v1::types::FileKind,
};
use aspis_keys::Purpose;
use aspis_object_id::{Class, ObjectId, Random, Uuid, well_known::node_object};
use aspis_policy::{may_ask, records::Place};
use aspis_registry::{
    Realm, Registry,
    outside::{Epoch, NoAnswer, NotMade, Note, Outside, Question, Set},
    rows::{ROWS, SLOT},
};
use aspis_tree::{
    Key, Path, Prefix,
    key::IssuerPart,
    record::{self, Entry, PrincipalKind, PrincipalRecord, PrincipalState},
};
use aspis_tree_replica::{
    Bounds, Next, Pins, Replica, Roots, Seen, Time,
    source::{Newest, Page, Part, Proved, Refused, Source, Trust},
    tree::Held,
};
use aspis_x509::{
    CaName, EnterpriseNumber, Role, Serial, UnixTime, Validity, crl::CrlSpec, issue::TreeSpec,
    time::life,
};
use idl_rt::view::{Array, Bytes, Seq, Unknown};

use super::common::{self, key, realm::Made};
use authz::{
    papers::{replace_key, set_crl},
    records::{Ask, Asks, CA, CEREMONY, REGISTRY, REPLICA},
    sim::{Machine, Signer},
};
use behind::{Behind, SharedKeys};
use model::Bound;
use scheme::Remembered;

pub const SECOND: u64 = 1_000_000_000;
/// 2027-01-01, midnight: when the realm was founded.
pub const FOUNDED: i64 = common::realm::NOW;
pub const DAY: i64 = 86_400;
/// The realm's name.
pub const DOMAIN: &str = "realm.example";

/// What the ceremony made.
pub static MADE: LazyLock<Made> = LazyLock::new(|| Made::new(DOMAIN));

/// The keys that the founding node's key service finds, in this order: its
/// two, the tree's, the CA's, and the one that signs the tree after a repair.
const FOUND: [&str; 6] = ["genesis", "node", "tree", "rpc-ca", "next-root", "more-0"];

fn at(date: i64) -> UnixTime {
    UnixTime::new(date).unwrap()
}

// ---- The node ----------------------------------------------------------------

/// A call that the registry made.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Call {
    Reach,
    Submit,
    Sign,
    May,
    ReadRow,
    WriteRow,
    Random,
    Date,
    Newest,
    Trust,
    File,
    Prove,
}

/// What becomes of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    /// It isn't carried out, and says so.
    Fails,
    /// Nobody answers, and it may have been carried out.
    Lost { done: bool },
    /// The program ends there. With `power` the whole node does.
    Crash { done: bool, power: bool },
}

/// All of a call's fates.
pub const FATES: [Fate; 7] = [
    Fate::Fails,
    Fate::Lost { done: false },
    Fate::Lost { done: true },
    Fate::Crash {
        done: false,
        power: false,
    },
    Fate::Crash {
        done: true,
        power: false,
    },
    Fate::Crash {
        done: false,
        power: true,
    },
    Fate::Crash {
        done: true,
        power: true,
    },
];

struct Crash {
    power: bool,
}

type Fates = Box<dyn FnMut(usize, Call) -> Option<Fate>>;
/// Another writer's sets, right before one of the registry's.
type Second = Box<dyn FnMut(&mut Service)>;

/// The founding node without its registry.
pub struct Service {
    pub files: Machine,
    keys_world: model::World,
    pub keys: SharedKeys,
    pub authz: Authz<Behind, Composite>,
    /// The registry's store.
    pub rows: Vec<Vec<u8>>,
    /// The nodes that policy denies.
    pub denied: HashSet<Uuid>,
    /// The log has no room for usual sets.
    pub full: bool,
    /// Its answers come before the signature.
    pub unsigned: bool,

    pub fates: Fates,
    pub calls: Vec<Call>,
    pub before: Option<Second>,
    pub notes: Vec<Note>,
    /// What the decision point was asked.
    pub asked: Vec<Question>,
    /// The sets that were made, with their actors.
    pub sets: Vec<Set>,
}

/// What it keeps when it is off.
#[derive(Clone)]
pub struct Off {
    files: authz::sim::Files,
    bodies: BTreeMap<u64, Vec<u8>>,
    pub now: u64,
    pub date: Option<i64>,
    disk: model::Disk,
    rows: Vec<Vec<u8>>,
}

impl Service {
    fn start(files: Machine, keys_world: model::World, rows: Vec<Vec<u8>>) -> Self {
        let keys = keys_world.start_with::<Remembered>(true);
        let keys = Rc::new(RefCell::new(keys));
        let mut service = Self {
            authz: started(&files, &keys),
            files,
            keys_world,
            keys,
            rows,
            denied: HashSet::new(),
            full: false,
            unsigned: false,
            fates: Box::new(|_, _| None),
            calls: Vec::new(),
            before: None,
            notes: Vec::new(),
            asked: Vec::new(),
            sets: Vec::new(),
        };
        service.settle_keys();
        service
    }

    /// The key service does what it has to do. It has a spare then.
    fn settle_keys(&mut self) {
        let mut bound = Bound::new(400, 20);
        loop {
            bound.step();
            let mut keys = self.keys.borrow_mut();
            let is_done = {
                let status = keys.status();
                status.phase == aspis_keys::service::Phase::Serving
                    && status.spare
                    && keys.bind(Purpose::Operational).is_ok()
            };
            if is_done {
                return;
            }
            let has = self.keys_world.see().disk.keys();
            let slot = self.keys_world.see().disk.slot();
            let is_new = |name: &&str| {
                let public = key(name).public().to_bytes().to_vec();
                let in_slot = slot
                    .as_ref()
                    .is_some_and(|slot| slot.public_key() == public);
                !in_slot && has.iter().all(|(_, row)| row.public_key() != public)
            };
            let next = FOUND.iter().find(|name| is_new(name)).unwrap();
            let place = scheme::place(&key(next).public().to_bytes()).unwrap();
            self.keys_world.sim().stock = vec![scheme::found(place)];
            model::turn(&mut keys);
        }
    }

    fn make_key(&mut self, purpose: Purpose, name: &str) {
        self.settle_keys();
        let made = self.keys.borrow_mut().create(purpose).unwrap();
        let public = self.keys.borrow().public_key(&made).unwrap().to_vec();
        assert_eq!(public, key(name).public().to_bytes(), "another key");
        self.settle_keys();
    }

    /// One turn of the authorization service.
    pub fn turn<T>(&mut self, act: impl FnOnce(&mut Authz<Behind, Composite>) -> T) -> T {
        self.files.sim().begin_turn();
        let done = act(&mut self.authz);
        self.files.sim().end_turn();
        done
    }

    /// It does its own work until it has none, or none before `until`.
    fn work(&mut self, until: u64) {
        let mut bound = Bound::new(20_000, 60);
        loop {
            bound.step();
            match self.turn(|s| s.background()) {
                Later::Now => {}
                Later::At(aspis_authz::world::Time(then)) if then <= until => {
                    let mut sim = self.files.sim();
                    sim.now = sim.now.max(then);
                }
                _ => return,
            }
        }
    }

    pub fn now(&self) -> u64 {
        self.files.look().now
    }

    /// Another writer's set, which must be taken.
    #[track_caller]
    pub fn make(&mut self, caller: &Caller<'_>, set: impl IntoIterator<Item = Ask>) {
        self.sends(caller, &Asks::new(set));
    }

    #[track_caller]
    pub fn sends(&mut self, caller: &Caller<'_>, set: &Asks) {
        let done = self.turn(|s| set.submit(s, caller));
        assert!(matches!(done, Ok((_, true))), "{done:?}");
    }

    /// What becomes of a call: whether it is carried out, and whether the
    /// registry hears of it.
    fn enter(&mut self, call: Call) -> Option<Fate> {
        assert!(self.calls.len() < 1_000_000, "it never stops asking");
        self.calls.push(call);
        self.files.sim().now += SECOND / 1_000;
        let n = self.calls.len() - 1;
        let fate = (self.fates)(n, call);
        if let Some(Fate::Crash { done: false, power }) = fate {
            resume_unwind(Box::new(Crash { power }));
        }
        fate
    }
}

/// The program of the authorization service starts.
fn started(files: &Machine, keys: &SharedKeys) -> Authz<Behind, Composite> {
    let behind = Behind {
        files: files.clone(),
        keys: keys.clone(),
    };
    Authz::new(behind, Some(EnterpriseNumber::example()))
}

/// After a call that was carried out.
fn leave<T, E>(fate: Option<Fate>, done: Result<T, E>, lost: E) -> Result<T, E> {
    match fate {
        None => done,
        Some(Fate::Crash { power, .. }) => resume_unwind(Box::new(Crash { power })),
        Some(_) => Err(lost),
    }
}

/// The node, which the registry and its replica both call.
#[derive(Clone)]
pub struct Shared(pub Rc<RefCell<Service>>);

impl Shared {
    pub fn at(&self) -> RefMut<'_, Service> {
        self.0.borrow_mut()
    }

    fn read<T>(
        &self,
        act: impl FnOnce(&mut Authz<Behind, Composite>, &Caller<'_>) -> Result<T, ReadError>,
    ) -> Result<T, Refused> {
        self.at().turn(|s| act(s, &REPLICA)).map_err(|e| match e {
            ReadError::Moved(newest) => Refused::Moved(newest),
            ReadError::Gone => Refused::Gone,
            ReadError::NotNow | ReadError::NotYours => Refused::NotNow,
            _ => Refused::Absent,
        })
    }
}

fn part(answer: aspis_authz::service::Answer) -> Part {
    Part {
        octets: answer.part,
        length: answer.length,
    }
}

impl Source for Shared {
    fn newest(&mut self) -> Result<Newest, Refused> {
        self.read(|s, caller| {
            let newest = s.newest(caller)?;
            Ok(Newest {
                root: newest.root.map(<[u8]>::to_vec),
                current: newest.current,
                crl_number: newest.crl_number,
            })
        })
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        self.read(|s, caller| {
            let trust = s.trust(caller)?;
            Ok(Trust {
                certificate: trust.certificate,
                crl_number: trust.crl_number,
                crl_length: trust.crl_length,
            })
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        self.read(|s, caller| s.file(caller, which, from).map(part))
    }

    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused> {
        self.read(|s, caller| s.changes(caller, epoch, from).map(part))
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        let (items, more) = self.read(|s, caller| s.list(caller, epoch, &[], after))?;
        Ok(Page { items, more })
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        self.read(|s, caller| s.record(caller, epoch, path.octets(), from).map(part))
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        self.read(|s, caller| {
            let proved = s.prove(caller, path.octets())?;
            Ok(Proved {
                epoch: proved.epoch,
                record: proved.record,
                proof: proved.proof,
            })
        })
    }
}

impl aspis_tree_replica::source::Clock for Shared {
    fn date(&mut self) -> Option<i64> {
        self.at().files.look().today()
    }
}

// ---- What the registry sees ----------------------------------------------------

/// What a replica of the tests' may hold.
const BOUNDS: Bounds = Bounds {
    nodes: 32_768,
    octets: 8 << 20,
};

/// All that is outside of the registry.
pub struct Around {
    pub shared: Shared,
    pub replica: Replica<Shared>,
}

impl Around {
    fn new(shared: Shared, seed: u64) -> Self {
        let pins = Pins {
            realm: MADE.ids.realm,
            domain: DOMAIN,
            root_certificate: MADE.root.as_der(),
            seen: Seen::default(),
        };
        let roots = Roots::new(
            shared.clone(),
            Some(EnterpriseNumber::example()),
            &pins,
            seed,
        );
        Self {
            shared,
            replica: Replica::new(roots.unwrap(), BOUNDS, seed),
        }
    }

    /// The replica reads until it has this epoch, or not by then. **It asks
    /// first, also if its tree is still good:** that may end while a request is
    /// answered, and a real program asks every 30 seconds.
    fn follow(&mut self, epoch: u64, until: u64) -> bool {
        self.replica.changed();
        let mut bound = Bound::new(20_000, 60);
        loop {
            bound.step();
            let now = Time(self.shared.at().now());
            let has_asked = matches!(self.replica.next(now), Next::At(then) if then > now);
            if has_asked
                && let Ok(tree) = self.replica.decide_on(now)
                && tree.epoch() >= epoch
            {
                return true;
            }
            if now.0 >= until {
                return false;
            }
            match self.replica.next(now) {
                Next::At(then) if then > now => {
                    self.shared.at().files.sim().now = then.0.min(until);
                    // The other programs run meanwhile.
                    let mut shared = self.shared.at();
                    let now = shared.now();
                    shared.work(now);
                }
                _ => {
                    self.replica.step(now);
                }
            }
        }
    }

    fn call<T, E: Copy>(
        &mut self,
        call: Call,
        fails: E,
        lost: E,
        act: impl FnOnce(&mut Shared) -> Result<T, E>,
    ) -> Result<T, E> {
        let fate = self.shared.at().enter(call);
        match fate {
            Some(Fate::Fails) => return Err(fails),
            Some(Fate::Lost { done: false }) => return Err(lost),
            _ => {}
        }
        let done = act(&mut self.shared);
        leave(fate, done, lost)
    }

    fn passes(&mut self, until: Time) {
        let shared = self.shared.at();
        let mut sim = shared.files.sim();
        sim.now = sim.now.max(until.0);
    }
}

impl Source for Around {
    fn newest(&mut self) -> Result<Newest, Refused> {
        let no = Refused::NotNow;
        self.call(Call::Newest, no, no, |s| s.newest())
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        let no = Refused::NotNow;
        self.call(Call::Trust, no, no, |s| s.trust())
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        let no = Refused::NotNow;
        self.call(Call::File, no, no, |s| s.file(which, from))
    }

    fn changes(&mut self, _: u64, _: u32) -> Result<Part, Refused> {
        panic!("the replica reads them");
    }

    fn list(&mut self, _: u64, _: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        panic!("the replica reads it");
    }

    fn record(&mut self, _: u64, _: &Path, _: u32) -> Result<Part, Refused> {
        panic!("the replica reads them");
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        let no = Refused::NotNow;
        self.call(Call::Prove, no, no, |s| s.prove(path))
    }
}

impl Outside for Around {
    fn tree(&self) -> Option<Epoch<'_>> {
        let now = Time(self.shared.at().now());
        let tree = self.replica.decide_on(now).ok()?;
        Some(Epoch {
            records: tree,
            epoch: tree.epoch(),
        })
    }

    fn reach(&mut self, epoch: u64, until: Time) -> bool {
        let fate = self.shared.at().enter(Call::Reach);
        let has = match fate {
            Some(Fate::Fails | Fate::Lost { done: false }) => false,
            _ => self.follow(epoch, until.0),
        };
        leave(fate, Ok(has), ()).unwrap_or(false)
    }

    fn submit(&mut self, set: &Set, until: Time) -> Result<u64, NotMade> {
        let before = self.shared.at().before.take();
        if let Some(mut before) = before {
            before(&mut self.shared.at());
            let is_left = self.shared.at().before.is_some();
            if !is_left {
                self.shared.at().before = Some(before);
            }
        }
        let done = self.call(Call::Submit, NotMade::NotNow, NotMade::Unknown, |shared| {
            let caller = if set.actor.and_then(|id| node_object(id.authority())) == set.actor
                && set.actor.is_some()
            {
                &CA
            } else {
                &REGISTRY
            };
            // The two roles are one program's, which holds both.
            let caller = Caller {
                role: types::Role(CA.role.0 | REGISTRY.role.0),
                ..*caller
            };
            let mut service = shared.at();
            if service.full {
                return Err(NotMade::NoSpace);
            }
            let done = service.turn(|s| set.request(|request| s.submit(&caller, request)));
            match done {
                Ok((epoch, changed)) => {
                    assert!(changed, "a set that changes nothing: {set:?}");
                    assert_eq!(epoch, set.next);
                    service.sets.push(set.clone());
                    match service.unsigned {
                        true => Err(NotMade::Unsigned(epoch)),
                        false => Ok(epoch),
                    }
                }
                Err(SetError::Moved(next)) => Err(NotMade::Moved(next)),
                Err(SetError::Unsigned(epoch)) => Err(NotMade::Unsigned(epoch)),
                Err(SetError::Unfinished) => Err(NotMade::Unknown),
                Err(SetError::NotNow(_)) => Err(NotMade::NotNow),
                Err(SetError::NoSpace | SetError::LogFull | SetError::Spread) => {
                    Err(NotMade::NoSpace)
                }
                Err(e) => panic!("{e:?} for a checked set: {set:?}"),
            }
        });
        if done == Err(NotMade::Unknown) {
            self.passes(until);
        }
        done
    }

    fn sign(&mut self, digest: &[u8; PREHASH_LEN], until: Time) -> Result<Vec<u8>, NoAnswer> {
        assert!(until.0 > self.shared.at().now());
        self.call(Call::Sign, NoAnswer, NoAnswer, |shared| {
            let service = shared.at();
            let key = service.keys.borrow().bind(Purpose::RpcCa);
            let key = key.map_err(|_| NoAnswer)?;
            let signed = service.keys.borrow_mut().sign(&key, digest);
            signed.map(|s| s.to_vec()).map_err(|_| NoAnswer)
        })
    }

    fn may(&mut self, question: &Question, until: Time) -> Result<bool, NoAnswer> {
        assert!(until.0 > self.shared.at().now());
        self.shared.at().asked.push(*question);
        let fate = self.shared.at().enter(Call::May);
        if matches!(fate, Some(Fate::Fails | Fate::Lost { done: false })) {
            return Err(NoAnswer);
        }
        let answer = self.decision(question);
        leave(fate, answer, NoAnswer)
    }

    fn read_row(&mut self, n: usize) -> Result<Vec<u8>, NoAnswer> {
        self.call(Call::ReadRow, NoAnswer, NoAnswer, |s| {
            Ok(s.at().rows[n].clone())
        })
    }

    fn write_row(&mut self, n: usize, slot: &[u8]) -> Result<(), NoAnswer> {
        assert_eq!(slot.len(), SLOT);
        self.call(Call::WriteRow, NoAnswer, NoAnswer, |s| {
            s.at().rows[n] = slot.to_vec();
            Ok(())
        })
    }

    fn now(&mut self) -> Time {
        Time(self.shared.at().now())
    }

    fn date(&mut self) -> Option<i64> {
        let date = self.shared.at().files.look().today();
        self.call(Call::Date, (), (), |_| date.ok_or(())).ok()
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), NoAnswer> {
        self.call(Call::Random, NoAnswer, NoAnswer, |s| {
            s.at().files.sim().rng.fill(out);
            Ok(())
        })
    }

    fn note(&mut self, note: Note) {
        println!("registry: {note}");
        self.shared.at().notes.push(note);
    }
}

impl Around {
    /// The decision point's own rule on who may ask (ADR 0094), and a word
    /// from the test in the place of a policy.
    fn decision(&self, question: &Question) -> Result<bool, NoAnswer> {
        let tree = self.tree().ok_or(NoAnswer)?;
        if tree.epoch < question.min_epoch {
            return Err(NoAnswer);
        }
        let path = Key::Principal(question.node).path();
        let Ok(Held::Record(octets)) = tree.records.get(&path) else {
            return Ok(false);
        };
        let Ok(Entry::Principal(who)) = record::check(&path, octets) else {
            return Err(NoAnswer);
        };
        let is_denied = self.shared.at().denied.contains(&question.node.authority());
        Ok(may_ask(who.state, who.kind, question.action) && !is_denied)
    }
}

// ---- The realm -----------------------------------------------------------------

/// The realm, running.
pub struct World {
    pub shared: Shared,
    pub registry: Registry<Around>,
    pub crashes: usize,
    seed: u64,
}

/// What a test changes of the realm's own record, before the founding.
pub type OwnRecord<'a> = &'a dyn Fn(&mut record::RealmRecord<'_>);

/// The date at the clock's 0. The clock begins with a second.
const EPOCH: i64 = FOUNDED - 1;

impl World {
    /// A realm that was founded a moment ago.
    pub fn new(seed: u64) -> Self {
        Self::founded(seed, &|_| {})
    }

    /// The same with something else in the realm's record.
    pub fn founded(seed: u64, change: OwnRecord<'_>) -> Self {
        let files = files(seed);
        let keys_world = model::World::new(seed);
        let mut service = Service::start(files, keys_world, vec![vec![0; SLOT]; ROWS]);
        service.make_key(Purpose::Tree, "tree");
        service.make_key(Purpose::RpcCa, "rpc-ca");
        let now = service.now();
        service.work(now);
        assert_eq!(service.authz.phase(), Phase::NoRealm);
        found(&mut service, change);
        Self::begin(Shared(Rc::new(RefCell::new(service))), seed)
    }

    fn begin(shared: Shared, seed: u64) -> Self {
        let mut world = Self {
            registry: registry(&shared, seed),
            shared,
            crashes: 0,
            seed,
        };
        world.start();
        world
    }

    /// Waits until the authorization service and the registry serve.
    pub fn start(&mut self) {
        let mut bound = Bound::new(2_000, 60);
        loop {
            bound.step();
            let mut service = self.at();
            let now = service.now();
            service.work(now);
            let phase = service.authz.phase();
            drop(service);
            if phase == Phase::Serving && self.registry.serves() {
                return;
            }
            self.freshen();
            let again = self.work();
            let service = self.at();
            let next = again.max(service.now() + SECOND / 100);
            service.files.sim().now = next.min(now + 5 * SECOND);
        }
    }

    pub fn at(&self) -> RefMut<'_, Service> {
        self.shared.at()
    }

    pub fn now(&self) -> u64 {
        self.at().now()
    }

    /// The true date.
    pub fn today(&self) -> i64 {
        let service = self.at();
        let begun = service.files.look().date.unwrap_or(EPOCH);
        begun + (service.now() / SECOND) as i64
    }

    /// What the replica's own thread does: it has the newest tree, if there is
    /// one.
    pub fn freshen(&mut self) {
        let epoch = self.at().authz.status().signed_epoch;
        let until = self.now() + 2 * SECOND;
        self.registry.outside_mut().follow(epoch, until);
    }

    /// Does something with the registry. None if the program ended in it, and
    /// another one has started.
    pub fn with<T>(&mut self, act: impl FnOnce(&mut Registry<Around>) -> T) -> Option<T> {
        match catch_unwind(AssertUnwindSafe(|| act(&mut self.registry))) {
            Ok(done) => Some(done),
            Err(payload) => match payload.downcast::<Crash>() {
                Ok(crash) => {
                    self.crashes += 1;
                    self.restart(crash.power);
                    None
                }
                Err(payload) => resume_unwind(payload),
            },
        }
    }

    /// The registry's program starts again, or with `power` the whole node.
    pub fn restart(&mut self, power: bool) {
        self.seed += 1;
        {
            let mut service = self.at();
            service.before = None;
            if power {
                service.files.sim().crash(true);
                let authz = started(&service.files, &service.keys);
                service.authz = authz;
            }
        }
        self.registry = registry(&self.shared, self.seed);
    }

    /// One turn of the registry. It says when it wants the next one.
    pub fn work(&mut self) -> u64 {
        let again = self.with(|registry| registry.work());
        again.map_or_else(|| self.now(), |again| again.0)
    }

    /// So many seconds go by, in which every program does its work.
    pub fn pass(&mut self, seconds: u64) {
        self.pass_until(self.now() + seconds * SECOND);
    }

    /// The same until its clock is there.
    pub fn pass_until(&mut self, end: u64) {
        let mut bound = Bound::new(200_000, 60);
        while self.now() < end {
            bound.step();
            // No replica is without news for longer than it may be.
            let next = end.min(self.now() + 6 * 3_600 * SECOND);
            self.at().work(next);
            self.at().files.sim().now = next;
            self.idle();
        }
    }

    /// The registry does all that it wants to do now.
    pub fn idle(&mut self) {
        let mut bound = Bound::new(2_000, 60);
        self.freshen();
        while self.work() <= self.now() {
            bound.step();
            self.freshen();
        }
    }

    /// It is this date at least.
    pub fn is_date(&mut self, date: i64) {
        let behind = date - self.today();
        if behind > 0 {
            self.pass(behind as u64);
        }
        self.freshen();
    }

    // ---- As it is when it is off -------------------------------------------------

    pub fn off(&self) -> Off {
        let service = self.at();
        let (sim, node) = (service.files.look(), service.keys_world.see());
        Off {
            files: sim.durable.clone(),
            bodies: sim.bodies.clone(),
            now: sim.now,
            date: sim.date,
            disk: node.disk.clone(),
            rows: service.rows.clone(),
        }
    }

    pub fn start_from(off: Off, seed: u64) -> Self {
        let files = files(seed);
        {
            let mut sim = files.sim();
            (sim.durable, sim.files) = (off.files.clone(), off.files);
            (sim.bodies, sim.now, sim.date) = (off.bodies, off.now, off.date);
        }
        let keys = model::World::new(seed);
        keys.sim().disk = off.disk;
        let service = Service::start(files, keys, off.rows);
        Self::begin(Shared(Rc::new(RefCell::new(service))), seed)
    }

    // ---- What the tree says ------------------------------------------------------

    /// The record at a path, in the newest tree.
    pub fn record(&mut self, path: &Path) -> Held<'_> {
        self.freshen();
        let tree = self.registry.outside().tree().expect("a tree");
        tree.records.get(path).unwrap()
    }

    pub fn epoch(&mut self) -> u64 {
        self.freshen();
        self.registry.outside().tree().expect("a tree").epoch
    }

    /// How a principal stands, or None if there is no record.
    pub fn state(&mut self, id: &ObjectId) -> Option<PrincipalState> {
        let path = Key::Principal(*id).path();
        let Held::Record(octets) = self.record(&path) else {
            return None;
        };
        match record::check(&path, octets) {
            Ok(Entry::Principal(found)) => Some(found.state),
            other => panic!("{other:?}"),
        }
    }

    pub fn node_state(&mut self, node: Uuid) -> Option<PrincipalState> {
        self.state(&node_object(node).unwrap())
    }

    pub fn is_removed(&mut self, id: &ObjectId) -> bool {
        matches!(
            self.record(&Key::Principal(*id).path()),
            Held::Revoked { .. }
        )
    }

    /// The keys for which this node has a certificate of the CA in the tree
    /// that hasn't ended, with where they are.
    pub fn certificates(&mut self, node: Uuid) -> Vec<(Path, [u8; 32])> {
        let (now, id) = (self.today(), node_object(node).unwrap().octets());
        let all = self.certificates_of(&MADE.ids.rpc_ca).into_iter();
        let its = all.filter(|(_, _, who, end)| *who == id && *end >= now);
        its.map(|(path, key, ..)| (path, key)).collect()
    }

    /// Where the tree has the certificates of an issuer.
    pub fn listed(&mut self, issuer: &ObjectId) -> Vec<Path> {
        let all = self.certificates_of(issuer).into_iter();
        all.map(|(path, ..)| path).collect()
    }

    /// Path, key, principal and end.
    fn certificates_of(&mut self, issuer: &ObjectId) -> Vec<(Path, [u8; 32], [u8; 32], i64)> {
        self.freshen();
        let tree = self.registry.outside().tree().expect("a tree");
        let mut found = Vec::new();
        let all = Prefix::new(&Key::IssuerHead(IssuerPart::of(issuer)).path(), 104);
        let walked = tree.records.walk(all.unwrap(), None, &mut |place| {
            if let Place::Record { path, octets } = place
                && let Ok(Entry::Certificate(c)) = record::check(&path, octets)
            {
                let key: Vec<u8> = c.key.iter().collect();
                found.push((
                    path,
                    key.try_into().unwrap(),
                    c.principal,
                    c.not_after.seconds,
                ));
            }
            std::ops::ControlFlow::Continue(())
        });
        walked.unwrap();
        found
    }

    // ---- What others do ------------------------------------------------------------

    /// Another writer's set.
    #[track_caller]
    pub fn make(&mut self, caller: &Caller<'_>, set: impl IntoIterator<Item = Ask>) {
        self.sends(caller, &Asks::new(set));
    }

    #[track_caller]
    pub fn sends(&mut self, caller: &Caller<'_>, set: &Asks) {
        let ready = self.now() + SECOND;
        self.at().work(ready);
        self.at().sends(caller, set);
        self.freshen();
    }

    /// The tree goes on, with something that has nothing to do with nodes.
    pub fn go_on(&mut self) {
        let mut bound = Bound::new(1_000, 30);
        let is_new = |world: &mut Self, n: &u64| world.state(&person(*n)).is_none();
        let first = self.epoch();
        let n = (first..).inspect(|_| bound.step());
        let n = n.into_iter().find(|n| is_new(self, n)).unwrap();
        self.adds(&person(n), PrincipalKind::PERSON, &[]);
    }

    /// Another active principal.
    pub fn adds(&mut self, id: &ObjectId, kind: PrincipalKind, groups: &[ObjectId]) {
        self.make(&REGISTRY, [principal(id, kind, groups)]);
    }

    /// Deletes what is there now.
    pub fn deletes(&mut self, caller: &Caller<'_>, paths: &[Path]) {
        let asks: Vec<_> = paths
            .iter()
            .map(|path| match self.record(path) {
                Held::Record(octets) => Ask::delete(*path, octets),
                other => panic!("{other:?}"),
            })
            .collect();
        self.make(caller, asks);
    }

    /// The realm's root makes a new key for the tree: a realm that was
    /// repaired.
    pub fn repair(&mut self, generation: u32, date: i64, crl_number: u64) {
        {
            let service = &mut *self.at();
            let old = service.keys.borrow().bind(Purpose::Tree).unwrap();
            service.keys.borrow_mut().destroy(&old).unwrap();
            service.make_key(Purpose::Tree, "next-root");
        }
        let name = CaName::new(MADE.domain.clone(), Role::Tree, generation).unwrap();
        let spec = TreeSpec {
            anchor: &MADE.anchor,
            name: &name,
            key: &key("next-root").public(),
            number: EnterpriseNumber::example(),
            validity: Validity::issued(at(date), life::CA).unwrap(),
        };
        let unsigned = spec.unsigned(Serial::from_random(&[0x44; 16]).unwrap());
        let certificate = common::realm::sign(&unsigned.unwrap(), "root");
        let crl = crl(crl_number, date);
        let done = self.at().turn(|s| {
            let set = Asks::default();
            replace_key(s, &CEREMONY, &set, certificate.as_der(), &crl)
        });
        done.unwrap();
        self.freshen();
    }

    /// Another list of revoked certificates, which is empty too.
    pub fn new_crl(&mut self, number: u64, date: i64) {
        let list = crl(number, date);
        self.at()
            .turn(|s| set_crl(s, &CEREMONY, &list))
            .expect("a new list");
        self.freshen();
    }
}

fn crl(number: u64, date: i64) -> Vec<u8> {
    let spec = CrlSpec {
        anchor: &MADE.anchor,
        number,
        updates: Validity::issued(at(date), 365 * DAY).unwrap(),
        revocations: &[],
    };
    common::realm::sign(&spec.unsigned().unwrap(), "root")
        .as_der()
        .to_vec()
}

/// The `n`th person of the founding node's authority that isn't one of the
/// first.
pub fn person(n: u64) -> ObjectId {
    made_id(common::node(), 0x20_0000 + n, Class::PRINCIPAL)
}

/// The change that writes a new person.
pub fn active(id: &ObjectId) -> Ask {
    principal(id, PrincipalKind::PERSON, &[])
}

pub fn principal(id: &ObjectId, kind: PrincipalKind, groups: &[ObjectId]) -> Ask {
    let groups: Vec<_> = groups.iter().map(|group| group.octets()).collect();
    let entry = Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind,
        state: PrincipalState::ACTIVE,
        groups: Seq::Slice(&groups),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    });
    Ask::put(
        Key::Principal(*id).path(),
        record::encode(&entry).unwrap(),
        None,
    )
}

/// An ID that an authority made.
pub fn made_id(authority: Uuid, sequence: u64, class: Class) -> ObjectId {
    let random = Random::from_octets([1, 2, 3, 4, 5]);
    ObjectId::from_parts(authority, sequence, 1, class, random)
}

fn registry(shared: &Shared, seed: u64) -> Registry<Around> {
    let realm = Realm::new(
        MADE.ids.realm,
        MADE.domain.clone(),
        &MADE.root,
        common::node(),
    );
    Registry::new(Around::new(shared.clone(), seed), realm.unwrap())
}

/// An empty disk of the founding node.
fn files(seed: u64) -> Machine {
    // The model's own signer isn't asked.
    let files = Machine::new(seed, Signer::Real(&scheme::KEYS[0]));
    {
        let mut sim = files.sim();
        sim.identity.node = common::node();
        sim.date = Some(EPOCH);
    }
    files
}

/// The ceremony's one call.
fn found(service: &mut Service, change: OwnRecord<'_>) {
    let material = MADE.material();
    let genesis = genesis::build(&material).unwrap();
    let mut rest = &genesis.records[..];
    let mut records = Vec::new();
    for put in &genesis.changes {
        let (octets, after) = rest.split_at(put.length as usize);
        rest = after;
        let mut octets = octets.to_vec();
        if put.path == Key::Realm.path() {
            let Ok(Entry::Realm(mut own)) = record::check(&put.path, &octets) else {
                panic!("no realm's record");
            };
            change(&mut own);
            octets = record::encode(&Entry::Realm(own)).unwrap();
        }
        records.push((put.path.octets(), octets));
    }
    let changes: Vec<_> = records
        .iter()
        .map(|(path, octets)| {
            types::Change::Put(types::Put {
                path: Array(Seq::Slice(path)),
                length: octets.len() as u32,
                was: None,
            })
        })
        .collect();
    let files: Vec<_> = genesis
        .files
        .iter()
        .map(|file| types::File {
            kind: u1::FileKind(file.kind.0),
            length: file.length,
        })
        .collect();
    let octets: Vec<u8> = records
        .iter()
        .flat_map(|(_, octets)| octets.clone())
        .collect();
    let request = found::Request {
        realm: MADE.ids.realm.octets(),
        changes: Seq::Slice(&changes),
        records: Bytes::Borrowed(&octets),
        files: Seq::Slice(&files),
        octets: Bytes::Borrowed(&genesis.octets),
        actor: Some(MADE.ids.administrator.octets()),
        unknown_: Unknown::default(),
    };
    let done = service.turn(|s| s.found(&CEREMONY, &request));
    assert_eq!(done, Ok(1), "the first tree");
}
