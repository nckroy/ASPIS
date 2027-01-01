// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node that holds a ceremony: the real key service and the real
//! authorization service over their own models of a disk, the real clock of
//! the time service, and a second disk. It can be crashed at each call that
//! the ceremony makes, answer late, not at all, or with an error.
//!
//! **Its clock is virtual.** While the ceremony waits, the services do their
//! work, and the clock goes on to whatever is due next. So a run of hours
//! takes milliseconds.
//!
//! It also watches the ceremony: what it logs, how long each call may take,
//! what it destroys and what it counts as an answer.
#![allow(dead_code)] // Each test file uses its own part of it.

pub mod behind;
pub mod person;
pub mod scheme;
pub mod secrets;
pub mod time;
pub mod watch;

#[allow(clippy::duplicate_mod)]
#[path = "../../../keys/tests/common/model.rs"]
pub mod keys;
#[allow(clippy::duplicate_mod)]
#[path = "../../../authz/tests/common/sim.rs"]
pub mod sim;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, VecDeque},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    rc::Rc,
};

use aspis_authz::{Authz, Caller, Composite, service::Next as Work};
use aspis_ceremony::{
    disk::{Area, Disk, SECTOR},
    genesis::{FileKind, Genesis},
    hand_over::RecoveryKey,
    questions::{KeyState, Purpose, Row},
    run::{End, Limits, Next, Run, Settings},
    world::{self, *},
};
use aspis_interfaces::aspis::authz::v1::{
    methods::{found, set_crl, submit},
    types::{self as authz, Role, u1},
};
use aspis_keys::{
    AboutRoot, Keys,
    service::{Client, ManageError, RootError as KeysRootError, SignError as KeysSignError, Which},
};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_provider::rows::first_contents;
use aspis_time::Date;
use aspis_tree::{
    Key, Path,
    record::{self, Entry, GroupRecord, PrincipalKind, PrincipalRecord, PrincipalState},
};
use aspis_x509::{EnterpriseNumber, RealmDomain};
use idl_rt::view::{Array, Bytes, Seq, Str, Unknown};

use behind::{Behind, SharedKeys};
pub use keys::{Bound, Rng};
use scheme::Remembered;
use time::TimeService;

/// The octets of the ceremony's disk.
const DISK: usize = 768 * SECTOR;
/// The true date of the first boot, 2027-01-01. Each later one is an hour
/// after the last.
pub const FIRST_BOOT: i64 = 1_798_761_600;
pub const HOUR: i64 = 3_600;
pub const MINUTE: u64 = 60 * SECOND;
/// The most calls that a run may make, if no search takes long.
pub const MOST_CALLS: usize = 2_000;

const CEREMONY: Caller<'static> = Caller {
    client: 1,
    role: Role::CEREMONY,
    label: "ceremony",
};
/// The ceremony's account at the key service.
const ACCOUNT: Client = Client(35);

/// What a run asked for.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Call {
    KeyStatus,
    List,
    Create(Purpose),
    Destroy(ObjectId),
    DestroyRow(u8),
    PublicKey,
    Certify,
    Sign(Purpose),
    Make,
    Fill,
    Open,
    RootSign,
    Emergency,
    Seal,
    Sealed,
    Recovery,
    Check,
    EndRoot,
    Date,
    Clock,
    Confirm,
    Generate,
    Reserve,
    AuthzStatus,
    Settle,
    Found,
    SetCrl,
    Newest,
    Items,
    Record,
    File(FileKind),
    FirstLogin,
    Read(u32),
    Write(u32),
    Flush,
    OpenAgain,
}

impl Call {
    /// Whether it changes something that a person must have agreed to.
    pub fn changes(self) -> bool {
        use Call::*;
        matches!(
            self,
            Create(_)
                | Destroy(_)
                | DestroyRow(_)
                | Certify
                | Make
                | Settle
                | FirstLogin
                | Found
                | SetCrl
                | Confirm
        ) || matches!(self, Write(first) if first < Area::Results.first())
    }
}

/// What becomes of a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    /// It is answered.
    Well,
    /// The ceremony ends before the call, or once it was done. With `power`
    /// the whole machine does.
    Crash { done: bool, power: bool },
    /// Nobody answers in time. It may have been done all the same.
    Lost { done: bool },
    /// It gives its `n`th error, and nothing is done.
    Fails(usize),
    /// The service starts again just before it.
    Restart(Service),
    /// The machine was suspended, and is resumed just before it.
    Resumed,
    /// The same, and it is a copy: another machine has its identity.
    Copied,
}

/// A service that can start again by itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Service {
    Keys,
    Authz,
}

/// The payload of a crash.
struct Crash {
    power: bool,
}

type Fates = Box<dyn FnMut(usize, Call) -> Fate>;
/// Whether a sector that was written, and not flushed, is on the disk.
type Tears = Box<dyn Fn(u32) -> bool>;
type Before = Box<dyn FnMut(&mut Node, usize, Call)>;
type Event = (u64, Box<dyn FnOnce(&mut Node)>);

/// The ceremony's own disk, with a cache that the power's loss empties.
#[derive(Clone)]
pub struct Usb {
    pub durable: Vec<u8>,
    pub written: Vec<u8>,
    /// Whether what is read comes from the disk, and from no buffer.
    is_fresh: bool,
    /// It took another one's place, and nobody has opened it yet.
    is_new: bool,
}

fn range(first: u32, len: usize) -> std::ops::Range<usize> {
    assert!(len > 0 && len.is_multiple_of(SECTOR), "whole sectors only");
    let from = first as usize * SECTOR;
    assert!(from + len <= DISK);
    from..from + len
}

impl Usb {
    /// An empty one.
    pub fn new() -> Self {
        Self {
            durable: vec![0; DISK],
            written: vec![0; DISK],
            is_fresh: true,
            is_new: false,
        }
    }
}

impl Usb {
    /// The power goes, and only these sectors of what was written stay.
    fn tear(&mut self, stays: Tears) {
        let sectors = self
            .durable
            .chunks_mut(SECTOR)
            .zip(self.written.chunks(SECTOR));
        for (n, (durable, written)) in (0..).zip(sectors) {
            if stays(n) {
                durable.copy_from_slice(written);
            }
        }
    }

    fn is_open(&self) -> Result<(), DriveError> {
        if self.is_new { Err(DriveError) } else { Ok(()) }
    }
}

/// For the person and for the tests, who write it at another machine.
impl Disk for Usb {
    type Error = std::convert::Infallible;

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), Self::Error> {
        to.copy_from_slice(&self.durable[range(first, to.len())]);
        Ok(())
    }

    fn write(&mut self, first: u32, from: &[u8]) -> Result<(), Self::Error> {
        self.durable[range(first, from.len())].copy_from_slice(from);
        self.written.clone_from(&self.durable);
        Ok(())
    }
}

/// The octets of the provider's object, by the node's authority.
pub type Logins = BTreeMap<Uuid, Vec<u8>>;

/// A copy of the node's disk.
pub struct Copied {
    keys: keys::Disk,
    files: sim::Files,
    time: Option<Vec<u8>>,
    logins: Logins,
}

/// What makes a copy of the node's disk, also in the middle of a run.
pub fn copier(node: &Node) -> impl Fn() -> Copied + use<> {
    let (machine, files, time) = (node.machine.clone(), node.files.clone(), node.time.clone());
    let logins = node.logins.clone();
    move || Copied {
        keys: machine.see().disk.clone(),
        files: files.look().durable.clone(),
        time: time.borrow().stored(),
        logins: logins.clone(),
    }
}

/// How a run ended.
#[derive(Clone, PartialEq, Debug)]
pub enum Outcome {
    Over(End),
    /// The ceremony, or the machine, stopped in it.
    Crashed,
}

impl Outcome {
    #[track_caller]
    pub fn end(self) -> End {
        match self {
            Outcome::Over(end) => end,
            Outcome::Crashed => panic!("it crashed"),
        }
    }
}

pub struct Node {
    seed: u64,
    pub boots: u64,
    /// The key service's machine.
    pub machine: keys::World,
    pub keys: SharedKeys,
    /// The authorization service's storage.
    pub files: sim::Machine,
    pub authz: Authz<Behind, Composite>,
    pub time: time::Shared,
    /// The provider's object of each authority that this node had.
    pub logins: Logins,
    pub usb: Usb,
    /// The ceremony's disk, if another one took its place in a run.
    pub taken_out: Option<Usb>,
    /// The key service signs no root until then.
    pub deaf_until: Rc<Cell<u64>>,
    /// How long a search for a key takes.
    pub search: u64,
    search_ends: Option<u64>,
    last_found: Option<usize>,
    root_key: Option<usize>,
    /// The keys of the node's identities up to now.
    spent: Vec<usize>,
    /// The octets for the ceremony alone, so that they don't depend on what
    /// the services draw.
    rng: Rng,
    /// The number of the next ID in this boot.
    numbers: u64,
    pub settings: Settings,

    pub fates: Fates,
    /// What the next loss of power leaves of the ceremony's disk. Without it
    /// all that wasn't flushed is lost.
    pub tears: Option<Tears>,
    /// What happens to the node just before each call of a run.
    pub before: Before,
    /// What the authorization service's status says in place of the truth.
    pub says: Option<(authz::Phase, Option<ObjectId>)>,
    /// The node that the key service's status names in place of the truth.
    pub says_node: Option<Uuid>,
    /// The same for the emergency key.
    pub says_emergency: Option<Option<EmergencyDigest>>,
    /// Another emergency public key than the root key's.
    pub says_public: Option<Vec<u8>>,
    /// What a person says when they are asked for the recovery key of the
    /// root key's file. None in a program that can't ask them.
    pub says_recovery: Option<[u8; 32]>,
    /// The most calls that a run may make.
    pub most_calls: usize,
    /// How long a call takes.
    pub latency: u64,
    /// What happens when, in this boot.
    pub events: VecDeque<Event>,
    /// The calls of the last run.
    pub calls: Vec<Call>,
    /// Whether the last fate that failed had such an error.
    pub had_error: bool,
    /// The lines of the last run, and of all of them.
    pub log: Vec<String>,
    pub all_logs: Vec<String>,
    /// What no log may have.
    pub secrets: Vec<Vec<u8>>,
    pub watch: watch::Watch,
    /// Who counts what a run allocates, if anybody does.
    pub meter: Option<Rc<dyn Meter>>,
}

/// Tells what a run allocates from what the node does
/// (`fuzz/gate/tests/ceremony.rs`).
pub trait Meter {
    /// A run begins.
    fn begins(&self);
    /// A run calls the node.
    fn leaves(&self);
    /// The node is done, and has given the run this many octets of the heap.
    fn is_back(&self, given: usize);
}

/// The heap that an answer takes, which is the run's from then on.
trait Given {
    fn heap(&self) -> usize {
        0
    }
}

impl Given for () {}
impl Given for u64 {}
impl Given for (u64, u64) {}
impl Given for ObjectId {}
impl Given for Date {}
impl Given for Shown {}
impl Given for AuthzStatus {}
impl Given for RecoveryKey {
    fn heap(&self) -> usize {
        self.octets().len()
    }
}
impl<const N: usize> Given for Box<[u8; N]> {
    fn heap(&self) -> usize {
        N
    }
}
impl Given for RootPublic {
    fn heap(&self) -> usize {
        self.public_key.heap()
    }
}
impl<T> Given for Vec<T> {
    fn heap(&self) -> usize {
        self.capacity() * size_of::<T>()
    }
}
impl Given for (Vec<u8>, bool) {
    fn heap(&self) -> usize {
        self.0.heap()
    }
}
impl Given for Part {
    fn heap(&self) -> usize {
        self.part.heap()
    }
}
impl Given for Newest {
    fn heap(&self) -> usize {
        self.root.as_ref().map_or(0, Given::heap)
    }
}
impl Given for KeyStatus {
    fn heap(&self) -> usize {
        self.realm.as_ref().map_or(0, |realm| realm.as_str().len())
    }
}

impl Node {
    /// A node that has never had a realm, before its first start.
    pub fn new(seed: u64) -> Self {
        // The keys of all nodes are counted together, so there is one node.
        scheme::none_open();
        let machine = keys::World::new(seed);
        let files = sim::Machine::new(seed, sim::Signer::Real(&scheme::KEYS[0]));
        let time = Rc::new(RefCell::new(TimeService::new(FIRST_BOOT)));
        let deaf_until = Rc::new(Cell::new(0));
        let (keys, authz) = services(&machine, &files, &time, &deaf_until, true);
        let mut node = Self {
            seed,
            boots: 0,
            machine,
            keys,
            files,
            authz,
            time,
            logins: Logins::new(),
            usb: Usb::new(),
            taken_out: None,
            deaf_until,
            search: 2 * MINUTE,
            search_ends: None,
            last_found: None,
            root_key: None,
            spent: Vec::new(),
            rng: Rng::new(seed),
            numbers: 0,
            settings: Settings::new(EnterpriseNumber::example()),
            fates: Box::new(|_, _| Fate::Well),
            tears: None,
            before: Box::new(|_, _, _| {}),
            says: None,
            says_node: None,
            says_emergency: None,
            says_public: None,
            says_recovery: None,
            most_calls: MOST_CALLS,
            latency: SECOND / 1000,
            events: VecDeque::new(),
            calls: Vec::new(),
            had_error: false,
            log: Vec::new(),
            all_logs: Vec::new(),
            secrets: Vec::new(),
            watch: watch::Watch::default(),
            meter: None,
        };
        node.boot();
        node
    }

    /// The machine starts, or starts again. What wasn't stored is gone.
    pub fn boot(&mut self) {
        self.boots += 1;
        self.spend();
        if let Some(stays) = self.tears.take() {
            self.usb.tear(stays);
        }
        self.usb.written.clone_from(&self.usb.durable);
        self.usb.is_fresh = true;
        self.machine.reboot();
        self.files.sim().crash(true);
        let epoch = FIRST_BOOT + (self.boots as i64 - 1) * HOUR;
        self.time.borrow_mut().boot(epoch);
        self.set_now(SECOND);
        // So that every machine draws alike in its nth boot, whatever became
        // of the ones before.
        self.rng = Rng::new(self.seed ^ (self.boots << 32));
        self.machine.sim().rng = Rng::new(self.seed ^ (self.boots << 40));
        self.numbers = self.boots << 16;
        self.deaf_until.set(0);
        self.events.clear();
        self.all_is_well();
        self.files.sim().all_well();
        self.search_ends = None;
        self.last_found = None;
        self.root_key = None;
        self.start(true);
    }

    /// Nothing goes wrong from now on, and nobody lies.
    fn all_is_well(&mut self) {
        self.fates = Box::new(|_, _| Fate::Well);
        self.before = Box::new(|_, _, _| {});
        (self.says, self.says_node, self.says_emergency) = (None, None, None);
        self.says_public = None;
    }

    /// Somebody takes the ceremony's disk out, with all that was written to
    /// it, and puts another one in. If it is `noticed`, every call fails until
    /// the disk is opened again.
    pub fn swap_disk(&mut self, other: &Usb, noticed: bool) {
        let mut other = other.clone();
        (other.is_new, other.is_fresh) = (noticed, true);
        let mut out = std::mem::replace(&mut self.usb, other);
        out.durable.clone_from(&out.written);
        assert!(self.taken_out.replace(out).is_none(), "one swap in a run");
    }

    /// The disk that the ceremony's questions were about, wherever it is.
    pub fn ceremonys_disk(&self) -> &Usb {
        self.taken_out.as_ref().unwrap_or(&self.usb)
    }

    /// An identity's key never comes again, whatever becomes of the disk.
    fn spend(&mut self) {
        let slot = self.machine.see().disk.slot();
        let genesis = slot.and_then(|slot| scheme::place(slot.public_key()));
        self.spent.extend(genesis);
    }

    fn start(&mut self, first_run: bool) {
        let made = services(
            &self.machine,
            &self.files,
            &self.time,
            &self.deaf_until,
            first_run,
        );
        (self.keys, self.authz) = made;
    }

    /// One service starts again, and forgets what it hasn't stored.
    pub fn restart(&mut self, service: Service) {
        let behind = |node: &Self, keys: &SharedKeys| Behind {
            files: node.files.clone(),
            node: node.machine.clone(),
            keys: keys.clone(),
            time: node.time.clone(),
            deaf_until: node.deaf_until.clone(),
        };
        match service {
            Service::Keys => {
                let keys = self.machine.start_with::<Remembered>(false);
                *self.keys.borrow_mut() = keys;
                self.search_ends = None;
                self.root_key = None;
            }
            Service::Authz => {
                self.files.sim().crash(false);
                let number = Some(EnterpriseNumber::example());
                self.authz = Authz::new(behind(self, &self.keys), number);
            }
        }
    }

    pub fn now(&self) -> u64 {
        self.machine.see().now.max(self.files.look().now)
    }

    fn set_now(&self, now: u64) {
        self.machine.sim().now = now;
        self.files.sim().now = now;
    }

    /// The clock goes on, and what was to happen by then happens.
    fn go_on(&mut self, now: u64) {
        self.set_now(now.max(self.now()));
        while self.events.front().is_some_and(|(at, _)| *at <= self.now()) {
            let (_, what) = self.events.pop_front().unwrap();
            what(self);
        }
    }

    /// Has something happen at this count of this boot. Later ones come
    /// after earlier ones.
    pub fn at(&mut self, when: u64, what: impl FnOnce(&mut Node) + 'static) {
        self.events.push_back((when, Box::new(what)));
    }

    /// The services do what is due, and say when something is due next.
    pub fn work(&mut self) -> u64 {
        let now = self.now();
        self.set_now(now);
        let mut next = self.time.borrow_mut().work(now);
        next = next.min(self.keys.borrow_mut().work().0);
        let node = self.keys.borrow().status().node;
        self.time.borrow_mut().named(node);
        next = next.min(self.look_for_a_key());
        self.set_now(self.now());
        let own = match self.turn(|authz| authz.background()) {
            Work::Now => self.now(),
            Work::At(at) => at.0,
            Work::Idle(at) => at.map_or(u64::MAX, |at| at.0),
        };
        if let Some((at, _)) = self.events.front() {
            next = next.min(*at);
        }
        next.min(own)
    }

    /// One turn of the authorization service.
    fn turn<T>(&mut self, act: impl FnOnce(&mut Authz<Behind, Composite>) -> T) -> T {
        self.set_now(self.now());
        self.files.sim().begin_turn();
        let done = act(&mut self.authz);
        self.set_now(self.now());
        self.files.sim().end_turn();
        done
    }

    /// Another session hands in this new revocation list.
    pub fn takes_list(&mut self, crl: &[u8]) {
        let request = set_crl::Request {
            crl: Bytes::from(crl),
            unknown_: Unknown::default(),
        };
        let mut bound = Bound::new(30, 10);
        loop {
            bound.step();
            match self.turn(|authz| authz.set_crl(&CEREMONY, &request)) {
                Ok(_) | Err(aspis_authz::SetError::Unsigned(_)) => return,
                Err(aspis_authz::SetError::NotNow(_)) => {
                    self.idle(self.now() + SECOND, |_| false);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The first administrator gives their group to another person, and is in
    /// no group from then on.
    pub fn hand_over(&mut self, first: ObjectId, group: ObjectId) {
        self.grow(Some(group));
        let path = Key::Principal(first).path().octets();
        let epoch = self.authz.status().epoch;
        let old = self.turn(|authz| authz.record(&CEREMONY, epoch, path, 0));
        let old = old.unwrap().part;
        let path = Path::from_octets(path).unwrap();
        let Ok(Entry::Principal(mut record)) = record::check(&path, &old) else {
            panic!("no person");
        };
        record.groups = Seq::Slice(&[]);
        let was = aspis_tree::hash::record(&old).octets();
        self.puts(&Entry::Principal(record), first, Some(was));
    }

    /// Somebody adds a person to the realm, who may be in a group.
    pub fn grow(&mut self, group: Option<ObjectId>) {
        let person = self.new_id();
        let groups: Vec<_> = group.iter().map(|group| group.octets()).collect();
        let entry = principal(&person, PrincipalKind::PERSON, &groups);
        self.puts(&entry, person, None);
    }

    /// The ID of somebody new.
    fn new_id(&mut self) -> ObjectId {
        let class = Class::PRINCIPAL;
        let authority = self.keys.borrow().status().node.unwrap();
        self.numbers += 1;
        let random = Random::from_octets([9; 5]);
        ObjectId::from_parts(authority, 0x9_0000 + self.numbers, 1, class, random)
    }

    /// The realm grows by 70 people and a second service, and these principals
    /// are removed for good.
    pub fn grow_large(&mut self, removed: &[ObjectId]) {
        const PEOPLE: usize = 70;
        let mut all = Vec::new();
        for n in 0..=PEOPLE {
            let kind = match n {
                PEOPLE => PrincipalKind::SERVICE,
                _ => PrincipalKind::PERSON,
            };
            let id = self.new_id();
            let record = record::encode(&principal(&id, kind, &[])).unwrap();
            all.push((Key::Principal(id).path().octets(), Some(record)));
        }
        all.extend(
            removed
                .iter()
                .map(|id| (Key::Principal(*id).path().octets(), None)),
        );
        all.sort();
        for part in all.chunks(64) {
            let changes: Vec<_> = part
                .iter()
                .map(|(path, record)| match record {
                    Some(record) => authz::Change::Put(authz::Put {
                        path: Array(Seq::Slice(path)),
                        length: record.len() as u32,
                        was: None,
                    }),
                    None => authz::Change::Revoke(authz::Revoke {
                        prefix: Bytes::from(&path[..]),
                    }),
                })
                .collect();
            let records: Vec<_> = part.iter().flat_map(|(_, record)| record.iter()).collect();
            let records: Vec<_> = records.into_iter().flatten().copied().collect();
            self.submits(&changes, &records);
        }
    }

    /// Somebody adds a principal of this kind with this ID, or a group.
    pub fn adds(&mut self, id: &ObjectId, kind: PrincipalKind) {
        let entry = if id.class() == Class::GROUP {
            Entry::Group(GroupRecord {
                group: id.octets(),
                name: Str::Borrowed("others"),
                groups: Seq::Slice(&[]),
                unknown_: Unknown::default(),
            })
        } else {
            principal(id, kind, &[])
        };
        self.puts(&entry, *id, None);
    }

    /// The one principal or group whose ID begins with these octets.
    pub fn principal_at(&mut self, at: &[u8; 24]) -> ObjectId {
        let epoch = self.authz.status().epoch;
        let under = [&[2][..], at].concat();
        let (items, _) = self
            .turn(|authz| authz.list(&CEREMONY, epoch, &under, None))
            .unwrap();
        // An arm, a length, a path's tree, and the ID.
        ObjectId::from_octets(items[7..39].try_into().unwrap())
    }

    /// Somebody takes this principal's record away, and leaves no marker.
    pub fn deletes(&mut self, id: ObjectId) {
        let path = Key::Principal(id).path().octets();
        let epoch = self.authz.status().epoch;
        let old = self.turn(|authz| authz.record(&CEREMONY, epoch, path, 0));
        let was = aspis_tree::hash::record(&old.unwrap().part).octets();
        let change = authz::Change::Delete(authz::Delete {
            path: Array(Seq::Slice(&path)),
            was: Array(Seq::Slice(&was)),
        });
        self.submits(&[change], &[]);
    }

    /// Somebody stores a principal's record, in place of the one with the
    /// hash `was`.
    fn puts(&mut self, entry: &Entry<'_>, principal: ObjectId, was: Option<[u8; 32]>) {
        let record = record::encode(entry).unwrap();
        let path = Key::Principal(principal).path().octets();
        let change = authz::Change::Put(authz::Put {
            path: Array(Seq::Slice(&path)),
            length: record.len() as u32,
            was: was.as_ref().map(|was| Array(Seq::Slice(was))),
        });
        self.submits(&[change], &record);
    }

    /// Somebody hands these changes in, which ascend by path.
    fn submits(&mut self, changes: &[authz::Change<'_>], records: &[u8]) {
        let request = submit::Request {
            changes: Seq::from(changes),
            records: Bytes::from(records),
            next: None,
            actor: None,
            unknown_: Unknown::default(),
        };
        let writer = Caller {
            client: 2,
            role: Role::REGISTRY,
            label: "registry",
        };
        let mut bound = Bound::new(200, 10);
        loop {
            bound.step();
            match self.turn(|authz| authz.submit(&writer, &request)) {
                Ok((_, true)) => return,
                Err(aspis_authz::SetError::NotNow(_)) => {
                    self.idle(self.now() + SECOND, |_| false);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    fn look_for_a_key(&mut self) -> u64 {
        let world = self.keys.borrow_mut().world().clone();
        if world.job().is_idle() {
            return u64::MAX;
        }
        let ends = *self.search_ends.get_or_insert(self.now() + self.search);
        if self.now() < ends {
            return ends;
        }
        self.search_ends = None;
        let n = self.free_key();
        world.sim().stock = vec![scheme::found(n)];
        if world.search() && world.see().stock.is_empty() {
            self.last_found = Some(n);
        }
        world.sim().stock.clear();
        self.now()
    }

    /// A test key that nothing on this node has.
    fn free_key(&self) -> usize {
        let sim = self.machine.see();
        let rows = sim.disk.keys();
        let slot = sim.disk.slot();
        let is_free = |n: &usize| {
            let public = &scheme::PUBLIC[*n];
            !self.spent.contains(n)
                && Some(*n) != self.last_found
                && Some(*n) != self.root_key
                && slot.as_ref().is_none_or(|slot| slot.public_key() != public)
                && rows.iter().all(|(_, row)| row.public_key() != public)
        };
        (0..scheme::PUBLIC.len()).find(is_free).expect("a free key")
    }

    /// The services work until this is true, or until then.
    pub fn idle(&mut self, until: u64, mut done: impl FnMut(&Self) -> bool) {
        let mut bound = Bound::new(200_000, 100);
        loop {
            bound.step();
            let next = self.work();
            let now = self.now();
            if done(self) || now >= until {
                return;
            }
            self.go_on(next.max(now + SECOND / 1000).min(until));
        }
    }

    // ---- The node's disk -------------------------------------------------

    /// A copy of the node's disk, for [`Self::set_back`].
    pub fn copy(&self) -> Copied {
        copier(self)()
    }

    /// The machine is a copy, and the key service sees it. The next start
    /// makes another identity.
    pub fn become_a_copy(&mut self) {
        self.files.sim().all_well();
        {
            let mut sim = self.machine.sim();
            sim.trouble = None;
            sim.become_a_copy();
            sim.look();
        }
        self.idle(self.now() + MINUTE, |_| false);
        let phase = self.keys.borrow().phase();
        assert_eq!(phase, aspis_keys::service::Phase::Stopping);
        self.boot();
    }

    /// Somebody puts an old copy of the node's disk in its place.
    pub fn set_back(&mut self, disk: &Copied) {
        self.spend();
        self.machine.sim().disk = disk.keys.clone();
        self.files.sim().durable = disk.files.clone();
        self.files.sim().bodies.clear();
        self.time.borrow_mut().restore(disk.time.clone());
        self.logins = disk.logins.clone();
        self.boot();
    }

    /// The passphrase is forgotten. The node starts with an empty disk.
    pub fn forget(&mut self) {
        self.spend();
        self.machine.sim().disk = keys::Disk::default();
        self.files.sim().wipe();
        self.files.sim().bodies.clear();
        self.time.borrow_mut().restore(None);
        self.logins.clear();
        self.boot();
    }

    // ---- Runs ------------------------------------------------------------

    /// One run, in this boot.
    pub fn run(&mut self) -> Outcome {
        self.calls.clear();
        self.log.clear();
        self.had_error = false;
        self.watch.begin();
        let settings = self.settings;
        let began = self.now();
        let meter = self.meter.clone();
        if let Some(meter) = &meter {
            meter.begins();
        }
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let mut run = Run::new(Session(self), settings);
            for _ in 0..20 {
                if let Next::Over(end) = run.step() {
                    if let Some(meter) = &meter {
                        meter.leaves();
                    }
                    // It says the same again, and does nothing.
                    assert_eq!(run.step(), Next::Over(end.clone()));
                    return end;
                }
            }
            panic!("a run has eleven steps");
        }));
        let outcome = match outcome {
            Ok(end) => Outcome::Over(end),
            Err(payload) => match payload.downcast::<Crash>() {
                Ok(crash) => {
                    self.keys.borrow_mut().root_client_left(ACCOUNT);
                    self.root_key = None;
                    if crash.power {
                        self.boot();
                    }
                    Outcome::Crashed
                }
                Err(other) => resume_unwind(other),
            },
        };
        if let Outcome::Over(_) = outcome {
            assert_eq!(self.keys.borrow().root_client(), None, "a root key stays");
            let limits = settings.limits;
            let most = limits.run + limits.after_found();
            assert!(
                self.now() - began <= most,
                "a run of {} ns",
                self.now() - began
            );
        }
        self.all_is_well();
        self.all_logs.extend(self.log.iter().cloned());
        self.check(&outcome);
        outcome
    }

    /// A run whose nth call, from 0 on, has this fate.
    pub fn run_with(&mut self, n: usize, fate: Fate) -> Outcome {
        self.fates = Box::new(move |i, _| if i == n { fate } else { Fate::Well });
        self.run()
    }

    pub fn logged(&self, what: &str) -> bool {
        self.log.iter().any(|line| line.contains(what))
    }

    /// The lines of the last run, for a failure's message.
    pub fn told(&self) -> String {
        self.log.join("\n")
    }
}

type Services = (SharedKeys, Authz<Behind, Composite>);

fn services(
    machine: &keys::World,
    files: &sim::Machine,
    time: &time::Shared,
    deaf_until: &Rc<Cell<u64>>,
    first_run: bool,
) -> Services {
    let keys: Keys<keys::World, Remembered> = machine.start_with(first_run);
    let keys = Rc::new(RefCell::new(keys));
    let behind = Behind {
        files: files.clone(),
        node: machine.clone(),
        keys: keys.clone(),
        time: time.clone(),
        deaf_until: deaf_until.clone(),
    };
    let authz = Authz::new(behind, Some(EnterpriseNumber::example()));
    (keys, authz)
}

// ---- The ceremony's world -----------------------------------------------

/// The node as a run sees it.
pub struct Session<'a>(pub &'a mut Node);

impl Session<'_> {
    /// Something that the node does, and not the run.
    fn outside<T>(&mut self, act: impl FnOnce(&mut Self) -> T, heap: fn(&T) -> usize) -> T {
        let meter = self.0.meter.clone();
        if let Some(meter) = &meter {
            meter.leaves();
        }
        let answer = act(self);
        if let Some(meter) = &meter {
            meter.is_back(heap(&answer));
        }
        answer
    }

    /// One call, which may take `limit` at most.
    fn call<T: Given, E: Copy>(
        &mut self,
        call: Call,
        until: Time,
        lost: E,
        errors: &[E],
        act: impl FnOnce(&mut Node) -> Result<T, E>,
    ) -> Result<T, E> {
        self.outside(
            |session| session.answer(call, until, lost, errors, act),
            |answer| answer.as_ref().map_or(0, Given::heap),
        )
    }

    fn answer<T, E: Copy>(
        &mut self,
        call: Call,
        until: Time,
        lost: E,
        errors: &[E],
        act: impl FnOnce(&mut Node) -> Result<T, E>,
    ) -> Result<T, E> {
        let node = &mut *self.0;
        let n = node.calls.len();
        assert!(
            n < node.most_calls,
            "too many calls: {:?}",
            &node.calls[..60]
        );
        node.calls.push(call);
        let limits = &node.settings.limits;
        let limit = match call {
            Call::Found | Call::SetCrl => limits.commit,
            _ => limits.call,
        };
        let now = node.now();
        assert!(until.0 > now, "{call:?} gets no time");
        assert!(until.0 - now <= limit, "{call:?} gets too long");
        node.watch.sees(&node.time.borrow().shown(now));
        let mut before = std::mem::replace(&mut node.before, Box::new(|_, _, _| {}));
        before(node, n, call);
        node.before = before;
        let fate = (node.fates)(n, call);
        let crash = |power| -> ! { resume_unwind(Box::new(Crash { power })) };
        if let Fate::Crash { done: false, power } = fate {
            crash(power)
        }
        if let Fate::Fails(error) = fate {
            node.had_error = error < errors.len();
            if let Some(error) = errors.get(error) {
                node.go_on(now + node.latency);
                return Err(*error);
            }
        }
        if fate == (Fate::Lost { done: false }) {
            node.go_on(until.0);
            return Err(lost);
        }
        if let Fate::Restart(service) = fate {
            node.restart(service);
        }
        match fate {
            Fate::Resumed => node.machine.sim().resume(),
            Fate::Copied => node.machine.sim().become_a_copy(),
            _ => {}
        }
        if call.changes() {
            watch::before_change(node, call);
        }
        node.go_on(now + node.latency.min(until.0 - now));
        let answer = act(node);
        match fate {
            Fate::Crash { power, .. } => crash(power),
            Fate::Lost { .. } => {
                node.go_on(until.0);
                Err(lost)
            }
            // Its own work may have taken longer than anybody waited.
            _ if node.now() > until.0 => Err(lost),
            _ => answer,
        }
    }
}

impl Clock for Session<'_> {
    fn now(&mut self) -> Time {
        Time(self.0.now())
    }
}

impl Points for Session<'_> {
    fn count(&mut self, point: Point) -> u64 {
        self.0.count(point)
    }

    fn wait(&mut self, point: Point, seen: u64, until: Time) {
        let wake = self.0.settings.limits.wake;
        assert!(until.0 <= self.0.now() + wake, "a wait without a look");
        let idle = |session: &mut Self| session.0.idle(until.0, |node| node.count(point) > seen);
        self.outside(idle, |()| 0);
    }
}

impl Node {
    fn count(&self, point: Point) -> u64 {
        match point {
            Point::Keys => self.machine.see().changes,
            Point::Authz => self.files.look().changes,
            Point::Time => self.time.borrow().changes,
        }
    }
}

impl Log for Session<'_> {
    fn line(&mut self, line: &str) {
        assert!(!line.contains(['\n', '\r']), "one line only");
        self.outside(|session| session.0.log.push(line.to_owned()), |()| 0);
    }
}

const WAITS: aspis_interfaces::aspis::keys::v1::types::WaitsFor =
    aspis_interfaces::aspis::keys::v1::types::WaitsFor::STORAGE;

fn key_error(error: ManageError) -> KeyError {
    match error {
        ManageError::NotNow(waits) => KeyError::NotNow(waits.number()),
        ManageError::Stopped => KeyError::Stopped,
        ManageError::Exists(key) => KeyError::Exists(key),
        ManageError::NoSpare => KeyError::NoSpare,
        ManageError::NoRoom => KeyError::NoRoom,
        ManageError::NoSuchKey => KeyError::NoSuchKey,
        ManageError::Damaged => KeyError::Damaged,
        ManageError::StorageOffline => KeyError::StorageOffline,
        ManageError::Unfinished => KeyError::Unfinished,
        ManageError::OtherRealm => KeyError::OtherRealm,
        ManageError::BadRealm => KeyError::BadRealm,
        ManageError::BadDate => KeyError::BadDate,
        ManageError::NoEmergency => KeyError::NoEmergency,
        // Of methods that the ceremony never calls.
        ManageError::BadKey
        | ManageError::OtherNode
        | ManageError::HasRealmKey
        | ManageError::UnreadableKey => {
            panic!("{error:?}")
        }
    }
}

fn root_error(error: KeysRootError) -> RootError {
    match error {
        KeysRootError::NotNow(waits) => RootError::NotNow(waits.number()),
        KeysRootError::Stopped => RootError::Stopped,
        KeysRootError::NoSpare => RootError::NoSpare,
        KeysRootError::Busy => RootError::Busy,
        KeysRootError::NoRoot => RootError::NoRoot,
        KeysRootError::NotSealed => RootError::NotSealed,
        KeysRootError::AlreadySaved => RootError::AlreadySaved,
        KeysRootError::OutOfOrder { filled } => RootError::OutOfOrder { filled },
        KeysRootError::BadFile => RootError::BadFile,
        KeysRootError::Unchecked => RootError::Unchecked,
        KeysRootError::UsedUp => RootError::UsedUp,
    }
}

/// Every error of a call that changes keys but the lost one.
fn key_errors(key: ObjectId) -> [KeyError; 9] {
    [
        KeyError::NotNow(WAITS),
        KeyError::Stopped,
        KeyError::Exists(key),
        KeyError::NoSpare,
        KeyError::NoRoom,
        KeyError::NoSuchKey,
        KeyError::Damaged,
        KeyError::StorageOffline,
        KeyError::Unfinished,
    ]
}

const ROOT_ERRORS: [RootError; 10] = [
    RootError::NotNow(WAITS),
    RootError::Stopped,
    RootError::NoSpare,
    RootError::Busy,
    RootError::NoRoot,
    RootError::NotSealed,
    RootError::OutOfOrder { filled: 7 },
    RootError::BadFile,
    RootError::Unchecked,
    RootError::UsedUp,
];

pub fn to_purpose(purpose: Purpose) -> aspis_keys::Purpose {
    aspis_keys::Purpose::from_number(aspis_interfaces::aspis::keys::record::v1::types::Purpose(
        purpose.0,
    ))
    .expect("a purpose")
}

/// The rows as `list` gives them.
pub fn rows(node: &Node) -> Vec<Row> {
    let listed = node.keys.borrow().list();
    listed
        .iter()
        .map(|row| Row {
            row: row.row as u8,
            state: KeyState(row.state.number().0),
            key: row.about.as_ref().map(|about| about.key),
            purpose: row
                .about
                .as_ref()
                .map(|about| Purpose(about.purpose.number().0)),
        })
        .collect()
}

/// An active principal's record.
fn principal<'a>(id: &ObjectId, kind: PrincipalKind, groups: &'a [[u8; 32]]) -> Entry<'a> {
    Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind,
        state: PrincipalState::ACTIVE,
        groups: Seq::Slice(groups),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    })
}

fn boxed(octets: &[u8]) -> Box<PublicKey> {
    Box::new(octets.try_into().unwrap())
}

fn root_public(said: aspis_keys::service::RootPublic<'_>) -> RootPublic {
    RootPublic {
        public_key: boxed(said.public_key),
        emergency: *said.emergency,
    }
}

impl KeyService for Session<'_> {
    fn status(&mut self, until: Time) -> Result<KeyStatus, NoAnswer> {
        self.call(Call::KeyStatus, until, NoAnswer, &[], |node| {
            let status = node.keys.borrow().status();
            Ok(KeyStatus {
                phase: status.phase.number(),
                problem: status.problem.map(|p| p.number()),
                waits_for: status.waits_for.map(|w| w.number()),
                node: node.says_node.or(status.node),
                former: status.former,
                realm: status.realm,
                emergency: node.says_emergency.unwrap_or(status.emergency),
            })
        })
    }

    fn list(&mut self, until: Time) -> Result<Vec<Row>, NoAnswer> {
        self.call(Call::List, until, NoAnswer, &[], |node| Ok(rows(node)))
    }

    fn create(&mut self, purpose: Purpose, until: Time) -> Result<ObjectId, KeyError> {
        let errors = key_errors(super::common::ids().rpc_ca);
        self.call(
            Call::Create(purpose),
            until,
            KeyError::NoAnswer,
            &errors,
            |node| {
                let made = node.keys.borrow_mut().create(to_purpose(purpose));
                made.map_err(key_error)
            },
        )
    }

    fn destroy(&mut self, key: &ObjectId, until: Time) -> Result<(), KeyError> {
        let errors = key_errors(*key);
        self.call(
            Call::Destroy(*key),
            until,
            KeyError::NoAnswer,
            &errors,
            |node| node.keys.borrow_mut().destroy(key).map_err(key_error),
        )
    }

    fn destroy_row(&mut self, row: u8, until: Time) -> Result<(), KeyError> {
        let errors = key_errors(super::common::ids().rpc_ca);
        self.call(
            Call::DestroyRow(row),
            until,
            KeyError::NoAnswer,
            &errors,
            |node| node.keys.borrow_mut().destroy_row(row).map_err(key_error),
        )
    }

    fn public_key(
        &mut self,
        key: Option<&ObjectId>,
        until: Time,
    ) -> Result<Box<PublicKey>, KeyError> {
        let errors = [
            KeyError::NotNow(WAITS),
            KeyError::Stopped,
            KeyError::NoSuchKey,
        ];
        self.call(
            Call::PublicKey,
            until,
            KeyError::NoAnswer,
            &errors,
            |node| {
                let keys = node.keys.borrow();
                keys.public_key_of(key).map(boxed).map_err(key_error)
            },
        )
    }

    fn certify_node(
        &mut self,
        realm: &RealmDomain,
        at: Date,
        emergency: Option<&EmergencyDigest>,
        until: Time,
    ) -> Result<Vec<u8>, KeyError> {
        let errors = [
            KeyError::NotNow(WAITS),
            KeyError::Stopped,
            KeyError::StorageOffline,
            KeyError::Unfinished,
            KeyError::OtherRealm,
            KeyError::BadRealm,
            KeyError::BadDate,
            KeyError::NoEmergency,
        ];
        self.call(Call::Certify, until, KeyError::NoAnswer, &errors, |node| {
            let mut keys = node.keys.borrow_mut();
            assert!(emergency.is_some(), "a founding names its emergency key");
            let certificate =
                keys.certify_node(realm.as_str(), at.seconds(), emergency, Which::Operational);
            certificate.map_err(key_error)
        })
    }

    fn sign(
        &mut self,
        purpose: Purpose,
        key: &ObjectId,
        digest: &Digest,
        until: Time,
    ) -> Result<Box<Signature>, SignError> {
        let errors = [
            SignError::NotNow(WAITS),
            SignError::Locked,
            SignError::NoKey,
            SignError::Stopped,
        ];
        self.call(
            Call::Sign(purpose),
            until,
            SignError::NoAnswer,
            &errors,
            |node| {
                let mut keys = node.keys.borrow_mut();
                let error = |error| match error {
                    KeysSignError::NotNow(waits) => SignError::NotNow(waits.number()),
                    KeysSignError::Locked => SignError::Locked,
                    KeysSignError::NoKey => SignError::NoKey,
                    KeysSignError::Stopped => SignError::Stopped,
                };
                let bound = keys.bind(to_purpose(purpose)).map_err(error)?;
                if bound != *key {
                    return Err(SignError::NoKey);
                }
                keys.sign(key, digest).map_err(error)
            },
        )
    }
}

impl Node {
    /// One call to the root key's interface.
    fn root<T>(
        &mut self,
        ask: impl FnOnce(&mut Keys<keys::World, Remembered>) -> Result<T, KeysRootError>,
    ) -> Result<T, RootError> {
        ask(&mut self.keys.borrow_mut()).map_err(root_error)
    }

    fn has_root_key(&mut self, public: &PublicKey) {
        self.root_key = scheme::place(public);
    }

    /// From now on this may be in no log, no error and on no disk.
    fn keeps_secret(&mut self, octets: &[u8]) {
        if !self.secrets.iter().any(|secret| secret == octets) {
            self.secrets.push(octets.to_vec());
        }
    }
}

impl RootKey for Session<'_> {
    fn make(
        &mut self,
        realm: &ObjectId,
        generation: u32,
        until: Time,
    ) -> Result<RootPublic, RootError> {
        self.call(
            Call::Make,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| {
                let about = AboutRoot {
                    realm: *realm,
                    generation: generation.try_into().unwrap(),
                };
                let made = node.root(|keys| keys.make_root(ACCOUNT, about).map(root_public))?;
                node.has_root_key(&made.public_key);
                Ok(made)
            },
        )
    }

    fn fill(&mut self, offset: u16, piece: &[u8], until: Time) -> Result<(), RootError> {
        assert!((1..=PIECE).contains(&piece.len()));
        self.call(
            Call::Fill,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| node.root(|keys| keys.fill_root(ACCOUNT, offset, piece)),
        )
    }

    fn open(
        &mut self,
        length: u16,
        recovery: &RecoveryKey,
        until: Time,
    ) -> Result<RootPublic, RootError> {
        self.outside(|session| session.0.keeps_secret(recovery.octets()), |()| 0);
        self.call(
            Call::Open,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| {
                let open = |keys: &mut Keys<keys::World, Remembered>| {
                    keys.open_root(ACCOUNT, length, recovery.octets())
                        .map(root_public)
                };
                let opened = node.root(open)?;
                node.has_root_key(&opened.public_key);
                Ok(opened)
            },
        )
    }

    fn sign(&mut self, digest: &Digest, until: Time) -> Result<Box<Signature>, RootError> {
        self.call(
            Call::RootSign,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| node.root(|keys| keys.sign_with_root(ACCOUNT, digest)),
        )
    }

    fn emergency(&mut self, until: Time) -> Result<Vec<u8>, RootError> {
        self.call(
            Call::Emergency,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| {
                let key = node.root(|keys| keys.root_emergency(ACCOUNT).map(<[u8]>::to_vec))?;
                Ok(node.says_public.clone().unwrap_or(key))
            },
        )
    }

    fn seal(&mut self, until: Time) -> Result<(), RootError> {
        self.call(
            Call::Seal,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| node.root(|keys| keys.seal_root(ACCOUNT)),
        )
    }

    fn sealed(&mut self, until: Time) -> Result<Vec<u8>, RootError> {
        self.call(
            Call::Sealed,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| node.root(|keys| keys.sealed_root(ACCOUNT).map(<[u8]>::to_vec)),
        )
    }

    fn recovery(&mut self, until: Time) -> Result<RecoveryKey, RootError> {
        self.call(
            Call::Recovery,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| {
                let recovery = node.root(|keys| {
                    let octets = keys.root_recovery(ACCOUNT)?;
                    Ok(RecoveryKey::copied(octets).unwrap())
                })?;
                node.keeps_secret(recovery.octets());
                Ok(recovery)
            },
        )
    }

    fn check(&mut self, length: u16, recovery: &RecoveryKey, until: Time) -> Result<(), RootError> {
        self.call(
            Call::Check,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| {
                let usb = &node.usb;
                assert!(usb.is_fresh, "what is checked comes from a buffer");
                assert!(usb.durable == usb.written, "it isn't flushed");
                node.root(|keys| keys.check_root(ACCOUNT, length, recovery.octets()))
            },
        )
    }

    fn end(&mut self, until: Time) -> Result<(), RootError> {
        self.call(
            Call::EndRoot,
            until,
            RootError::NoAnswer,
            &ROOT_ERRORS,
            |node| {
                node.root(|keys| keys.end_root(ACCOUNT))?;
                node.root_key = None;
                Ok(())
            },
        )
    }

    fn leave(&mut self) {
        let left = |session: &mut Self| {
            session.0.keys.borrow_mut().root_client_left(ACCOUNT);
            session.0.root_key = None;
        };
        self.outside(left, |()| 0);
    }
}

impl world::TimeService for Session<'_> {
    fn date(&mut self, until: Time) -> Result<Date, NowError> {
        let errors = [NowError::NoTime];
        self.call(Call::Date, until, NowError::NoAnswer, &errors, |node| {
            node.time.borrow().date(node.now())
        })
    }

    fn clock(&mut self, until: Time) -> Result<Shown, NoAnswer> {
        self.call(Call::Clock, until, NoAnswer, &[], |node| {
            Ok(node.time.borrow().shown(node.now()))
        })
    }

    fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        until: Time,
    ) -> Result<u64, ConfirmError> {
        let errors = [
            ConfirmError::BeforeBuild(time),
            ConfirmError::BeforeFloor(time),
            ConfirmError::BadMoment,
            ConfirmError::Loading,
            ConfirmError::ClockMoved,
        ];
        self.call(
            Call::Confirm,
            until,
            ConfirmError::NoAnswer,
            &errors,
            |node| {
                let now = node.now();
                node.watch.confirmed(time, node.time.borrow().truth(at));
                node.time.borrow_mut().confirm(time, at, go_back, now)
            },
        )
    }
}

impl Entropy for Session<'_> {
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError> {
        assert!(out.len() <= 512);
        let errors = [EntropyError::NotYet];
        self.call(
            Call::Generate,
            until,
            EntropyError::NoAnswer,
            &errors,
            |node| {
                node.rng.fill(out);
                Ok(())
            },
        )
    }
}

impl Sequence for Session<'_> {
    fn reserve(
        &mut self,
        authority: &Uuid,
        count: u32,
        until: Time,
    ) -> Result<(u64, u64), SequenceError> {
        let errors = [
            SequenceError::NoSuchAuthority,
            SequenceError::Exhausted,
            SequenceError::VolumeOffline,
        ];
        self.call(
            Call::Reserve,
            until,
            SequenceError::NoAnswer,
            &errors,
            |node| {
                if node.keys.borrow().status().node != Some(*authority) {
                    return Err(SequenceError::NoSuchAuthority);
                }
                let first = node.numbers + 1;
                node.numbers += u64::from(count);
                Ok((first, node.numbers))
            },
        )
    }
}

const STORE_ERRORS: [StoreError; 4] = [
    // It wasn't stored after all.
    StoreError::Unfinished,
    StoreError::NoSpace,
    StoreError::VolumeOffline,
    StoreError::Other,
];

impl Recovery for Session<'_> {
    fn recovery_key(&mut self) -> Option<RecoveryKey> {
        let octets = self.0.says_recovery?;
        Some(RecoveryKey::copied(&octets).unwrap())
    }
}

impl world::Logins for Session<'_> {
    fn first_login(&mut self, first: &FirstLogin<'_>, until: Time) -> Result<(), StoreError> {
        self.outside(
            |session| session.0.keeps_secret(first.code.octets()),
            |()| 0,
        );
        self.call(
            Call::FirstLogin,
            until,
            StoreError::NoAnswer,
            &STORE_ERRORS,
            |node| {
                watch::before_first_login(node, first);
                let made = Some(first.made.seconds());
                let object = first_contents(first.administrator, first.code, made, first.key);
                let object = object.expect("a key that was drawn");
                node.logins.insert(*first.node, object.to_vec());
                Ok(())
            },
        )
    }
}

fn set_error(error: aspis_authz::SetError) -> SetError {
    use aspis_authz::SetError as E;
    match error {
        E::Invalid { why, index } => SetError::Invalid { why, index },
        E::NoSpace => SetError::NoSpace,
        E::Spread => SetError::Spread,
        E::LogFull => SetError::LogFull,
        E::Sealed => SetError::Sealed,
        E::NoState => SetError::NoState,
        E::NotNow(waits) => SetError::NotNow(waits),
        E::Unsigned(epoch) => SetError::Unsigned(epoch),
        E::Unfinished => SetError::Unfinished,
        _ => SetError::Other,
    }
}

fn read_error(error: aspis_authz::ReadError) -> ReadError {
    use aspis_authz::ReadError as E;
    match error {
        E::NotNow => ReadError::NotNow,
        E::Moved(epoch) => ReadError::Moved(epoch),
        E::NoRecord | E::NoFile => ReadError::NotThere,
        _ => ReadError::Other,
    }
}

const SET_ERRORS: [SetError; 9] = [
    SetError::NotNow(authz::WaitsFor::STORAGE),
    SetError::Invalid {
        why: authz::Why::RECORD,
        index: Some(3),
    },
    SetError::NoSpace,
    SetError::Spread,
    SetError::LogFull,
    SetError::Sealed,
    SetError::NoState,
    // It wasn't stored after all.
    SetError::Unfinished,
    SetError::Other,
];

const READ_ERRORS: [ReadError; 4] = [
    ReadError::NotNow,
    ReadError::Moved(9),
    ReadError::NotThere,
    ReadError::Other,
];

impl world::Authz for Session<'_> {
    fn authz_status(&mut self, until: Time) -> Result<AuthzStatus, NoAnswer> {
        self.call(Call::AuthzStatus, until, NoAnswer, &[], |node| {
            let status = node.authz.status();
            let (phase, realm) = node.says.unwrap_or((phase(status.phase), status.realm));
            Ok(AuthzStatus {
                phase,
                realm,
                epoch: status.epoch,
                signed_epoch: status.signed_epoch,
                crl_number: status.crl_number,
            })
        })
    }

    fn settle(&mut self, own: &Uuid, was: Option<&Uuid>, until: Time) -> Result<(), SetError> {
        self.call(
            Call::Settle,
            until,
            SetError::NoAnswer,
            &SET_ERRORS,
            |node| {
                let settled = node.turn(|authz| authz.settle(&CEREMONY, *own, was.copied()));
                settled.map_err(set_error)
            },
        )
    }

    fn found(
        &mut self,
        realm: &ObjectId,
        genesis: &Genesis,
        actor: &ObjectId,
        until: Time,
    ) -> Result<u64, SetError> {
        self.call(
            Call::Found,
            until,
            SetError::NoAnswer,
            &SET_ERRORS,
            |node| {
                watch::before_found(node, realm, genesis);
                let paths: Vec<_> = genesis
                    .changes
                    .iter()
                    .map(|put| put.path.octets())
                    .collect();
                let changes: Vec<_> = genesis
                    .changes
                    .iter()
                    .zip(&paths)
                    .map(|(put, path)| {
                        authz::Change::Put(authz::Put {
                            path: Array(Seq::Slice(path)),
                            length: put.length,
                            was: None,
                        })
                    })
                    .collect();
                let files: Vec<_> = genesis
                    .files
                    .iter()
                    .map(|file| authz::File {
                        kind: u1::FileKind(file.kind.0),
                        length: file.length,
                    })
                    .collect();
                let request = found::Request {
                    realm: realm.octets(),
                    changes: Seq::from(&changes[..]),
                    records: Bytes::from(&genesis.records[..]),
                    files: Seq::from(&files[..]),
                    octets: Bytes::from(&genesis.octets[..]),
                    actor: Some(actor.octets()),
                    unknown_: Unknown::default(),
                };
                node.turn(|authz| authz.found(&CEREMONY, &request))
                    .map_err(set_error)
            },
        )
    }

    fn set_crl(&mut self, crl: &[u8], until: Time) -> Result<u64, SetError> {
        self.call(
            Call::SetCrl,
            until,
            SetError::NoAnswer,
            &SET_ERRORS,
            |node| {
                let request = set_crl::Request {
                    crl: Bytes::from(crl),
                    unknown_: Unknown::default(),
                };
                node.turn(|authz| authz.set_crl(&CEREMONY, &request))
                    .map_err(set_error)
            },
        )
    }

    fn newest(&mut self, until: Time) -> Result<Newest, ReadError> {
        self.call(
            Call::Newest,
            until,
            ReadError::NoAnswer,
            &READ_ERRORS,
            |node| {
                let newest = node.authz.newest(&CEREMONY).map_err(read_error)?;
                Ok(Newest {
                    root: newest.root.map(<[u8]>::to_vec),
                    current: newest.current,
                    crl_number: newest.crl_number,
                })
            },
        )
    }

    fn items(
        &mut self,
        epoch: u64,
        under: &[u8],
        after: Option<&Path>,
        until: Time,
    ) -> Result<(Vec<u8>, bool), ReadError> {
        self.call(
            Call::Items,
            until,
            ReadError::NoAnswer,
            &READ_ERRORS,
            |node| {
                let after = after.map(Path::octets);
                let items = node.turn(|authz| authz.list(&CEREMONY, epoch, under, after));
                items.map_err(read_error)
            },
        )
    }

    fn record(
        &mut self,
        epoch: u64,
        path: &Path,
        from: u32,
        until: Time,
    ) -> Result<Part, ReadError> {
        self.call(
            Call::Record,
            until,
            ReadError::NoAnswer,
            &READ_ERRORS,
            |node| {
                let part = node.turn(|authz| authz.record(&CEREMONY, epoch, path.octets(), from));
                part.map(part_of).map_err(read_error)
            },
        )
    }

    fn file(&mut self, kind: FileKind, from: u32, until: Time) -> Result<Part, ReadError> {
        self.call(
            Call::File(kind),
            until,
            ReadError::NoAnswer,
            &READ_ERRORS,
            |node| {
                let which = aspis_interfaces::aspis::tree::v1::types::FileKind(kind.0);
                let part = node.turn(|authz| authz.file(&CEREMONY, which, from));
                part.map(part_of).map_err(read_error)
            },
        )
    }
}

fn part_of(answer: aspis_authz::service::Answer) -> Part {
    Part {
        part: answer.part,
        length: answer.length,
    }
}

fn phase(phase: aspis_authz::service::Phase) -> authz::Phase {
    use aspis_authz::service::Phase as P;
    match phase {
        P::Starting => authz::Phase::STARTING,
        P::NoRealm => authz::Phase::NO_REALM,
        P::Serving => authz::Phase::SERVING,
        P::Unsigned => authz::Phase::UNSIGNED,
        P::Restored => authz::Phase::RESTORED,
        P::Unknown => authz::Phase::UNKNOWN,
        P::Damaged => authz::Phase::DAMAGED,
    }
}

impl Drive for Session<'_> {
    fn read_sectors(&mut self, first: u32, to: &mut [u8], until: Time) -> Result<(), DriveError> {
        self.call(Call::Read(first), until, DriveError, &[], |node| {
            node.usb.is_open()?;
            to.copy_from_slice(&node.usb.written[range(first, to.len())]);
            Ok(())
        })
    }

    fn write_sectors(&mut self, first: u32, from: &[u8], until: Time) -> Result<(), DriveError> {
        self.call(Call::Write(first), until, DriveError, &[], |node| {
            node.usb.is_open()?;
            node.usb.written[range(first, from.len())].copy_from_slice(from);
            node.usb.is_fresh = false;
            Ok(())
        })
    }

    fn flush(&mut self, until: Time) -> Result<(), DriveError> {
        self.call(Call::Flush, until, DriveError, &[], |node| {
            node.usb.is_open()?;
            node.usb.durable.clone_from(&node.usb.written);
            Ok(())
        })
    }

    fn open_again(&mut self, until: Time) -> Result<(), DriveError> {
        self.call(Call::OpenAgain, until, DriveError, &[], |node| {
            (node.usb.is_fresh, node.usb.is_new) = (true, false);
            Ok(())
        })
    }
}

/// The limits that a test gives a run.
pub fn limits() -> Limits {
    Limits::USUAL
}
