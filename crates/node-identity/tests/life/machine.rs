// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A modeled node: the state machine under test, over the real key service on
//! its modeled disk, and the way to a modeled realm. It can lose the power, an
//! answer or a call at any of the machine's calls.

use std::{
    cell::{RefCell, RefMut},
    rc::Rc,
};

use aspis_crypto::hash::sha3_256;
use aspis_keys::{
    EmergencyKey, Keys as Service, Purpose, Slot,
    service::{KeyState, ManageError, Phase, Which as KeyWhich},
};
use aspis_node_identity::{
    Address, Node, Outside, Problem, State, Status, Stored,
    node::{Declined, IDLE},
    outside::{
        Ca, Chain, EarlierKey, FarError, Founding, KeyError, Keys, Note, Refusal, Signed,
        StoreError, Way, Which,
    },
};
use aspis_object_id::{ObjectId, Uuid, authority};
use aspis_tree_replica::Time;
use aspis_x509::{Certificate, EnterpriseNumber, RealmDomain};

use super::{
    model::{self, Bound, Crash, World, crashes},
    realm::{DOMAIN, FOUNDED, MADE, Realm, fingerprint},
    scheme::{self, PUBLIC, Remembered},
};

const SECOND: u64 = 1_000_000_000;
/// How long a server waits for a first call's request after it showed its
/// certificates (`FIRST_REQUEST` of aspis-rpc).
const FIRST_REQUEST: u64 = 10 * SECOND;

/// The test keys that a node finds, one after another, and again from the
/// beginning: a real search never finds a key twice, and the registry
/// remembers a node's last six. The realm has the others.
const FOUND: [&str; 20] = [
    "workload",
    "spare",
    "peer",
    "server",
    "partner-rpc-ca",
    "https-ca",
    "bad-node",
    "more-10",
    "more-11",
    "more-12",
    "more-13",
    "more-14",
    "more-15",
    "more-16",
    "more-17",
    "more-18",
    "more-19",
    "more-20",
    "more-21",
    "more-22",
];

/// A call that the machine made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Keys,
    PublicKey,
    MakeNext,
    Certify(Which),
    Request,
    Succession,
    SwitchKey,
    Destroy,
    TakeEmergency,
    Renounce,
    Chain,
    Enroll,
    Renew,
    Load,
    Save,
    Founding,
}

/// Changes what a server shows.
pub type OnChain = Box<dyn FnMut(&mut Chain)>;

/// What becomes of a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    /// The power goes before it.
    CrashBefore,
    /// It goes after it.
    CrashAfter,
    /// It isn't carried out, and says so.
    Refused,
    /// It is carried out, and the answer is lost.
    Lost,
}

pub const FATES: [Fate; 4] = [
    Fate::CrashBefore,
    Fate::CrashAfter,
    Fate::Refused,
    Fate::Lost,
];

/// How a call to another node ends, if the test wants something else.
type Far = Box<dyn FnMut(&mut Realm, Way, &mut Vec<u8>) -> Option<FarError>>;

/// Real connections to the realm, in the place of the modeled way
/// (`crates/rpc/tests/joined.rs`).
pub trait Wire {
    fn chain(&mut self) -> Result<Chain, FarError>;
    fn enroll(&mut self, request: &[u8]) -> Result<Vec<u8>, FarError>;
    fn renew(&mut self, request: &[u8]) -> Result<Vec<u8>, FarError>;
    fn hang_up(&mut self);
    /// Lets the time go on to this count, or until something comes for the
    /// machine. It says when that is, and whether something came.
    fn wait(&mut self, until: u64) -> (u64, bool);
}

/// What a node keeps when it is off.
#[derive(Clone)]
pub struct Off {
    pub disk: model::Disk,
    pub record: Option<Vec<u8>>,
    pub now: u64,
    pub realm: Realm,
    /// How many keys it has found.
    pub found: usize,
    pub founding: Option<Founding>,
}

pub struct Inner {
    pub world: World,
    pub keys: Service<World, Remembered>,
    pub record: Option<Vec<u8>>,
    pub realm: Realm,
    /// How many keys it has found.
    pub found: usize,
    pub founding: Option<Founding>,
    pub has_date: bool,
    /// The realm can't be reached.
    pub is_away: bool,
    pub wire: Option<Box<dyn Wire>>,
    /// Changes the server's chain.
    pub chain: Option<OnChain>,
    /// Changes an answer, or loses it.
    pub far: Option<Far>,
    /// Whoever answers isn't the realm's CA. They say that the key was used
    /// before, and keep each request.
    pub false_ca: Option<Vec<Vec<u8>>>,
    /// A far call that was begun, and what it brings.
    begun: Option<(Op, Result<Vec<u8>, FarError>)>,
    given: Option<Chain>,
    /// Whether a far call has something for the machine.
    ready: bool,
    /// Until when a server waits for the request.
    connected: Option<u64>,
    /// How long each call to the key service takes.
    pub key_time: u64,
    /// Whether the machine was shown a chain of the right realm in this run.
    pub saw_realm: bool,

    pub ops: usize,
    pub trace: Vec<Op>,
    pub fate: Option<(usize, Fate)>,
    pub notes: Vec<Note>,
    pub changes: usize,
    pub saves: usize,
}

/// What the machine sees.
#[derive(Clone)]
pub struct Around(pub Rc<RefCell<Inner>>);

impl Inner {
    /// How the call that is about to be made ends, unless it is as it should.
    fn enter(&mut self, op: Op) -> Option<Fate> {
        self.ops += 1;
        assert!(self.ops < 2_000_000, "the machine never stops asking");
        self.trace.push(op);
        let fate = match self.fate {
            Some((at, fate)) if at == self.ops => Some(fate),
            _ => None,
        };
        if fate == Some(Fate::CrashBefore) {
            std::panic::resume_unwind(Box::new(Crash));
        }
        fate
    }

    pub fn date(&self) -> i64 {
        FOUNDED + (self.world.see().now / SECOND) as i64
    }

    pub fn slot(&self) -> Option<Slot> {
        self.world.see().disk.slot()
    }

    /// The searching thread does what it was asked. It finds the next key that
    /// the node doesn't have, and that was no identity of its own: a real
    /// search never finds a key twice.
    fn search(&mut self) {
        let has: Vec<Vec<u8>> = {
            let sim = self.world.see();
            let rows = sim.disk.keys();
            let slot = sim.disk.slot();
            rows.iter()
                .map(|(_, row)| row.public_key().to_vec())
                .chain(slot.map(|slot| slot.public_key().to_vec()))
                .collect()
        };
        let next = loop {
            let name = match self.founding {
                // The founding node's first two keys are the ceremony's.
                Some(_) if self.found < 2 => ["genesis", "node"][self.found],
                _ => FOUND[self.found % FOUND.len()],
            };
            self.found += 1;
            let place = scheme::place(&crate::common::key(name).public().to_bytes()).unwrap();
            let public = &PUBLIC[place];
            let own = authority::node(public.as_slice().try_into().unwrap());
            let was_node = self.world.see().disk.counters.contains_key(&own);
            if !has.contains(public) && !was_node {
                break place;
            }
        };
        let world = self.keys.world().clone();
        world.sim().stock = vec![scheme::found(next)];
        if !world.search() {
            self.found -= 1;
        }
        world.sim().stock.clear();
    }
}

impl Around {
    pub fn at(&self) -> RefMut<'_, Inner> {
        self.0.borrow_mut()
    }

    /// Does something with the wire, if there is one. The realm is at its
    /// other end, so the rest isn't borrowed meanwhile.
    fn wired<R>(&self, f: impl FnOnce(&mut dyn Wire) -> R) -> Option<R> {
        let mut wire = self.at().wire.take()?;
        let result = f(&mut *wire);
        self.at().wire = Some(wire);
        Some(result)
    }

    /// One call to the key service.
    fn call<T>(
        &mut self,
        op: Op,
        f: impl FnOnce(&mut Service<World, Remembered>) -> Result<T, ManageError>,
    ) -> Result<T, KeyError> {
        let mut inner = self.at();
        let fate = inner.enter(op);
        if fate == Some(Fate::Refused) {
            return Err(KeyError::NotNow);
        }
        let takes = inner.key_time;
        inner.world.sim().now += takes;
        let done = f(&mut inner.keys);
        match fate {
            Some(Fate::CrashAfter) => std::panic::resume_unwind(Box::new(Crash)),
            Some(_) => return Err(KeyError::NotNow),
            None => {}
        }
        done.map_err(|e| match e {
            ManageError::NoSuchKey => KeyError::NoSuchKey,
            ManageError::Damaged => KeyError::Damaged,
            ManageError::OtherRealm => KeyError::OtherRealm,
            ManageError::OtherNode => KeyError::OtherNode,
            ManageError::HasRealmKey => KeyError::HasRealmKey,
            ManageError::UnreadableKey => KeyError::UnreadableKey,
            ManageError::BadKey => KeyError::Bad,
            _ => KeyError::NotNow,
        })
    }

    /// One call to another node: the first gets nothing but `Pending`.
    fn far(&mut self, op: Op, way: Way, request: &[u8]) -> Result<Vec<u8>, FarError> {
        let mut inner = self.at();
        if let Some((begun, _)) = &inner.begun {
            assert_eq!(*begun, op, "one call at a time");
            let (_, answer) = inner.begun.take().unwrap();
            return answer;
        }
        let fate = inner.enter(op);
        let now = inner.date();
        let answer = if inner.is_away || fate == Some(Fate::Refused) {
            Err(FarError::NoAnswer)
        } else if let Some(kept) = &mut inner.false_ca {
            kept.push(request.to_vec());
            Err(FarError::Ca(Refusal::UsedKey))
        } else {
            let answer = inner.realm.ask(way, request, now);
            let mut far = inner.far.take();
            let answer = answer.and_then(|mut octets| match &mut far {
                Some(far) => far(&mut inner.realm, way, &mut octets).map_or(Ok(octets), Err),
                None => Ok(octets),
            });
            inner.far = far;
            answer
        };
        match fate {
            Some(Fate::CrashAfter) => std::panic::resume_unwind(Box::new(Crash)),
            Some(Fate::Lost) => inner.begun = Some((op, Err(FarError::NoAnswer))),
            _ => inner.begun = Some((op, answer)),
        }
        inner.ready = true;
        Err(FarError::Pending)
    }
}

fn which(which: Which) -> KeyWhich {
    match which {
        Which::Operational => KeyWhich::Operational,
        Which::Next => KeyWhich::Next,
    }
}

impl Outside for Around {
    fn keys(&mut self) -> Result<Keys, KeyError> {
        self.call(Op::Keys, |keys| {
            let status = keys.status();
            let of = |state| {
                let rows = keys.list().into_iter();
                rows.filter(move |row| row.state == state)
                    .filter_map(|row| row.about)
                    .filter(|about| about.purpose == Purpose::Operational)
                    .map(|about| about.key)
            };
            Ok(Keys {
                stopped: matches!(status.phase, Phase::Stopping | Phase::Failed),
                node: status.node,
                realm: status.realm,
                boots: status.boots,
                counted: status.counted,
                emergency: status.emergency,
                operational: of(KeyState::Live).next(),
                next: of(KeyState::Next).next(),
                former: of(KeyState::Former).collect(),
            })
        })
    }

    fn public_key(&mut self, key: Option<&ObjectId>) -> Result<Vec<u8>, KeyError> {
        self.call(Op::PublicKey, |keys| {
            keys.public_key_of(key).map(<[u8]>::to_vec)
        })
    }

    fn make_next(&mut self) -> Result<ObjectId, KeyError> {
        self.call(Op::MakeNext, |keys| keys.make_next())
    }

    fn certify(&mut self, realm: &RealmDomain, at: i64, w: Which) -> Result<Vec<u8>, KeyError> {
        let inner = self.at();
        let bound = inner.slot().is_some_and(|slot| slot.realm.is_some());
        assert!(
            bound || inner.saw_realm || inner.founding.is_some(),
            "the identity is tied before anybody showed that they are the realm"
        );
        drop(inner);
        self.call(Op::Certify(w), |keys| {
            keys.certify_node(realm.as_str(), at, None, which(w))
        })
    }

    fn request(&mut self, w: Which, ca: &Uuid) -> Result<Signed, KeyError> {
        self.call(Op::Request, |keys| {
            keys.request(which(w), ca).map(|asked| Signed {
                request: asked.request,
                asking: asked.asking.to_vec(),
            })
        })
    }

    fn succession(&mut self) -> Result<EarlierKey, KeyError> {
        self.call(Op::Succession, |keys| {
            keys.succession().map(|said| EarlierKey {
                statement: said.statement,
                public_key: said.public_key,
                signature: said.signature,
            })
        })
    }

    fn switch_key(&mut self, key: &ObjectId) -> Result<(), KeyError> {
        self.call(Op::SwitchKey, |keys| keys.switch_key(key))
    }

    fn destroy(&mut self, key: &ObjectId) -> Result<(), KeyError> {
        self.call(Op::Destroy, |keys| keys.destroy(key))
    }

    fn take_emergency(&mut self, realm: &RealmDomain, key: &[u8]) -> Result<(), KeyError> {
        self.call(Op::TakeEmergency, |keys| {
            keys.take_emergency(realm.as_str(), key)
        })
    }

    fn renounce(&mut self, node: &Uuid) -> Result<(), KeyError> {
        self.call(Op::Renounce, |keys| keys.renounce(node))
    }

    fn chain(&mut self, ca: &Ca<'_>) -> Result<Chain, FarError> {
        if let Some(shown) = self.wired(|wire| wire.chain()) {
            self.at().saw_realm |= shown.is_ok();
            return shown;
        }
        let mut inner = self.at();
        assert!(!ca.is_here, "nobody connects to this node");
        if let Some((begun, _)) = &inner.begun {
            assert_eq!(*begun, Op::Chain, "one call at a time");
            let (_, answer) = inner.begun.take().unwrap();
            answer?;
            return Ok(inner.given.take().unwrap());
        }
        let fate = inner.enter(Op::Chain);
        assert!(!ca.addresses.is_empty() || inner.is_away, "no address");
        if fate == Some(Fate::CrashAfter) {
            std::panic::resume_unwind(Box::new(Crash));
        }
        let now = inner.date();
        let mut chain = inner.realm.chain(now);
        let mut answer = Ok(Vec::new());
        if inner.is_away || fate.is_some() {
            answer = Err(FarError::NoAnswer);
        } else if let Some(change) = &mut inner.chain {
            change(&mut chain);
            // Another member's certificate is one of the realm too.
            inner.saw_realm |= inner.false_ca.is_some();
        } else {
            inner.saw_realm = true;
        }
        let shown = inner.world.see().now;
        inner.connected = Some(shown + FIRST_REQUEST);
        inner.given = Some(chain);
        inner.begun = Some((Op::Chain, answer));
        inner.ready = true;
        Err(FarError::Pending)
    }

    fn enroll(&mut self, ca: &Ca<'_>, request: &[u8]) -> Result<Vec<u8>, FarError> {
        if let Some(answer) = self.wired(|wire| wire.enroll(request)) {
            return answer;
        }
        if !ca.is_here {
            let mut inner = self.at();
            let until = inner.connected.expect("there is no connection");
            if inner.begun.is_none() && inner.world.see().now > until {
                inner.enter(Op::Enroll);
                return Err(FarError::NoAnswer);
            }
        }
        self.far(Op::Enroll, Way::Enroll, request)
    }

    fn renew(&mut self, _: &Ca<'_>, request: &[u8]) -> Result<Vec<u8>, FarError> {
        if let Some(answer) = self.wired(|wire| wire.renew(request)) {
            return answer;
        }
        // The connection shows the certificate that the machine gives out.
        {
            let mut inner = self.at();
            let now = inner.date();
            let node = inner.keys.status().node.unwrap();
            let is_founding = inner.founding.is_some();
            let shown = inner.shown();
            let takes = shown.is_some_and(|shown| inner.realm.takes(node, &shown, now));
            if inner.begun.is_none() && !is_founding && !takes && !inner.is_away {
                inner.enter(Op::Renew);
                return Err(FarError::Certificate);
            }
        }
        self.far(Op::Renew, Way::Renew, request)
    }

    fn hang_up(&mut self) {
        self.wired(|wire| wire.hang_up());
        let mut inner = self.at();
        inner.begun = None;
        inner.given = None;
        inner.connected = None;
    }

    fn load(&mut self) -> Result<Option<Vec<u8>>, StoreError> {
        let mut inner = self.at();
        match inner.enter(Op::Load) {
            None => Ok(inner.record.clone()),
            Some(Fate::CrashAfter) => std::panic::resume_unwind(Box::new(Crash)),
            Some(_) => Err(StoreError),
        }
    }

    fn save(&mut self, record: &[u8]) -> Result<(), StoreError> {
        let mut inner = self.at();
        let fate = inner.enter(Op::Save);
        if fate == Some(Fate::Refused) {
            return Err(StoreError);
        }
        assert!(record.len() <= 64 << 10, "{} octets", record.len());
        inner.record = Some(record.to_vec());
        inner.saves += 1;
        match fate {
            None => Ok(()),
            Some(Fate::CrashAfter) => std::panic::resume_unwind(Box::new(Crash)),
            Some(_) => Err(StoreError),
        }
    }

    fn founding(&mut self) -> Result<Option<Founding>, StoreError> {
        let mut inner = self.at();
        match inner.enter(Op::Founding) {
            None => Ok(inner.founding.clone()),
            Some(Fate::CrashAfter) => std::panic::resume_unwind(Box::new(Crash)),
            Some(_) => Err(StoreError),
        }
    }

    fn addresses(&mut self) -> Vec<Address> {
        // The last one is no address that a node can have.
        vec![address(7), address(0)]
    }

    fn date(&mut self) -> Option<i64> {
        let inner = self.at();
        inner.has_date.then(|| inner.date())
    }

    fn changed(&mut self) {
        self.at().changes += 1;
    }

    fn note(&mut self, note: Note) {
        self.at().notes.push(note);
    }
}

impl Inner {
    /// The certificate that the network server would show: that of the key
    /// that signs, by the stored record.
    fn shown(&self) -> Option<Vec<u8>> {
        let stored = Stored::decode(self.record.as_ref()?).unwrap();
        let signs = self.keys.bind(Purpose::Operational).ok()?;
        let kept = [stored.current, stored.next].into_iter().flatten();
        let mut kept = kept.filter(|kept| kept.key == signs);
        kept.next().map(|kept| kept.certificate)
    }
}

/// An address that ends in `n`. With 0 it is none.
pub fn address(n: u16) -> Address {
    let ip = match n {
        0 => [0; 8],
        n => [0xfd00, 0, 0, 0, 0, 0, 0, n],
    };
    Address {
        ip: ip.into(),
        port: 853,
    }
}

pub fn domain() -> RealmDomain {
    RealmDomain::parse(DOMAIN).unwrap()
}

/// The node, running.
pub struct Machine {
    pub around: Around,
    pub node: Node<Around>,
    /// How often it has crashed.
    pub crashes: usize,
}

impl Machine {
    /// A new node with an empty disk, beside a realm. Its key service has
    /// made an identity.
    pub fn new(seed: u64) -> Self {
        Self::start_from(
            Off {
                disk: model::Disk::default(),
                record: None,
                now: SECOND,
                realm: Realm::new(),
                found: 0,
                founding: None,
            },
            seed,
        )
    }

    /// The founding node, right after the ceremony.
    pub fn founding(seed: u64) -> Self {
        let made = &*MADE;
        let founding = Founding {
            realm: made.ids.realm,
            domain: domain(),
            root_certificate: made.root.as_der().to_vec(),
            certificate: made.node.as_der().to_vec(),
            key_number: 1,
        };
        let off = Machine::new(seed).off();
        let off = Off {
            disk: model::Disk::default(),
            found: 0,
            realm: Realm::of_the_ceremony(),
            founding: Some(founding),
            ..off
        };
        Self::start_from(off, seed)
    }

    /// A node as it was, when the power comes back.
    pub fn start_from(off: Off, seed: u64) -> Self {
        let world = World::new(seed);
        {
            let mut sim = world.sim();
            sim.disk = off.disk;
            sim.now = off.now;
        }
        let keys = world.start_with(true);
        let around = Around(Rc::new(RefCell::new(Inner {
            world,
            keys,
            record: off.record,
            realm: off.realm,
            found: off.found,
            founding: off.founding,
            has_date: true,
            is_away: false,
            wire: None,
            chain: None,
            far: None,
            false_ca: None,
            begun: None,
            given: None,
            ready: false,
            connected: None,
            key_time: 0,
            saw_realm: false,
            ops: 0,
            trace: Vec::new(),
            fate: None,
            notes: Vec::new(),
            changes: 0,
            saves: 0,
        })));
        let node = Node::new(around.clone(), Some(EnterpriseNumber::example()));
        let mut machine = Self {
            around,
            node,
            crashes: 0,
        };
        machine.key_service();
        machine
    }

    /// What it keeps when it is off.
    pub fn off(&self) -> Off {
        let inner = self.at();
        let sim = inner.world.see();
        Off {
            disk: sim.disk.clone(),
            record: inner.record.clone(),
            now: sim.now,
            realm: inner.realm.clone(),
            found: inner.found,
            founding: inner.founding.clone(),
        }
    }

    pub fn at(&self) -> RefMut<'_, Inner> {
        self.around.at()
    }

    /// The power goes, and comes back after so many seconds.
    pub fn restart(&mut self, seconds: u64) {
        {
            let mut inner = self.at();
            let world = inner.world.clone();
            world.reboot();
            world.sim().now += seconds * SECOND;
            inner.keys = world.start_with(true);
            inner.begun = None;
            inner.given = None;
            inner.ready = false;
            inner.connected = None;
            inner.saw_realm = false;
            inner.fate = None;
        }
        self.node = Node::new(self.around.clone(), Some(EnterpriseNumber::example()));
        self.key_service();
    }

    /// The key service does what it has to do. It serves then, or has
    /// stopped.
    fn key_service(&mut self) {
        for turn in 0.. {
            let mut inner = self.at();
            let again = inner.keys.work();
            inner.search();
            let status = inner.keys.status();
            assert!(
                turn < 400,
                "it never serves: {status:?}, {:?}",
                inner.keys.list()
            );
            let is_ready = status.spare && inner.keys.bind(Purpose::Operational).is_ok();
            if matches!(status.phase, Phase::Stopping | Phase::Failed)
                || (status.phase == Phase::Serving && is_ready)
            {
                return;
            }
            if turn > 20 {
                // It waits for something.
                let mut sim = inner.world.sim();
                sim.now = sim.now.max(again.0);
            }
        }
    }

    /// One turn of the machine. The clock goes on to when it wants to run
    /// again, or until another node's answer is there.
    pub fn turn(&mut self) {
        self.key_service();
        let now = self.now();
        let node = &mut self.node;
        match crashes(|| node.work(Time(now))) {
            Err(Crash) => {
                self.crashes += 1;
                self.restart(5);
            }
            Ok(again) => {
                let ready = std::mem::take(&mut self.at().ready);
                assert!(again.0 <= now + IDLE, "it sleeps for ever");
                let mut wait = again.0.saturating_sub(now);
                // Days in which nothing is to be done go by in larger steps,
                // as if it had been woken late.
                if wait == IDLE && self.node.status().state == State::Member {
                    wait = 600 * SECOND;
                }
                let wired = self.around.wired(|wire| wire.wait(now + wait));
                if let Some((then, came)) = wired {
                    self.at().world.sim().now = then;
                    if came {
                        self.node.woken();
                    }
                    return self.judge();
                }
                if ready {
                    self.at().world.sim().now += SECOND / 20;
                    self.node.woken();
                } else {
                    self.at().world.sim().now += wait;
                }
            }
        }
        self.judge();
    }

    pub fn now(&self) -> u64 {
        self.at().world.see().now
    }

    pub fn date(&self) -> i64 {
        self.at().date()
    }

    /// What holds at every time.
    fn judge(&mut self) {
        let inner = self.at();
        let live = inner.world.see().disk.live();
        let operational = live
            .iter()
            .filter(|(_, row)| row.about().purpose == Purpose::Operational)
            .count();
        assert!(operational <= 1, "two keys sign");
        assert!(
            scheme::most_open() <= 5,
            "{} keys are open",
            scheme::most_open()
        );
        if let Some(record) = &inner.record {
            // A test may have damaged it.
            if let Some(stored) = Stored::decode(record) {
                assert_eq!(stored.encode().as_ref(), Some(record));
            } else {
                assert_eq!(inner.saves, 0, "a bad record was stored");
            }
        }
        if inner.keys.phase() != Phase::Serving {
            return;
        }
        let signs = inner.keys.bind(Purpose::Operational).ok();
        drop(inner);
        let now = self.date();
        let Ok(shown) = self.node.credentials() else {
            return;
        };
        let certificate = Certificate::decode(shown.certificate).unwrap();
        // While a change of keys isn't settled the machine may not know yet
        // which key signs. It is told, and asks.
        let (key, hash) = (*shown.key, sha3_256(certificate.public_key_octets()));
        let is_first = shown.ca_certificate.is_none();
        assert_eq!(shown.root_certificate, MADE.root.as_der());
        if signs == Some(key) {
            let inner = self.around.at();
            let public = inner.keys.public_key_of(Some(&key)).unwrap();
            assert_eq!(sha3_256(public), hash, "a certificate for another key");
            let ends = certificate.validity().not_after().seconds();
            assert!(is_first || !inner.has_date || ends >= now, "it has ended");
        }
    }

    /// Runs it until `done`, or fails.
    pub fn until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let mut bound = Bound::new(20_000, 60);
        for turn in 0.. {
            if done(self) {
                return;
            }
            bound.step();
            self.turn();
            assert!(turn < 19_000, "never: {what}, but {:?}", self.node.status());
        }
    }

    pub fn status(&mut self) -> Status {
        self.node.status()
    }

    pub fn state(&mut self) -> State {
        self.node.status().state
    }

    pub fn problem(&mut self) -> Option<Problem> {
        self.node.status().problem
    }

    /// The node's UUID, as its screen shows it.
    pub fn uuid(&mut self) -> Uuid {
        self.until("a UUID", |m| m.status().node.is_some());
        self.status().node.unwrap()
    }

    /// An administrator approves the node.
    pub fn approve(&mut self) {
        let node = self.uuid();
        self.at().realm.word.insert(node, Ok(()));
    }

    /// The person types what the founding node shows, until it is taken.
    pub fn join(&mut self) {
        self.join_with(1);
    }

    /// The same with this number of the tree's key.
    pub fn join_with(&mut self, number: u32) {
        self.uuid();
        let mut bound = Bound::new(100, 10);
        loop {
            bound.step();
            let node = &mut self.node;
            let order = || node.join(domain(), fingerprint(), number, &[address(1)]);
            match crashes(order) {
                Ok(Ok(())) => return,
                Ok(Err(Declined::NotNow)) => {}
                Ok(Err(e)) => panic!("{e:?}"),
                Err(Crash) => {
                    self.crashes += 1;
                    self.restart(5);
                }
            }
            self.turn();
            self.uuid();
        }
    }

    /// Joins and is a member.
    pub fn member(seed: u64) -> Self {
        let mut machine = Self::new(seed);
        machine.approve();
        machine.join();
        machine.until("a member", |m| m.state() == State::Member);
        machine
    }

    /// Half a minute goes by, in which the CA gives a node no second
    /// certificate.
    pub fn half_a_minute(&mut self) {
        let end = self.now() + 31 * SECOND;
        self.until("half a minute", |m| m.now() > end);
    }

    /// How many certificates the realm gave this node.
    pub fn certificates(&mut self) -> usize {
        let node = self.uuid();
        self.at().realm.nodes.get(&node).map_or(0, |k| k.count)
    }

    /// All is as it should be: a member with one certificate that the realm
    /// takes, one key, and nothing left over.
    pub fn is_settled(&mut self) -> bool {
        if self.state() != State::Member || self.problem().is_some() {
            return false;
        }
        let inner = self.at();
        let Some(stored) = &inner.record else {
            return false;
        };
        let stored = Stored::decode(stored).unwrap();
        let slot = inner.slot().unwrap();
        let keys = inner.world.see().disk.keys();
        let Some(current) = &stored.current else {
            return false;
        };
        let node = stored.node;
        let has = |row: &aspis_keys::Row| row.about().key == current.key;
        stored.next.is_none()
            && slot.next.is_none()
            && slot.realm == Some(domain())
            && slot.authority() == node
            && matches!(&keys[..], [(_, row)] if has(row))
            && (stored.founding || inner.realm.takes(node, &current.certificate, inner.date()))
    }
}

/// An emergency public key: the `n`th of the draft's test vectors.
pub fn emergency(n: usize) -> Vec<u8> {
    let text = include_str!("../../../crypto/tests/data/xwing-11.json");
    let keys = text.split("\"pk\": \"").skip(1);
    let key = keys.map(|rest| rest.split('"').next().unwrap()).nth(n);
    let key = crate::common::hex(key.unwrap());
    assert!(EmergencyKey::new(&key).is_some());
    key
}

/// The refusals that a node hears.
pub const REFUSALS: [Refusal; 7] = [
    Refusal::Refused,
    Refusal::NotApproved,
    Refusal::ApprovalEnded,
    Refusal::Removed,
    Refusal::Suspended,
    Refusal::NotNow,
    Refusal::UsedKey,
];
