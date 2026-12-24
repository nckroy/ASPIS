// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Nodes in a model network, for the tests of `aspis_rpc::peers`.
//!
//! Each [`Host`] has a whole engine. Around it are a tree, a clock and a
//! key, asked through the crate's own [`ask::answer`], whose answers the test
//! may delay, repeat, change or lose. **Time is a number** that jumps to
//! whatever is next, and a run has at most [`STEPS`] steps.
//!
//! The fuzz workspace includes this file too.

// Each test binary uses a part of it.
#![allow(dead_code)]

pub mod raw;
pub mod stand_in;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use aspis_crypto::composite::{
    CompositeSigningKey, CompositeVerifyingKey, PREHASH_LEN, PRIVATE_KEY_LEN, RANDOMNESS_LEN,
};
use aspis_crypto::hash::sha3_256;
use aspis_net::locator::{Location, Locator};
use aspis_object_id::ObjectId;
use aspis_quic::quinn_proto::{ClientConfig, ServerConfig, TransportConfig};
use aspis_rpc::peers::limits::{COMING, CONNECTIONS, DIALED, PEERS, PER_PEER, PORT, SECOND};
use aspis_rpc::peers::tls::Shared;
use aspis_rpc::peers::{
    Answer, Clock, Credentials, Event, Identity, LinkId, Peers, Question, Quic, Stage, Tls, Tree,
    Turn, View, ask,
};
use aspis_time::{Date, Now};
use aspis_x509::ext::GeneralName;
use aspis_x509::issue::NodeSpec;
use aspis_x509::path::{Listing, Lookup, TreeStatus, TreeStatuses};
use aspis_x509::{
    CaCertificate, Certificate, RealmDomain, Serial, TrustAnchor, UnixTime, Validity,
};
use raw::Raw;
use stand_in::StandIn;
use zeroize::Zeroizing;

type Seed = Zeroizing<[u8; 32]>;

/// The most steps of a run.
pub const STEPS: usize = 20_000;
pub const MS: u64 = SECOND / 1000;
/// The date when the count is 0: an hour after the certificates were made.
pub const DATE: i64 = MIDNIGHT + 3600;
/// When the golden certificates were made.
const MIDNIGHT: i64 = 1_798_761_600;
/// For how long the tree's answers stand, unless a test says otherwise.
pub const STANDS: u64 = 600 * SECOND;

/// Real handshakes take turns, because aspis-quic keeps the seed of the one
/// that runs in a static.
pub fn lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A small seeded generator (xorshift64*).
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        // Neighboring seeds shall begin far apart, and never at 0.
        Self(seed.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    /// Below `n`, which isn't 0.
    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 8) % n
    }
    pub fn percent(&mut self, p: u64) -> bool {
        self.below(100) < p
    }
    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes()[..chunk.len()]);
        }
    }
}

// ---- Who is there ---------------------------------------------------------------

/// The octets of one of `crates/x509`'s golden certificates.
pub fn golden(name: &str) -> &'static [u8] {
    macro_rules! files {
        ($($name:literal)*) => {
            match name {
                $($name => include_bytes!(concat!("../../../x509/tests/data/", $name)),)*
                _ => panic!("{name} isn't here"),
            }
        };
    }
    files! {
        "root.cer" "partner-root.cer" "rpc-ca.cer" "https-ca.cer" "cross.cer" "node.cer"
        "workload.cer" "server.cer" "tree.cer" "genesis.cer" "peer.cer" "bad-node.cer"
    }
}

/// A test key of `crates/x509`'s.
pub fn key(name: &str) -> CompositeSigningKey {
    let file = include_str!("../../../x509/tests/data/keys.json");
    let entry = format!("{{\"name\": \"{name}\",");
    let at = file.find(&entry).expect("a key of this name");
    let field = |field: &str| -> Vec<u8> {
        let start = format!("\"{field}\": \"");
        let from = at + file[at..].find(&start).unwrap() + start.len();
        let hex = &file[from..from + file[from..].find('"').unwrap()];
        let octet = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        (0..hex.len()).step_by(2).map(octet).collect()
    };
    let public = CompositeVerifyingKey::from_bytes(&field("public")).unwrap();
    let private: [u8; PRIVATE_KEY_LEN] = field("private").try_into().unwrap();
    CompositeSigningKey::from_bytes(&private, &public).unwrap()
}

pub fn realm() -> RealmDomain {
    RealmDomain::parse("realm.test").unwrap()
}

pub fn root() -> TrustAnchor {
    let root = Certificate::decode(golden("root.cer")).unwrap();
    TrustAnchor::from_root(&root, &realm()).unwrap()
}

/// A node of the realm, and its key.
pub struct Who {
    pub id: ObjectId,
    pub credentials: Credentials,
    pub key: CompositeSigningKey,
    /// The certificates that it shows to others, if they aren't its own.
    pub shows: Option<Vec<Vec<u8>>>,
}

impl Who {
    pub fn chain(&self) -> &[Vec<u8>] {
        self.shows.as_ref().unwrap_or(&self.credentials.chain)
    }

    /// Shows other certificates than its own, and signs with this key. It is
    /// kept for good, as the tests' other nodes are.
    pub fn liar(who: &Who, shows: &[&str], signs: &str) -> &'static Who {
        let shows = shows.iter().map(|f| golden(f).to_vec()).collect();
        Who {
            shows: Some(shows),
            ..Who::with(who.credentials.chain.clone(), key(signs))
        }
        .kept()
    }

    /// A node of the realm with these certificates.
    pub fn with(chain: Vec<Vec<u8>>, key: CompositeSigningKey) -> Who {
        Who {
            id: id_in(&chain[0]),
            credentials: Credentials {
                realm: realm(),
                root: root(),
                chain,
                first_calls: Some(golden("root.cer").to_vec()),
            },
            key,
            shows: None,
        }
    }

    pub fn kept(self) -> &'static Who {
        Box::leak(Box::new(self))
    }
}

/// The object ID in a node's certificate.
pub fn id_in(leaf: &[u8]) -> ObjectId {
    let leaf = Certificate::decode(leaf).unwrap();
    let names = leaf.extensions().subject_alt_name.as_ref().unwrap();
    let [GeneralName::Uri(uri)] = names.value().as_slice() else {
        panic!("no principal");
    };
    *aspis_x509::Identity::parse(uri).unwrap().id()
}

fn who(name: &str) -> Who {
    let leaf = golden(&format!("{name}.cer")).to_vec();
    Who::with(vec![leaf, golden("rpc-ca.cer").to_vec()], key(name))
}

/// The node that the tests look at.
pub static NODE: LazyLock<Who> = LazyLock::new(|| who("node"));
/// A peer that means well.
pub static PEER: LazyLock<Who> = LazyLock::new(|| who("peer"));
/// One that doesn't.
pub static BAD: LazyLock<Who> = LazyLock::new(|| who("bad-node"));

/// The certificate that `who` gets when its realm's CA renews it, `minutes`
/// after the golden one, with this first octet of the serial number. The key
/// stays. Each is signed once in a process.
pub fn renewed(who: &'static Who, minutes: i64, serial: u8) -> &'static Who {
    type Made = Mutex<BTreeMap<(ObjectId, i64, u8), &'static Who>>;
    static MADE: Made = Mutex::new(BTreeMap::new());
    let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
    made.entry((who.id, minutes, serial)).or_insert_with(|| {
        let ca = Certificate::decode(golden("rpc-ca.cer")).unwrap();
        let first = UnixTime::new(MIDNIGHT + 60 * minutes).unwrap();
        let last = UnixTime::new(MIDNIGHT + 60 * minutes + 7 * 86_400 - 1).unwrap();
        let spec = NodeSpec {
            ca: &CaCertificate::from_certificate(&ca, &root()).unwrap(),
            node: who.id.authority(),
            key: who.key.verifying_key(),
            validity: Validity::new(first, last).unwrap(),
        };
        let mut random = [7; 16];
        random[0] = serial;
        let unsigned = spec.unsigned(Serial::from_random(&random).unwrap());
        let unsigned = unsigned.unwrap();
        let by = key("rpc-ca");
        let signature = by.sign_prehashed(&unsigned.prehash(), b"", &[7; RANDOMNESS_LEN]);
        let leaf = unsigned.finish(&signature.unwrap()).unwrap();
        let name = [("node", &*NODE), ("peer", &*PEER), ("bad-node", &*BAD)];
        let (name, _) = name.into_iter().find(|(_, w)| w.id == who.id).unwrap();
        let chain = vec![leaf.as_der().to_vec(), golden("rpc-ca.cer").to_vec()];
        Who::with(chain, key(name)).kept()
    })
}

/// A TLS, with the signatures that go with it.
pub trait Sort: Tls + Copy {
    /// The TLS that shows this node's certificates.
    fn of(who: &'static Who) -> Self;
    fn sign(who: &Who, digest: &[u8; PREHASH_LEN]) -> Vec<u8>;
}

/// The product's TLS, which may show others' certificates.
#[derive(Clone, Copy)]
pub struct Real(&'static Who);

impl Tls for Real {
    type Identity = <Quic as Tls>::Identity;
    fn identity(&self, chain: &[Vec<u8>], root: Option<&[u8]>) -> Option<(Self::Identity, bool)> {
        Quic.identity(self.0.shows.as_ref().map_or(chain, |c| c), root)
    }
    fn stranger(&self) -> Self::Identity {
        Quic.stranger()
    }
    fn client(&self, of: &Self::Identity, seed: Seed, shared: &Shared) -> ClientConfig {
        Quic.client(of, seed, shared)
    }
    fn listen(&self, of: &Self::Identity, shared: &Shared) -> ServerConfig {
        Quic.listen(of, shared)
    }
    fn accept(&self, of: &Self::Identity, seed: Seed, shared: &Shared) -> ServerConfig {
        Quic.accept(of, seed, shared)
    }
}

impl Sort for Real {
    fn of(who: &'static Who) -> Self {
        Real(who)
    }
    fn sign(who: &Who, digest: &[u8; PREHASH_LEN]) -> Vec<u8> {
        let mut random = [0; RANDOMNESS_LEN];
        for (i, part) in random.chunks_mut(32).enumerate() {
            let seed = [digest.as_slice(), &i.to_be_bytes()].concat();
            part.copy_from_slice(&sha3_256(&seed)[..part.len()]);
        }
        let signature = who.key.sign_prehashed(digest, b"", &random).unwrap();
        signature.to_bytes().to_vec()
    }
}

impl Sort for StandIn {
    fn of(_: &'static Who) -> Self {
        StandIn
    }
    fn sign(who: &Who, digest: &[u8; PREHASH_LEN]) -> Vec<u8> {
        stand_in::signature(&who.chain()[0], digest)
    }
}

// ---- What answers ----------------------------------------------------------------

/// A tree that lists everything except what a test names.
#[derive(Clone, Debug)]
pub struct Directory {
    /// The hashes of the certificates, and the nodes, that are revoked.
    pub revoked: BTreeSet<Vec<u8>>,
    /// The ones that aren't listed.
    pub unlisted: BTreeSet<Vec<u8>>,
    /// For how long an answer stands. None: the tree can't say.
    pub stands: Option<u64>,
    /// Every question: the CA's hash, the leaf's, and the principal.
    pub asked: Vec<([u8; 32], [u8; 32], Option<ObjectId>)>,
}

impl Default for Directory {
    fn default() -> Self {
        Self {
            revoked: BTreeSet::new(),
            unlisted: BTreeSet::new(),
            stands: Some(STANDS),
            asked: Vec::new(),
        }
    }
}

struct Key<'a, S: Sort>(&'a mut Host<S>);

impl<S: Sort> Identity for Key<'_, S> {
    fn credentials(&mut self) -> Option<Credentials> {
        Some(self.0.who.credentials.clone())
    }
    fn sign(&mut self, digest: &[u8; PREHASH_LEN]) -> Option<Vec<u8>> {
        self.0.signs.then(|| S::sign(self.0.who, digest))
    }
}

/// The key alone, of a node without a [`Host`].
struct Only(&'static Who);

impl Identity for Only {
    fn credentials(&mut self) -> Option<Credentials> {
        Some(self.0.credentials.clone())
    }
    fn sign(&mut self, digest: &[u8; PREHASH_LEN]) -> Option<Vec<u8>> {
        Some(StandIn::sign(self.0, digest))
    }
}

/// What a node whose tree lists everybody answers its engine.
pub fn answer(who: &'static Who, now: u64, ask: &ask::Ask) -> Answer {
    let mut tree = Directory::default();
    let clock = &mut Watch(Some(DATE), now);
    ask::answer(ask, &mut Only(who), &mut Trees(&mut tree, now), clock)
}

struct Trees<'a>(&'a mut Directory, u64);

impl Tree for Trees<'_> {
    fn statuses(&mut self, lookup: &Lookup<'_>) -> Option<(TreeStatuses, u64)> {
        let Trees(tree, now) = self;
        let hashes = (*lookup.ca.tbs_hash, *lookup.leaf.tbs_hash);
        tree.asked
            .push((hashes.0, hashes.1, lookup.principal.copied()));
        let status = |listing: &Listing<'_>, principal: Option<&ObjectId>| {
            let hash = listing.tbs_hash.to_vec();
            let id = principal.map(|p| p.as_octets().to_vec());
            let is_in = |set: &BTreeSet<Vec<u8>>| {
                set.contains(&hash) || id.as_ref().is_some_and(|id| set.contains(id))
            };
            if is_in(&tree.revoked) {
                TreeStatus::Revoked
            } else if is_in(&tree.unlisted) {
                TreeStatus::NotListed
            } else {
                TreeStatus::Listed
            }
        };
        let statuses = TreeStatuses {
            ca: status(&lookup.ca, None),
            leaf: status(&lookup.leaf, lookup.principal),
        };
        Some((statuses, *now + tree.stands?))
    }
}

struct Watch(Option<i64>, u64);

impl Clock for Watch {
    fn now(&mut self) -> Option<Now> {
        let seconds = self.0? + i64::try_from(self.1 / SECOND).unwrap();
        let nanos = u32::try_from(self.1 % SECOND).unwrap();
        Some(Now {
            time: Date::new(seconds, nanos).unwrap(),
            uncertainty: SECOND,
            hops: 0,
            at: self.1,
        })
    }
}

/// What becomes of an answer: when each copy of it comes, from now.
pub type Replies = Box<dyn FnMut(&mut Rng, u64, Answer) -> Vec<(u64, Answer)> + Send>;

pub fn at_once() -> Replies {
    Box::new(|_, _, answer| vec![(0, answer)])
}

/// Every answer takes up to `most`, evenly.
pub fn within(most: u64) -> Replies {
    Box::new(move |rng, _, answer| vec![(rng.below(most + 1), answer)])
}

/// Each kind of answer takes a time of its own. None: it never comes.
pub fn after(signature: Option<u64>, date: Option<u64>, tree: Option<u64>) -> Replies {
    Box::new(move |_, _, answer| {
        let delay = match answer {
            Answer::Signature(_) => signature,
            Answer::Date(_) => date,
            Answer::Tree(_) => tree,
        };
        delay.map(|d| (d, answer)).into_iter().collect()
    })
}

// ---- A node and the network ---------------------------------------------------------

pub struct Host<S: Sort> {
    pub who: &'static Who,
    pub at: SocketAddr,
    pub peers: Peers<S>,
    pub locator: Locator,
    pub tree: Directory,
    /// The date when the count is 0.
    pub date: Option<i64>,
    /// Whether the key can be used.
    pub signs: bool,
    pub replies: Replies,
    /// Answers on their way: when, in which order, and what.
    due: Vec<(u64, u64, u64, Answer)>,
    pub events: Vec<(u64, Event)>,
    pub questions: Vec<(u64, Question)>,
    /// What it sent: when, where to, how long, and whether it said that
    /// nobody has checked the address.
    pub sent: Vec<(u64, SocketAddr, usize, bool)>,
    /// How often it was started again.
    pub starts: u64,
}

/// What sees each datagram, with where it comes from. False drops it.
pub type Tap = Box<dyn FnMut(&mut Vec<u8>, SocketAddr) -> bool>;

/// What is told before (true) and after each call into the engine of the
/// host with this number, such as a count of what it allocates.
pub type Calls = Box<dyn FnMut(usize, bool)>;

/// A datagram under way.
struct Datagram {
    at: u64,
    order: u64,
    from: SocketAddr,
    to: SocketAddr,
    octets: Vec<u8>,
}

pub struct World<S: Sort> {
    pub now: u64,
    pub hosts: Vec<Host<S>>,
    /// Peers without an engine.
    pub raws: Vec<Raw<S>>,
    pub rng: Rng,
    /// The percentage of datagrams that are lost.
    pub loss: u64,
    /// The percentage of those that aren't, which come twice.
    pub repeats: u64,
    /// The least and the most time that a datagram takes.
    pub latency: (u64, u64),
    /// Between these two nothing gets through.
    pub cut: BTreeSet<(usize, usize)>,
    pub steps: usize,
    wire: Vec<Datagram>,
    order: u64,
    /// What went to an address where nobody is.
    pub nowhere: Vec<(u64, SocketAddr, SocketAddr, Vec<u8>)>,
    /// Looks at every datagram, and may change or drop it.
    pub tap: Option<Tap>,
    pub calls: Option<Calls>,
    /// Prints each change in a node's connections.
    pub trace: bool,
    last: BTreeMap<usize, Vec<(LinkId, Stage)>>,
}

/// The address of the host with this number.
pub fn address(host: u16) -> SocketAddr {
    let ip = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, host + 1);
    (ip, PORT).into()
}

pub fn location(at: SocketAddr) -> Location {
    let SocketAddr::V6(v6) = at else {
        panic!("not IPv6")
    };
    Location::new(*v6.ip(), v6.port()).unwrap()
}

impl<S: Sort> World<S> {
    pub fn new(seed: u64) -> Self {
        Self {
            now: SECOND,
            hosts: Vec::new(),
            raws: Vec::new(),
            rng: Rng::new(seed),
            loss: 0,
            repeats: 0,
            latency: (5 * MS, 5 * MS),
            cut: BTreeSet::new(),
            steps: 0,
            wire: Vec::new(),
            order: 0,
            nowhere: Vec::new(),
            tap: None,
            calls: None,
            trace: false,
            last: BTreeMap::new(),
        }
    }

    /// Adds a node, which knows where nobody is. It says its number.
    pub fn add(&mut self, who: &'static Who) -> usize {
        let number = self.hosts.len();
        let mut locator = Locator::new(SECOND);
        let peers = self.engine(who, &mut locator);
        self.hosts.push(Host {
            who,
            at: address(u16::try_from(number).unwrap()),
            peers,
            locator,
            tree: Directory::default(),
            date: Some(DATE),
            signs: true,
            replies: at_once(),
            due: Vec::new(),
            events: Vec::new(),
            questions: Vec::new(),
            sent: Vec::new(),
            starts: 0,
        });
        number
    }

    fn engine(&mut self, who: &'static Who, locator: &mut Locator) -> Peers<S> {
        let rng = &mut self.rng;
        let mut turn = Turn {
            now: self.now,
            random: &mut |out| rng.fill(out),
            locator,
        };
        let mut peers = Peers::new(S::of(who), &mut turn);
        peers.set_credentials(Some(&who.credentials)).unwrap();
        peers
    }

    /// Adds a peer without an engine, at an address that nobody has been
    /// told. It says its number among those.
    pub fn add_raw(&mut self, who: &'static Who, transport: TransportConfig) -> usize {
        let number = self.raws.len();
        let at = address(1000 + u16::try_from(number).unwrap());
        let seed = self.rng.next();
        self.raws.push(Raw::new(who, at, seed, transport));
        number
    }

    /// Does something with such a peer, and sends what comes of it.
    pub fn raw<R>(&mut self, raw: usize, f: impl FnOnce(&mut Raw<S>, u64) -> R) -> R {
        let now = self.now;
        let r = &mut self.raws[raw];
        let result = f(r, now);
        r.turn(now);
        let (at, sent) = (r.at, r.transmit(now));
        for (to, octets) in sent {
            self.inject(at, to, octets);
        }
        result
    }

    /// Two nodes that know each other's addresses.
    pub fn pair(seed: u64) -> Self {
        let mut world = Self::new(seed);
        world.add(&NODE);
        world.add(&PEER);
        world.introduce(0, 1);
        world.introduce(1, 0);
        world
    }

    /// Tells `host` where `other` is.
    pub fn introduce(&mut self, host: usize, other: usize) {
        let (id, at) = (self.hosts[other].who.id, self.hosts[other].at);
        let locator = &mut self.hosts[host].locator;
        locator.configure(id.authority(), location(at)).unwrap();
    }

    /// The process ends, and another begins, which knows what is configured.
    pub fn restart(&mut self, host: usize) {
        let who = self.hosts[host].who;
        let mut locator = self.hosts[host].locator.clone();
        let peers = self.engine(who, &mut locator);
        let h = &mut self.hosts[host];
        h.peers = peers;
        h.due.clear();
        h.starts += 1;
    }

    /// Calls something of an engine's, and sees to what comes of it.
    pub fn with<R>(&mut self, host: usize, f: impl FnOnce(&mut Peers<S>, &mut Turn<'_>) -> R) -> R {
        let (rng, h) = (&mut self.rng, &mut self.hosts[host]);
        let mut turn = Turn {
            now: self.now,
            random: &mut |out| rng.fill(out),
            locator: &mut h.locator,
        };
        tell(&mut self.calls, host, true);
        let result = f(&mut h.peers, &mut turn);
        tell(&mut self.calls, host, false);
        self.flush(host);
        result
    }

    pub fn hold(&mut self, host: usize, other: usize) {
        let id = self.hosts[other].who.id;
        self.with(host, |peers, turn| {
            peers.hold(id, true).unwrap();
            peers.run(turn);
        });
    }

    pub fn want(&mut self, host: usize, other: usize, time: u64) {
        let id = self.hosts[other].who.id;
        self.with(host, |peers, turn| {
            peers.want(id, turn.now + time).unwrap();
            peers.run(turn);
        });
    }

    /// Changes a node's tree, and tells its engine so.
    pub fn change_tree(&mut self, host: usize, f: impl FnOnce(&mut Directory)) {
        f(&mut self.hosts[host].tree);
        self.with(host, |peers, turn| peers.tree_changed(turn));
    }

    /// Corrects a node's date by so many seconds, or takes it away, and
    /// tells its engine so.
    pub fn change_date(&mut self, host: usize, by: Option<i64>) {
        let date = &mut self.hosts[host].date;
        *date = by.map(|by| date.unwrap_or(DATE) + by);
        self.with(host, |peers, turn| peers.date_changed(turn));
    }

    /// Takes a node's certificates away, or gives them back.
    pub fn credentials(&mut self, host: usize, there: bool) {
        let who = self.hosts[host].who.credentials.clone();
        let who = there.then_some(&who);
        self.with(host, |peers, _| {
            assert_eq!(peers.set_credentials(who), Ok(who.is_some()));
        });
    }

    /// Gives a node another certificate, which its engine is told of.
    pub fn renew(&mut self, host: usize, who: &'static Who) {
        assert_eq!(self.hosts[host].who.id, who.id);
        self.hosts[host].who = who;
        self.credentials(host, true);
    }

    /// Whether these two have one connection, which shows the certificates
    /// that both have now.
    pub fn is_new(&self, a: usize, b: usize) -> bool {
        let new = |host| self.links(host).iter().all(|l| !l.older);
        self.is_one(a, b) && new(a) && new(b)
    }

    /// Takes everything out of an engine: questions, events and datagrams.
    fn flush(&mut self, host: usize) {
        let now = self.now;
        let h = &mut self.hosts[host];
        while let Some(question) = h.peers.question() {
            let mut clock = Watch(h.date, now);
            let mut tree = std::mem::take(&mut h.tree);
            let answer = ask::answer(
                &question.ask,
                &mut Key(h),
                &mut Trees(&mut tree, now),
                &mut clock,
            );
            h.tree = tree;
            for (delay, answer) in (h.replies)(&mut self.rng, now, answer) {
                self.order += 1;
                h.due
                    .push((now + delay, self.order, question.number, answer));
            }
            if self.trace {
                let ask = format!("{:?}", question.ask);
                let ask = ask.split(['(', '[']).next().unwrap_or_default();
                println!("{:>8} ms, {host}: {} asks {ask}", now / MS, question.number);
            }
            h.questions.push((now, question));
        }
        while let Some(event) = h.peers.event() {
            if self.trace {
                println!("{:>8} ms, {host}: {event:?}", now / MS);
            }
            h.events.push((now, event));
        }
        let mut octets = Vec::with_capacity(4096);
        let mut count = 0;
        loop {
            tell(&mut self.calls, host, true);
            let out = h.peers.transmit(now, &mut octets);
            tell(&mut self.calls, host, false);
            let Some(out) = out else { break };
            count += 1;
            assert!(count < 1000, "it sends without end");
            assert!((1..=1452).contains(&octets.len()), "{}", octets.len());
            h.sent.push((now, out.to, octets.len(), out.unproved));
            if self.rng.percent(self.loss) {
                continue;
            }
            let mut octets = octets.clone();
            if let Some(tap) = &mut self.tap
                && !tap(&mut octets, h.at)
            {
                continue;
            }
            let (least, most) = self.latency;
            let twice = self.repeats > 0 && self.rng.percent(self.repeats);
            for _ in 0..1 + usize::from(twice) {
                let at = now + least + self.rng.below(most - least + 1);
                self.order += 1;
                self.wire.push(Datagram {
                    at,
                    order: self.order,
                    from: h.at,
                    to: out.to,
                    octets: octets.clone(),
                });
            }
        }
        assert!(h.peers.question().is_none(), "sending asks nothing");
        if self.trace {
            let shown = self.shown(host);
            let stages = self.links(host).into_iter().map(|l| (l.link, l.stage));
            let stages: Vec<_> = stages.collect();
            if self.last.insert(host, stages.clone()) != Some(stages) {
                let ms = self.now / MS;
                println!("{ms:>8} ms, {host}: {shown}");
            }
        }
        self.check(host);
    }

    /// The limits that hold at every moment.
    fn check(&self, host: usize) {
        let links: Vec<View> = self.hosts[host].peers.links().collect();
        let count = |f: &dyn Fn(&View) -> bool| links.iter().filter(|l| f(l)).count();
        // A first call has its handshake's place for as long as it lasts.
        let handshake = |l: &View| matches!(l.stage, Stage::Handshake | Stage::First);
        assert!(count(&|l| handshake(l) && l.dialed) <= DIALED);
        assert!(count(&|l| handshake(l) && !l.dialed) <= COMING);
        assert!(count(&|l| !handshake(l)) <= CONNECTIONS);
        let past = links.iter().filter(|l| !handshake(l));
        let peers: BTreeSet<_> = past.clone().map(|l| l.node.unwrap()).collect();
        assert!(peers.len() <= PEERS);
        for peer in peers {
            let of = past.clone().filter(|l| l.node == Some(peer));
            assert!(of.clone().count() <= PER_PEER, "{}", self.shown(host));
            // Calls go on one of them, and that one is confirmed. Another
            // that was confirmed is leaving, and only beside that one.
            let standing = self.hosts[host].peers.standing(&peer);
            let confirmed = of.clone().filter(|l| l.stage == Stage::Confirmed);
            let confirmed: Vec<_> = confirmed.map(|l| l.link).collect();
            assert_eq!(confirmed, Vec::from_iter(standing), "{}", self.shown(host));
            let leaving = of.filter(|l| l.stage == Stage::Leaving).count();
            assert!(leaving == 0 || standing.is_some(), "{}", self.shown(host));
        }
    }

    /// Puts a datagram on the wire that no engine made.
    pub fn inject(&mut self, from: SocketAddr, to: SocketAddr, octets: Vec<u8>) {
        self.order += 1;
        self.wire.push(Datagram {
            at: self.now + self.latency.0,
            order: self.order,
            from,
            to,
            octets,
        });
    }

    /// When something happens next.
    fn next(&mut self) -> Option<u64> {
        let now = self.now;
        let wire = self.wire.iter().map(|d| d.at).min();
        let due = self.hosts.iter().flat_map(|h| h.due.iter().map(|d| d.0));
        let due = due.min();
        let wake = self.hosts.iter_mut().filter_map(|h| h.peers.wake(now));
        let wake = wake.min();
        let raws = self.raws.iter_mut().filter_map(Raw::wake).min();
        [wire, due, wake, raws].into_iter().flatten().min()
    }

    /// Goes to the next moment, at the latest `end`, and does all that is
    /// due then. False when nothing is left before `end`.
    pub fn step(&mut self, end: u64) -> bool {
        self.steps += 1;
        assert!(self.steps <= STEPS, "the run doesn't end: {}", self.now);
        let Some(next) = self.next().filter(|t| *t <= end) else {
            self.now = end;
            return false;
        };
        self.now = self.now.max(next);
        let now = self.now;
        while let Some(at) = first(self.wire.iter().map(|d| (d.at, d.order)), now) {
            let d = self.wire.swap_remove(at);
            let to = self.hosts.iter().position(|h| h.at == d.to);
            let from = self.hosts.iter().position(|h| h.at == d.from);
            let is_cut = from
                .zip(to)
                .is_some_and(|(a, b)| self.cut.contains(&(a, b)) || self.cut.contains(&(b, a)));
            match to {
                Some(_) if is_cut => {}
                Some(to) => self.with(to, |peers, turn| peers.receive(turn, d.from, &d.octets)),
                None => match self.raws.iter().position(|r| r.at == d.to) {
                    Some(raw) => self.raw(raw, |r, now| r.receive(now, d.from, &d.octets)),
                    None => self.nowhere.push((now, d.from, d.to, d.octets)),
                },
            }
        }
        for raw in 0..self.raws.len() {
            if self.raws[raw].wake().is_some_and(|t| t <= now) {
                self.raw(raw, |_, _| {});
            }
        }
        for host in 0..self.hosts.len() {
            let due = |h: &Host<S>| first(h.due.iter().map(|d| (d.0, d.1)), now);
            while let Some(at) = due(&self.hosts[host]) {
                let (.., number, answer) = self.hosts[host].due.swap_remove(at);
                // The engine gets a copy, so that its octets are its own.
                let taken = self.with(host, |peers, turn| {
                    peers.answer(turn, number, answer.clone())
                });
                if self.trace {
                    let ms = now / MS;
                    println!("{ms:>8} ms, {host}: {number} is answered, taken: {taken}");
                }
            }
            if self.hosts[host].peers.wake(now).is_some_and(|t| t <= now) {
                self.with(host, |peers, turn| peers.run(turn));
                let wake = self.hosts[host].peers.wake(now);
                assert!(
                    wake.is_none_or(|t| t > now),
                    "it isn't content: {wake:?} at {now}: {}",
                    self.shown(host)
                );
            }
        }
        true
    }

    /// Runs for `time`.
    pub fn run_for(&mut self, time: u64) {
        let end = self.now + time;
        while self.step(end) {}
    }

    /// Runs until `done`, for at most `time`. It says whether that came.
    pub fn run_until(&mut self, time: u64, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        let end = self.now + time;
        loop {
            if done(self) {
                return true;
            }
            if !self.step(end) {
                return done(self);
            }
        }
    }

    pub fn links(&self, host: usize) -> Vec<View> {
        self.hosts[host].peers.links().collect()
    }

    /// A node's connections, in a few words each.
    pub fn shown(&self, host: usize) -> String {
        let mut out = String::new();
        for l in self.hosts[host].peers.links() {
            let (way, stats) = (if l.dialed { "to" } else { "from" }, l.stats);
            let (came, sent) = (stats.udp_rx.datagrams, stats.udp_tx.datagrams);
            let (at, stage) = (l.remote, l.stage);
            out += &format!(
                "[{:?} {way} {at} {stage:?}, {came} came, {sent} sent] ",
                l.link
            );
        }
        out
    }

    /// The connection of `host` that calls to `other` go on.
    pub fn standing(&self, host: usize, other: usize) -> Option<LinkId> {
        let h = &self.hosts[host];
        h.peers.standing(&self.hosts[other].who.id)
    }

    /// Whether these two have one confirmed connection, the same one, and
    /// nothing else with each other.
    pub fn is_one(&self, a: usize, b: usize) -> bool {
        let one = |from: usize, to: usize| {
            let links = self.links(from);
            let id = self.hosts[to].who.id;
            let mut of = links.into_iter().filter(|l| l.node == Some(id));
            let first = of.next().filter(|l| l.stage == Stage::Confirmed)?;
            let numbers = self.hosts[from].peers.numbers(&id)?;
            of.next().is_none().then_some((first.dialed, numbers))
        };
        match (one(a, b), one(b, a)) {
            (Some((x, (ours, theirs))), Some((y, others))) => x != y && others == (theirs, ours),
            _ => false,
        }
    }

    pub fn events(&self, host: usize) -> Vec<Event> {
        self.hosts[host].events.iter().map(|(_, e)| *e).collect()
    }
}

fn tell(calls: &mut Option<Calls>, host: usize, before: bool) {
    if let Some(calls) = calls {
        calls(host, before);
    }
}

/// The place of the first of these that is due.
fn first(times: impl Iterator<Item = (u64, u64)>, now: u64) -> Option<usize> {
    let due = times.enumerate().filter(|(_, (at, _))| *at <= now);
    due.min_by_key(|(_, when)| *when).map(|(at, _)| at)
}
