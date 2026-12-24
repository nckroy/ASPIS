// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **The realm that a modeled node meets: its real registry and CA,** over the
//! real authorization service and the real key service, founded with the
//! ceremony's own code (`crates/registry/tests/world`). This file only puts a
//! test's words in their place.
//!
//! The test says what a node hears in `word`. `Ok` is an administrator's
//! approval, and from there on the real CA decides. An `Err` is said in the
//! CA's place, and nothing is changed: so a test can have a node hear each
//! refusal, and take it back, also one that would be for good.
//!
//! The founding node renews its certificate by itself, as it must: the CA
//! gives no other node one before.

use std::{
    cell::{RefCell, RefMut},
    collections::HashMap,
    ops::ControlFlow,
};

use aspis_authz::Caller;
use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::{
    authz::v1::types::Role,
    ca::v1::{MINOR, types},
    tree::v1::types::FileKind,
};
use aspis_node_identity::outside::{Chain, FarError, Refusal, Way};
use aspis_object_id::{ObjectId, Uuid, well_known::node_object};
use aspis_policy::records::Place;
use aspis_registry::{ca, request};
use aspis_tree::{
    Key, Path, Prefix,
    key::{IssuerPart, expiry_week},
    record::{self, Entry, PrincipalState},
};
use aspis_tree_replica::{
    source::{Part, Refused, Source},
    tree::Held,
};
use aspis_x509::{Certificate, UnixTime};
use idl_rt::{
    view::{Array, Bytes, Seq, Unknown},
    wire::{EncodeCx, Writer},
};

pub use super::world::{DAY, DOMAIN, FOUNDED, MADE};
use super::{
    common,
    world::{
        Fate, Off, World,
        authz::records::{Ask, CA, REGISTRY},
        node::{Applicant, certificate_in},
    },
};

/// What the test knows of a node.
#[derive(Clone, Default)]
pub struct Known {
    /// The hash of the newest key with a certificate, and that certificate.
    pub newest: Option<([u8; 32], Certificate)>,
    /// How many certificates it got.
    pub count: usize,
    /// The requests that were good, with what the earlier key said.
    pub heard: Vec<(Option<Uuid>, u64)>,
}

/// The founding node, running or not.
enum Power {
    On(Box<World>),
    Off(Box<Off>),
}

/// The realm. A clone is the realm as it was.
pub struct Realm {
    pub id: ObjectId,
    pub root: Certificate,
    pub ca: Certificate,
    generation: u32,
    world: RefCell<Power>,
    /// Each start has other random numbers.
    seed: u64,
    founder: Founder,
    pub nodes: HashMap<Uuid, Known>,
    /// What each node hears. One that isn't here is `not_approved`.
    pub word: HashMap<Uuid, Result<(), Refusal>>,
    /// A key that is `used_key`.
    pub used: Option<[u8; 32]>,
    /// What goes wrong at the `n`th call that the registry makes for the next
    /// request.
    pub trouble: Option<(usize, Fate)>,
}

/// The founding node's own side.
#[derive(Clone)]
struct Founder {
    node: Applicant,
    /// The certificate that its network server shows.
    server: Option<Certificate>,
    /// Which key is next.
    next: usize,
}

thread_local! {
    /// What the ceremony leaves.
    static CEREMONY: Off = World::founded(1, &|own| own.emergency_key = None).off();
    /// The same, once its node has a certificate of the CA.
    static BEGUN: (Off, Founder, u64) = {
        let mut realm = Realm::of_the_ceremony();
        realm.tend(FOUNDED);
        let off = realm.world().off();
        (off, realm.founder.clone(), realm.seed)
    };
}

/// The realm's fingerprint.
pub fn fingerprint() -> [u8; 32] {
    *aspis_x509::fingerprint::Fingerprint::of(&MADE.anchor).as_octets()
}

fn at(date: i64) -> UnixTime {
    UnixTime::new(date).unwrap()
}

/// The registry and the CA are one program, which has both roles.
fn registry() -> Caller<'static> {
    Caller {
        role: Role(CA.role.0 | REGISTRY.role.0),
        ..REGISTRY
    }
}

fn said(refusal: ca::Refusal) -> Refusal {
    match refusal {
        ca::Refusal::Refused => Refusal::Refused,
        ca::Refusal::NotApproved => Refusal::NotApproved,
        ca::Refusal::ApprovalEnded => Refusal::ApprovalEnded,
        ca::Refusal::Removed => Refusal::Removed,
        ca::Refusal::Suspended => Refusal::Suspended,
        ca::Refusal::NotNow => Refusal::NotNow,
        ca::Refusal::UsedKey => Refusal::UsedKey,
    }
}

impl Clone for Realm {
    fn clone(&self) -> Self {
        let off = match &*self.world.borrow() {
            Power::On(world) => Box::new(world.off()),
            Power::Off(off) => off.clone(),
        };
        Self {
            id: self.id,
            root: self.root.clone(),
            ca: self.ca.clone(),
            generation: self.generation,
            world: RefCell::new(Power::Off(off)),
            seed: self.seed,
            founder: self.founder.clone(),
            nodes: self.nodes.clone(),
            word: self.word.clone(),
            used: self.used,
            trouble: self.trouble,
        }
    }
}

impl Realm {
    /// The realm a moment after the ceremony. Its node has a certificate of
    /// the CA already.
    pub fn new() -> Self {
        BEGUN.with(|(off, founder, seed)| Self::begin(off.clone(), founder.clone(), *seed))
    }

    /// The realm as the ceremony left it. **For a test whose machine is the
    /// founding node itself.**
    pub fn of_the_ceremony() -> Self {
        let founder = Founder {
            node: Applicant::founder(),
            server: None,
            next: 0,
        };
        CEREMONY.with(|off| Self::begin(off.clone(), founder, 1))
    }

    fn begin(off: Off, founder: Founder, seed: u64) -> Self {
        Self {
            id: MADE.ids.realm,
            root: MADE.root.clone(),
            ca: MADE.rpc_ca.clone(),
            generation: 1,
            world: RefCell::new(Power::Off(Box::new(off))),
            seed,
            founder,
            nodes: HashMap::new(),
            word: HashMap::new(),
            used: None,
            trouble: None,
        }
    }

    /// The founding node, which starts if it is off.
    fn world(&self) -> RefMut<'_, World> {
        RefMut::map(self.world.borrow_mut(), |place| {
            if let Power::Off(off) = place {
                // No two starts of one realm have the same random numbers.
                let seed = self.seed ^ (off.now << 8);
                *place = Power::On(Box::new(World::start_from((**off).clone(), seed)));
            }
            match place {
                Power::On(world) => &mut **world,
                Power::Off(_) => unreachable!(),
            }
        })
    }

    // ---- What a test does ------------------------------------------------------

    /// Something with the registry itself: an administrator's call. The date
    /// there is the machine's.
    pub fn with<T>(&mut self, now: i64, act: impl FnOnce(&mut World) -> T) -> T {
        let mut world = self.world();
        world.is_date(now);
        act(&mut world)
    }

    /// The realm's own record gets another emergency key.
    pub fn set_emergency_key(&mut self, key: Option<&[u8]>) {
        self.set_own_record(key, Some(MADE.ids.node));
    }

    /// The same with the founding node that it names. **Nobody can change that
    /// record yet, so the realm is founded again with it,** and has all else
    /// that it had.
    pub fn set_own_record(&mut self, key: Option<&[u8]>, founding: Option<ObjectId>) {
        assert_eq!(self.generation, 1);
        self.seed += 1;
        let mut new = World::founded(self.seed, &|own| {
            own.emergency_key = key.map(|key| Bytes::Owned(key.to_vec()));
            own.founding_node = founding.map(|node| node.octets());
        });
        {
            let mut old = self.world();
            new.is_date(old.today());
            let (mut principals, mut certificates) = (Vec::new(), Vec::new());
            for (path, octets) in records(&mut old) {
                if new.record(&path) != Held::Absent {
                    continue;
                }
                let list = match record::check(&path, &octets).unwrap() {
                    Entry::Principal(_) => &mut principals,
                    _ => &mut certificates,
                };
                list.push(Ask::put(path, octets, None));
            }
            for set in [principals, certificates] {
                if !set.is_empty() {
                    new.make(&registry(), set);
                }
            }
            while new.epoch() <= old.epoch() {
                new.go_on();
            }
            let rows = old.at().rows.clone();
            new.at().rows = rows;
            new.restart(false);
            new.start();
        }
        self.world = RefCell::new(Power::On(Box::new(new)));
    }

    /// The tree goes on to its next epoch.
    pub fn publish(&mut self) {
        self.world().go_on();
    }

    /// What the last signed root says about a path, and the proof.
    fn proved(&self, path: &Path) -> (Option<Vec<u8>>, Vec<u8>) {
        let mut shared = self.world().shared.clone();
        let proved = shared.prove(path).unwrap();
        (proved.record, proved.proof)
    }

    /// Whether the realm takes this node's certificate on a connection.
    pub fn takes(&self, node: Uuid, certificate: &[u8], now: i64) -> bool {
        let presented = Certificate::decode(certificate).unwrap();
        let path = path_of(&presented, &MADE.ids.rpc_ca);
        let mut world = self.world();
        let Held::Record(octets) = world.record(&path) else {
            return false;
        };
        let Ok(Entry::Certificate(found)) = record::check(&path, octets) else {
            return false;
        };
        let hash: Vec<u8> = found.signed_part.iter().collect();
        let is_listed = hash == presented.tbs_hash() && presented.validity().contains(at(now));
        is_listed
            && world.node_state(node) == Some(PrincipalState::ACTIVE)
            && !matches!(self.word.get(&node), Some(Err(_)))
    }

    /// Deletes a node's certificates from the tree, as an administrator or a
    /// new CA would.
    pub fn unlist(&mut self, node: Uuid) {
        let mut world = self.world();
        let id = node_object(node).unwrap().octets();
        let mut paths = Vec::new();
        for (path, octets) in records(&mut world) {
            if let Ok(Entry::Certificate(found)) = record::check(&path, &octets)
                && found.principal == id
            {
                paths.push(path);
            }
        }
        if !paths.is_empty() {
            world.deletes(&registry(), &paths);
        }
    }

    /// The realm was repaired: another key signs the tree now, and its number
    /// is one higher.
    pub fn repair(&mut self, now: i64) {
        self.generation += 1;
        let generation = self.generation;
        self.with(now, |world| {
            let today = world.today();
            world.repair(generation, today, 2);
        });
    }

    // ---- The founding node ---------------------------------------------------

    /// It has a certificate that is three days old at most.
    fn tend(&mut self, now: i64) {
        let from = |server: &Certificate| server.validity().not_before().seconds();
        if let Some(server) = &self.founder.server
            && from(server) + 3 * DAY >= now
        {
            return;
        }
        self.founder.next += 1;
        // Those from 10 on are the machines'.
        let key = common::more(1 + self.founder.next % 9);
        let node = self.founder.node.clone();
        let server = self.with(now, |world| world.asks(&node, &key));
        let server = server.expect("no crash");
        let server = server.unwrap_or_else(|e| panic!("the founding node, {key}: {e:?}"));
        self.founder.node.key = Some(key);
        self.founder.server = Some(server);
    }

    /// What its network server shows to a node that shows nothing.
    pub fn chain(&mut self, now: i64) -> Chain {
        self.tend(now);
        Chain {
            leaf: self.founder.server.as_ref().unwrap().as_der().to_vec(),
            ca: self.ca.as_der().to_vec(),
            root: self.root.as_der().to_vec(),
        }
    }

    // ---- The CA ----------------------------------------------------------------

    /// `enroll` and `renew`. There is no answer if the registry's program ends
    /// before it.
    pub fn ask(&mut self, way: Way, octets: &[u8], now: i64) -> Result<Vec<u8>, FarError> {
        let proven = request::read(octets, &MADE.domain, common::node(), Some(at(now)));
        let proven = proven.unwrap_or_else(|e| panic!("a node's own request: {e:?}"));
        let node = proven.node;
        let is_founder = node == common::node();
        match self.word.get(&node) {
            Some(Err(refusal)) => return Err(FarError::Ca(*refusal)),
            Some(Ok(())) if !is_founder => self.approve(node, now),
            _ => {}
        }
        let hash = sha3_256(&proven.key.to_bytes());
        if self.used == Some(hash) {
            return Err(FarError::Ca(Refusal::UsedKey));
        }
        if !is_founder {
            self.tend(now);
        }
        let (way, from) = match way {
            _ if is_founder => (ca::Way::Enroll, ca::From::Here),
            Way::Enroll => (ca::Way::Enroll, ca::From::Stranger),
            Way::Renew => (ca::Way::Renew, ca::From::Node(node)),
        };
        let trouble = self.trouble.take();
        let answer = self.with(now, |world| {
            if let Some((at, fate)) = trouble {
                world.at().calls.clear();
                world.at().fates = Box::new(move |n, _| (n == at).then_some(fate));
            }
            let asked = world.with(|r| r.ask(way, from, octets.to_vec()));
            let answer = match asked.expect("no call yet") {
                Ok(ticket) => world.answer(ticket),
                Err(refusal) => Some(Err(refusal)),
            };
            world.at().fates = Box::new(|_, _| None);
            // It serves again if it crashed.
            world.start();
            answer
        });
        let answer = answer.ok_or(FarError::NoAnswer)?;
        let answer = answer.map_err(|refusal| FarError::Ca(said(refusal)))?;
        let known = self.nodes.entry(node).or_default();
        let earlier = proven.earlier.as_ref().map(|earlier| earlier.node);
        known.heard.push((earlier, proven.boots));
        let given = certificate_in(&answer);
        let has = known.newest.as_ref();
        if has.is_none_or(|(_, has)| has.as_der() != given.as_der()) {
            known.newest = Some((hash, given));
            known.count += 1;
        }
        Ok(answer)
    }

    /// The administrator approves the node, if it needs that.
    fn approve(&mut self, node: Uuid, now: i64) {
        self.with(now, |world| {
            let state = world.node_state(node);
            let is_removed = world.is_removed(&node_object(node).unwrap());
            if is_removed || !matches!(state, None | Some(PrincipalState::ADMITTED)) {
                return;
            }
            let name = u32::from_be_bytes(node.octets()[..4].try_into().unwrap());
            world.admits(node, &format!("node-{name:08x}"));
        });
    }

    /// An answer with the node's newest certificate in parts, which a test can
    /// change.
    pub fn parts(&self, node: Uuid) -> Answer {
        let (_, certificate) = self.nodes[&node].newest.as_ref().unwrap();
        self.parts_with(node, certificate)
    }

    /// The same with an earlier certificate of the node.
    pub fn parts_with(&self, node: Uuid, certificate: &Certificate) -> Answer {
        let server = self.founder.server.as_ref().unwrap();
        let of = |node| Key::Principal(node_object(node).unwrap()).path();
        let issuer = &MADE.ids.rpc_ca;
        let paths = [
            Key::Realm.path(),
            path_of(&self.ca, &self.id),
            path_of(server, issuer),
            of(common::node()),
            path_of(certificate, issuer),
            of(node),
        ];
        let proofs = paths.map(|path| {
            let (record, proof) = self.proved(&path);
            (path, record, proof)
        });
        let mut shared = self.world().shared.clone();
        Answer {
            certificate: certificate.as_der().to_vec(),
            ca_certificate: self.ca.as_der().to_vec(),
            root_certificate: self.root.as_der().to_vec(),
            tree_certificate: shared.trust().unwrap().certificate,
            crl: whole(|from| shared.file(FileKind::CRL, from)),
            root: shared.newest().unwrap().root.unwrap(),
            proofs: proofs.into(),
        }
    }
}

/// All that a file has.
fn whole(mut read: impl FnMut(u32) -> Result<Part, Refused>) -> Vec<u8> {
    let mut octets = Vec::new();
    loop {
        let part = read(octets.len() as u32).unwrap();
        assert!(!part.octets.is_empty());
        octets.extend(part.octets);
        if octets.len() >= part.length as usize {
            return octets;
        }
    }
}

/// The records of all principals, and of what the CA gave out.
fn records(world: &mut World) -> Vec<(Path, Vec<u8>)> {
    world.freshen();
    let tree = aspis_registry::Registry::outside(&world.registry);
    let tree = aspis_registry::outside::Outside::tree(tree).expect("a tree");
    let principals = Path::new(2, [0; 32]).unwrap();
    let certificates = Key::IssuerHead(IssuerPart::of(&MADE.ids.rpc_ca)).path();
    let mut found = Vec::new();
    for all in [Prefix::new(&principals, 8), Prefix::new(&certificates, 104)] {
        let walked = tree.records.walk(all.unwrap(), None, &mut |place| {
            if let Place::Record { path, octets } = place {
                found.push((path, octets.to_vec()));
            }
            ControlFlow::Continue(())
        });
        walked.unwrap();
    }
    found
}

/// Where a certificate is in the tree.
pub fn path_of(certificate: &Certificate, issuer: &ObjectId) -> Path {
    let serial = certificate.serial().as_octets().try_into().unwrap();
    let week = expiry_week(certificate.validity().not_after().seconds()).unwrap();
    let issuer = IssuerPart::of(issuer);
    Key::Certificate {
        issuer,
        week,
        serial,
    }
    .path()
}

/// An answer's parts.
#[derive(Clone)]
pub struct Answer {
    pub certificate: Vec<u8>,
    pub ca_certificate: Vec<u8>,
    pub root_certificate: Vec<u8>,
    pub tree_certificate: Vec<u8>,
    pub crl: Vec<u8>,
    pub root: Vec<u8>,
    pub proofs: Vec<(Path, Option<Vec<u8>>, Vec<u8>)>,
}

impl Answer {
    pub fn encode(&self) -> Vec<u8> {
        let paths: Vec<_> = self.proofs.iter().map(|(p, ..)| p.octets()).collect();
        let proofs: Vec<_> = self
            .proofs
            .iter()
            .zip(&paths)
            .map(|((_, record, proof), path)| types::Proof {
                path: Array(Seq::from(&path[..])),
                record: record.as_deref().map(Bytes::from),
                proof: Bytes::from(&proof[..]),
            })
            .collect();
        let answer = types::Answer {
            certificate: Bytes::from(&self.certificate[..]),
            ca_certificate: Bytes::from(&self.ca_certificate[..]),
            root_certificate: Bytes::from(&self.root_certificate[..]),
            tree_certificate: Bytes::from(&self.tree_certificate[..]),
            crl: Bytes::from(&self.crl[..]),
            root: Bytes::from(&self.root[..]),
            proofs: Seq::from(&proofs[..]),
            unknown_: Unknown::default(),
        };
        let cx = EncodeCx {
            minor: MINOR,
            ..EncodeCx::ANY
        };
        let mut measured = Writer::measure();
        answer.encode(&mut measured, &cx).unwrap();
        let mut out = vec![0; measured.len()];
        answer.encode(&mut Writer::new(&mut out), &cx).unwrap();
        out
    }
}
