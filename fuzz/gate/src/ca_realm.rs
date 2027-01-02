// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **A small realm for the `ca-request` target, and no model of a registry.**
//! The target needs a few signed trees and good answers, which it makes once,
//! and nothing of what a registry decides. The real registry and CA are tested
//! in `crates/registry/tests` and `crates/node-identity/tests`.
//!
//! It checks a request with the real [`aspis_registry::request`], issues real
//! certificates, and keeps a small real tree with real signed roots. It has no
//! memory of the keys that a node had, no policy decision point, and one word
//! in the place of an approval. It gives one certificate for one key, however
//! often it is asked.

use std::{
    collections::{BTreeMap, HashMap},
    num::NonZeroU32,
    sync::{LazyLock, Mutex},
};

use aspis_crypto::{
    composite::{CompositeSignature, CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN},
    hash::sha3_256,
};
use aspis_interfaces::aspis::{
    ca::v1::{MINOR, types},
    tree::record::v1::types::{
        Certificate as CertificateRecord, Date, PrincipalKind, PrincipalRecord, PrincipalState,
        RealmRecord,
    },
};
use aspis_node_identity::outside::{Chain, Refusal};
use aspis_object_id::{ObjectId, Uuid, authority, well_known::node_object};
use aspis_registry::request::{self, Proven};
use aspis_tree::{
    Addr, Builder, Hash, Item, Key, Link, Node, Nodes, Path, ReadNodes, RecordRef, hash,
    key::{IssuerPart, expiry_week},
    prove,
    record::{self, Entry},
    root,
    root::{Contents, RootBody, SignedRoot, TreeKey},
};
use aspis_x509::{
    CaCertificate, CaName, Certificate, Crl, EnterpriseNumber, Role, Serial, UnixTime, Validity,
    crl::CrlSpec,
    issue::{NodeSpec, Signable, TreeSpec, Unsigned},
    time::life,
};
use idl_rt::{
    view::{Array, Bytes, Seq, Str, Unknown},
    wire::{EncodeCx, Writer},
};

use super::common::{self, key, realm::Made};

/// 2027-01-01, midnight: when the realm was founded.
pub const FOUNDED: i64 = common::realm::NOW;
pub const DAY: i64 = 86_400;
/// The realm's name.
pub const DOMAIN: &str = "realm.example";

fn at(date: i64) -> UnixTime {
    UnixTime::new(date).unwrap()
}

fn opened(name: &str) -> &'static CompositeSigningKey {
    static OPEN: LazyLock<Mutex<HashMap<String, &'static CompositeSigningKey>>> =
        LazyLock::new(Mutex::default);
    let mut open = OPEN.lock().unwrap();
    open.entry(name.to_string())
        .or_insert_with(|| Box::leak(Box::new(key(name).open())))
}

/// What was signed in this process, so that it is signed once.
type Signed = LazyLock<Mutex<HashMap<(String, Vec<u8>), Vec<u8>>>>;

fn once(name: &str, what: &[u8], make: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    static MADE: Signed = LazyLock::new(Mutex::default);
    let id = (name.to_string(), what.to_vec());
    if let Some(made) = MADE.lock().unwrap().get(&id) {
        return made.clone();
    }
    let made = make();
    MADE.lock().unwrap().insert(id, made.clone());
    made
}

fn sign<T: Signable>(unsigned: &Unsigned<T>, by: &str) -> T {
    let digest = unsigned.prehash();
    let signature = once(by, &digest, || {
        let made = opened(by).sign_prehashed(&digest, b"", &[7; RANDOMNESS_LEN]);
        made.unwrap().to_bytes().to_vec()
    });
    let signature = CompositeSignature::from_bytes(&signature).unwrap();
    unsigned.finish(&signature).unwrap()
}

/// A tree of nodes in memory.
#[derive(Default)]
struct Store(Vec<Node>);

impl ReadNodes for Store {
    type Error = ();

    fn read(&mut self, at: Addr) -> Result<Node, ()> {
        self.0.get(at.0 as usize).copied().ok_or(())
    }
}

impl Nodes for Store {
    fn add(&mut self, node: &Node) -> Result<Addr, ()> {
        self.0.push(*node);
        Ok(Addr(self.0.len() as u64 - 1))
    }

    fn free(&mut self, _: Addr) -> Result<(), ()> {
        Err(())
    }

    fn detach(&mut self, _: Link) -> Result<(), ()> {
        Err(())
    }
}

/// What the realm knows of a node.
#[derive(Clone, Default)]
pub struct Known {
    /// The newest key's hash, and its certificate.
    pub newest: Option<([u8; 32], Certificate)>,
    /// Where that certificate is in the tree, if it is there.
    path: Option<Path>,
    /// How many certificates it got.
    pub count: usize,
    /// The requests that were good, with what the earlier key said.
    pub heard: Vec<(Option<Uuid>, u64)>,
}

/// The realm. A clone is the realm as it was.
#[derive(Clone)]
pub struct Realm {
    pub id: ObjectId,
    pub root: Certificate,
    pub ca: Certificate,
    tree_key: &'static str,
    pub generation: u32,
    tree: Certificate,
    pub crl: Crl,
    records: BTreeMap<Path, Vec<u8>>,
    last: Option<(RootBody, Vec<u8>)>,
    /// The founding node's certificate, and its key's name.
    server: Certificate,
    server_node: Uuid,
    pub nodes: HashMap<Uuid, Known>,
    /// What each node hears. One that isn't here is `not_approved`.
    pub word: HashMap<Uuid, Result<(), Refusal>>,
    /// A key that is `used_key`.
    pub used: Option<[u8; 32]>,
}

pub static MADE: LazyLock<Made> = LazyLock::new(|| Made::new(DOMAIN));

/// The realm's fingerprint.
pub fn fingerprint() -> [u8; 32] {
    *aspis_x509::fingerprint::Fingerprint::of(&MADE.anchor).as_octets()
}

fn date(time: UnixTime) -> Date {
    Date {
        seconds: time.seconds(),
        nanos: 0,
    }
}

impl Realm {
    /// The realm as the ceremony left it, but that its node has a certificate
    /// of the CA already.
    pub fn new() -> Self {
        let made = &*MADE;
        let server_node = common::node();
        let mut realm = Self {
            id: made.ids.realm,
            root: made.root.clone(),
            ca: made.rpc_ca.clone(),
            tree_key: "tree",
            generation: 1,
            tree: made.tree.clone(),
            crl: made.crl.clone(),
            records: BTreeMap::new(),
            last: None,
            // This one is replaced in the next line but one.
            server: made.node.clone(),
            server_node,
            nodes: HashMap::new(),
            word: HashMap::new(),
            used: None,
        };
        realm.set_own_record(None, Some(made.ids.node));
        let ca = realm.ca.clone();
        realm.list(&ca, realm.id, made.ids.rpc_ca);
        realm.principal(&made.genesis_key, made.node.as_der());
        realm.new_server(FOUNDED);
        realm.publish();
        realm
    }

    // ---- The tree ----------------------------------------------------------

    /// Writes the realm's own record. It counts from the next signed root on.
    pub fn set_emergency_key(&mut self, key: Option<&[u8]>) {
        self.set_own_record(key, Some(MADE.ids.node));
    }

    /// The same with the founding node that it names.
    pub fn set_own_record(&mut self, key: Option<&[u8]>, founding: Option<ObjectId>) {
        let record = RealmRecord {
            realm: self.id.octets(),
            domain: Str::Borrowed(DOMAIN),
            staleness_s: 600,
            keep_log_days: 365,
            emergency_key: key.map(Into::into),
            founding_node: founding.map(|node| node.octets()),
            unknown_: Unknown::default(),
        };
        self.put(Key::Realm, &Entry::Realm(record));
    }

    fn put(&mut self, key: Key, entry: &Entry<'_>) -> Path {
        let path = key.path();
        let octets = record::encode(entry).unwrap();
        record::check(&path, &octets).unwrap();
        self.records.insert(path, octets);
        path
    }

    /// Puts a certificate's record into the tree.
    fn list(&mut self, certificate: &Certificate, issuer: ObjectId, principal: ObjectId) -> Path {
        // The root certified the CA alone, and the CA nodes.
        let profile = if issuer == self.id {
            record::profile::RPC_CA
        } else {
            record::profile::NODE
        };
        let serial: [u8; 16] = certificate.serial().as_octets().try_into().unwrap();
        let dates = *certificate.validity();
        let public = sha3_256(certificate.public_key_octets());
        let signed = certificate.tbs_hash();
        let entry = Entry::Certificate(CertificateRecord {
            issuer: issuer.octets(),
            serial: Array(Seq::from(&serial[..])),
            principal: principal.octets(),
            key: Array(Seq::from(&public[..])),
            signed_part: Array(Seq::from(&signed[..])),
            not_before: date(dates.not_before()),
            not_after: date(dates.not_after()),
            profile,
            unknown_: Unknown::default(),
        });
        let key = Key::Certificate {
            issuer: IssuerPart::of(&issuer),
            week: expiry_week(dates.not_after().seconds()).unwrap(),
            serial,
        };
        self.put(key, &entry)
    }

    /// Writes the record of the active node with this genesis key.
    fn principal(&mut self, genesis_key: &CompositeVerifyingKey, certificate: &[u8]) {
        let genesis_key = genesis_key.to_bytes();
        let proof = sha3_256(certificate);
        let id = node_object(authority::node(&genesis_key)).unwrap();
        let entry = Entry::Principal(PrincipalRecord {
            principal: id.octets(),
            kind: PrincipalKind::NODE,
            state: PrincipalState::ACTIVE,
            groups: Seq::from(&[][..]),
            issuer: None,
            genesis_key: Some(Bytes::from(&genesis_key[..])),
            genesis_proof: Some(Array(Seq::from(&proof[..]))),
            name: None,
            expires: None,
            lock_s: None,
            unknown_: Unknown::default(),
        });
        self.put(Key::Principal(id), &entry);
    }

    fn build(&self) -> (Store, Option<Link>) {
        let mut store = Store::default();
        let mut builder = Builder::new();
        for (path, octets) in &self.records {
            let record = RecordRef {
                hash: hash::record(octets),
                len: octets.len() as u32,
                at: Addr(0),
            };
            let item = Item::Leaf {
                path: *path,
                record,
            };
            builder.push(&mut store, &item).unwrap();
        }
        let top = builder.finish(&mut store).unwrap();
        (store, top)
    }

    fn key(&self) -> TreeKey {
        let key = opened(self.tree_key).verifying_key().clone();
        TreeKey::new(NonZeroU32::new(self.generation).unwrap(), key)
    }

    /// Signs the tree as it is, as the next epoch.
    pub fn publish(&mut self) {
        let contents = Contents {
            tree: root(self.build().1),
            audit: Hash::from_octets([1; 32]),
            issued: None,
        };
        let key = self.key();
        let body = match &self.last {
            None => RootBody::first(self.id, &key, contents),
            Some((last, _)) if last.generation() < key.generation() => {
                RootBody::next_generation(last, &key, contents).unwrap()
            }
            Some((_, octets)) => {
                let last = SignedRoot::decode(octets).unwrap();
                let last = last.verify(&self.id, &key).unwrap();
                RootBody::next(&last, &key, contents).unwrap()
            }
        };
        let signed = once(self.tree_key, &body.octets(), || {
            let random = [9; RANDOMNESS_LEN];
            let signed = body.sign(opened(self.tree_key), &random);
            signed.unwrap().encode()
        });
        self.last = Some((body, signed));
    }

    /// What the last signed root says about a path, and the proof.
    pub fn proved(&self, path: &Path) -> (Option<Vec<u8>>, Vec<u8>) {
        let (mut store, top) = self.build();
        let proof = prove(&mut store, top, path).unwrap();
        (self.records.get(path).cloned(), proof)
    }

    /// The last signed root: its epoch, and its octets.
    pub fn signed(&self) -> (u64, &[u8]) {
        let (body, octets) = self.last.as_ref().unwrap();
        (body.epoch().get(), octets)
    }

    /// An administrator suspends a node.
    pub fn suspend(&mut self, node: Uuid) {
        let path = Key::Principal(node_object(node).unwrap()).path();
        let octets = self.records[&path].clone();
        let Ok(Entry::Principal(mut found)) = record::check(&path, &octets) else {
            panic!("no node's record");
        };
        found.state = PrincipalState::SUSPENDED;
        let octets = record::encode(&Entry::Principal(found)).unwrap();
        self.records.insert(path, octets);
        self.publish();
    }

    // ---- The founding node ---------------------------------------------------

    fn issue(&self, node: Uuid, key: &[u8], now: i64) -> Certificate {
        let anchor = &MADE.anchor;
        let ca = CaCertificate::from_certificate(&self.ca, anchor).unwrap();
        let key = CompositeVerifyingKey::from_bytes(key).unwrap();
        let spec = NodeSpec {
            ca: &ca,
            node,
            key: &key,
            validity: Validity::issued(at(now), life::NODE).unwrap(),
        };
        let seed = [&node.octets()[..], &key.to_bytes(), &now.to_be_bytes()].concat();
        let serial: [u8; 16] = sha3_256(&seed)[..16].try_into().unwrap();
        let unsigned = spec.unsigned(Serial::from_random(&serial).unwrap());
        sign(&unsigned.unwrap(), "rpc-ca")
    }

    /// The founding node gets a certificate.
    fn new_server(&mut self, now: i64) {
        let public = key("node").public().to_bytes();
        self.server = self.issue(self.server_node, &public, now);
        let server = self.server.clone();
        let id = node_object(self.server_node).unwrap();
        self.list(&server, MADE.ids.rpc_ca, id);
    }

    /// What its network server shows to a node that shows nothing.
    pub fn chain(&mut self, now: i64) -> Chain {
        if self.server.validity().not_before().seconds() + 3 * DAY < now {
            self.new_server(now);
            self.publish();
        }
        Chain {
            leaf: self.server.as_der().to_vec(),
            ca: self.ca.as_der().to_vec(),
            root: self.root.as_der().to_vec(),
        }
    }

    /// Whether the realm takes this node's certificate on a connection.
    pub fn takes(&self, node: Uuid, certificate: &[u8], now: i64) -> bool {
        let presented = Certificate::decode(certificate).unwrap();
        let path = path_of(&presented, &MADE.ids.rpc_ca);
        let octets = self.records.get(&path);
        let entry = octets.map(|octets| record::check(&path, octets).unwrap());
        let Some(Entry::Certificate(found)) = entry else {
            return false;
        };
        let hash: Vec<u8> = found.signed_part.iter().collect();
        let listed = hash == presented.tbs_hash() && presented.validity().contains(at(now));
        listed && self.word.get(&node).is_some_and(|word| word.is_ok())
    }

    /// Deletes a node's certificates from the tree, as an administrator or a
    /// new CA would.
    pub fn unlist(&mut self, node: Uuid) {
        let id = node_object(node).unwrap();
        self.records.retain(|path, octets| {
            !matches!(record::check(path, octets), Ok(Entry::Certificate(found))
                if found.principal == id.octets())
        });
        self.publish();
    }

    /// The realm was repaired: another key signs the tree now, and its number
    /// is one higher.
    pub fn repair(&mut self, now: i64) {
        self.generation += 1;
        self.tree_key = "next-root";
        let anchor = &MADE.anchor;
        let name = CaName::new(MADE.domain.clone(), Role::Tree, self.generation).unwrap();
        let spec = TreeSpec {
            anchor,
            name: &name,
            key: opened(self.tree_key).verifying_key(),
            number: EnterpriseNumber::example(),
            validity: Validity::issued(at(now), life::CA).unwrap(),
        };
        let serial = Serial::from_random(&[0x44; 16]).unwrap();
        self.tree = sign(&spec.unsigned(serial).unwrap(), "root");
        self.new_crl(2, now);
        self.publish();
    }

    /// Another list of revoked certificates, which is empty too.
    pub fn new_crl(&mut self, number: u64, now: i64) {
        let spec = CrlSpec {
            anchor: &MADE.anchor,
            number,
            updates: Validity::issued(at(now), 365 * DAY).unwrap(),
            revocations: &[],
        };
        self.crl = sign(&spec.unsigned().unwrap(), "root");
    }

    // ---- The CA ----------------------------------------------------------------

    /// `enroll` and `renew`.
    pub fn ask(&mut self, octets: &[u8], now: i64) -> Result<Vec<u8>, Refusal> {
        let proven = request::read(octets, &MADE.domain, self.server_node, Some(at(now)));
        let proven = proven.unwrap_or_else(|e| panic!("a node's own request: {e:?}"));
        let word = self.word.get(&proven.node).copied();
        word.unwrap_or(Err(Refusal::NotApproved))?;
        let hash = sha3_256(&proven.key.to_bytes());
        if self.used == Some(hash) {
            return Err(Refusal::UsedKey);
        }
        self.certify(&proven, hash, now);
        Ok(self.answer(proven.node))
    }

    fn certify(&mut self, proven: &Proven, hash: [u8; 32], now: i64) {
        let known = self.nodes.entry(proven.node).or_default();
        let earlier = proven.earlier.as_ref().map(|earlier| earlier.node);
        known.heard.push((earlier, proven.boots));
        if known.newest.as_ref().is_some_and(|(key, _)| *key == hash) {
            return;
        }
        let certificate = self.issue(proven.node, &proven.key.to_bytes(), now);
        let id = node_object(proven.node).unwrap();
        let path = self.list(&certificate, MADE.ids.rpc_ca, id);
        self.principal(&proven.genesis_key, &proven.genesis_certificate);
        self.publish();
        let known = self.nodes.entry(proven.node).or_default();
        (known.newest, known.path) = (Some((hash, certificate)), Some(path));
        known.count += 1;
    }

    /// The answer with the node's newest certificate.
    fn answer(&self, node: Uuid) -> Vec<u8> {
        self.parts(node).encode()
    }

    /// The same in parts, which a test can change.
    pub fn parts(&self, node: Uuid) -> Answer {
        let known = &self.nodes[&node];
        let (_, certificate) = known.newest.as_ref().unwrap();
        let (mut store, top) = self.build();
        let mut proofs = Vec::new();
        let id = node_object(node).unwrap();
        let server = node_object(self.server_node).unwrap();
        let ca_path = path_of(&self.ca, &self.id);
        let server_path = path_of(&self.server, &MADE.ids.rpc_ca);
        for path in [
            Some(Key::Realm.path()),
            Some(ca_path),
            Some(server_path),
            Some(Key::Principal(server).path()),
            known.path,
            Some(Key::Principal(id).path()),
        ]
        .into_iter()
        .flatten()
        {
            let record = self.records.get(&path).cloned();
            proofs.push((path, record, prove(&mut store, top, &path).unwrap()));
        }
        Answer {
            certificate: certificate.as_der().to_vec(),
            ca_certificate: self.ca.as_der().to_vec(),
            root_certificate: self.root.as_der().to_vec(),
            tree_certificate: self.tree.as_der().to_vec(),
            crl: self.crl.as_der().to_vec(),
            root: self.last.as_ref().unwrap().1.clone(),
            proofs,
        }
    }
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
