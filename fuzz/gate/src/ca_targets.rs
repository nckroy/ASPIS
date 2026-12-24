// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of a node's certificates (C36; ADR 0095; ADR 0068, rules 4 and
//! 5), `ca-request`: what a node asks its realm's CA for, over
//! `aspis-registry`, the statement of its earlier key, over `aspis-keys`, and
//! what a CA answers, over `aspis-node-identity`.
//!
//! Anybody on the network can send a request, and whoever answers in the CA's
//! place an answer. So every input ends with a result, never a panic, and it
//! is the right one:
//!
//! - **a request is taken exactly if each of its proofs is one that the
//!   target's own keys made,** for this node, this key and this realm, and
//!   the result says what the request says;
//! - **an answer is taken exactly if each part is what the target's own realm
//!   gave,** all of one signed root that isn't older than what the node saw;
//! - a refusal is one that this input may have;
//! - a statement is read exactly if it is one, and writes back.
//!
//! What an input is, [`crate::ca_model`] says, which is written from the
//! interface's text. The checks take what the library gave, so
//! `tests/oracles.rs` can hand them a wrong result and show that they fail.
//!
//! The realm is the stand-in of aspis-node-identity's tests, whose keys are
//! aspis-x509's test keys. They are public, but no mutation of an input makes
//! a signature with them.

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

use aspis_crypto::composite::RANDOMNESS_LEN;
use aspis_interfaces::aspis::ca::v1::{
    MINOR,
    methods::{enroll, renew},
};
use aspis_keys::Succession;
use aspis_node_identity::{
    Stored,
    answer::{Asked, Bad, Checked, Server, check, check_server, is_root},
    outside::Chain,
    stored,
};
use aspis_object_id::{ObjectId, Uuid, authority, well_known::node_object};
use aspis_registry::request::{self, Earlier, Proven, Refusal};
use aspis_x509::{
    Certificate, EnterpriseNumber, RealmDomain, Serial, UnixTime, Validity, issue::GenesisSpec,
    request::KeyRequestSpec, time::life,
};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use crate::{
    KIB,
    ca_model::{
        ANSWER_MAX, Answer, CA, CRL, LEAF, REQUEST_MAX, ROOT, Request, SIGNED, Shown, Statement,
        TREE, asking,
    },
    tree_model,
};

/// The committed TEST keys, and a realm founded with them.
#[allow(clippy::duplicate_mod)]
#[path = "../../../crates/ceremony/tests/common/mod.rs"]
mod common;

/// The stand-in for the registry and the CA of aspis-node-identity's tests.
#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../../crates/node-identity/tests/life/realm.rs"]
mod realm;

use common::key;
use realm::{DAY, DOMAIN, FOUNDED, MADE, Realm};

type Seeds = Vec<(String, Vec<u8>)>;

/// The longest input: more than the longest request, and than an answer
/// without a field that nobody knows.
pub const CA_MAX: usize = 64 * KIB;

/// The day on which everything was made.
const TODAY: i64 = FOUNDED + DAY;
/// The other realm that a statement or a certificate may name.
const OTHER: &str = "other.example";
/// X-Wing's published vectors, whose first public key is the realm's
/// emergency key.
const EMERGENCY: &str = include_str!("../../../crates/crypto/tests/data/xwing-11.json");

fn date(seconds: i64) -> UnixTime {
    UnixTime::new(seconds).expect("a date")
}

fn realm_name(other: bool) -> &'static str {
    if other { OTHER } else { DOMAIN }
}

fn domain(other: bool) -> RealmDomain {
    RealmDomain::parse(realm_name(other)).expect("a name")
}

fn sha3(octets: &[u8]) -> [u8; 32] {
    libcrux_sha3::sha256(octets)
}

fn public(name: &str) -> Vec<u8> {
    key(name).public().to_bytes().to_vec()
}

/// The node of a genesis key.
fn node_of(name: &str) -> [u8; 16] {
    crate::key_model::authority(&public(name))
}

// ---- What the target's keys sign for a request ---------------------------------

/// The genesis keys, and the operational keys that a request may be for.
const GENESIS: [&str; 2] = ["workload", "genesis"];
const NEW: [&str; 2] = ["spare", "node"];
/// The keys that a node may have had before.
const BEFORE: [&str; 2] = ["peer", "server"];

/// The genesis keys of the nodes whose CA a request may be for. The first is
/// the realm's founding node.
const CAS: [&str; 2] = ["genesis", "bad-node"];

/// What was signed once, by what it is.
type Signed<K> = LazyLock<Mutex<HashMap<K, Vec<u8>>>>;

fn once<K>(kept: &Signed<K>, what: K, make: impl FnOnce() -> Vec<u8>) -> Vec<u8>
where
    K: Eq + std::hash::Hash,
{
    let mut kept = kept.lock().expect("no other thread");
    kept.entry(what).or_insert_with(make).clone()
}

/// The certificate of the genesis key `genesis` for the key `new`, which
/// `by` signed.
fn vouch(genesis: &'static str, new: &'static str, other: bool, by: &'static str) -> Vec<u8> {
    static KEPT: Signed<(&str, &str, bool, &str)> = LazyLock::new(Mutex::default);
    once(&KEPT, (genesis, new, other, by), || {
        let spec = GenesisSpec {
            realm: &domain(other),
            genesis_key: &key(genesis).public(),
            key: &key(new).public(),
            validity: Validity::issued(date(TODAY), life::NODE).expect("a week"),
        };
        let serial = Serial::from_random(&[5; 16]).expect("a number");
        let unsigned = spec.unsigned(serial).expect("a certificate");
        let good = common::realm::sign(&unsigned, genesis);
        signed_by(good.as_der(), &unsigned.prehash(), genesis, by)
    })
}

/// The signing request for the key `new`, which `by` signed.
fn ask(new: &'static str, by: &'static str) -> Vec<u8> {
    static KEPT: Signed<(&str, &str)> = LazyLock::new(Mutex::default);
    once(&KEPT, (new, by), || {
        let spec = KeyRequestSpec {
            key: &key(new).public(),
        };
        let unsigned = spec.unsigned().expect("a request");
        let good = common::realm::sign(&unsigned, new);
        signed_by(good.as_der(), &unsigned.prehash(), new, by)
    })
}

/// The DER that the key `right` signed, or the same with the signature of the
/// key `by`, which is its last field.
fn signed_by(good: &[u8], digest: &[u8; 64], right: &str, by: &str) -> Vec<u8> {
    let mut der = good.to_vec();
    if by != right {
        let signature = key(by)
            .open()
            .sign_prehashed(digest, b"", &[7; RANDOMNESS_LEN])
            .expect("a signature");
        let at = der.len() - tree_model::SIGNATURE_LEN;
        der[at..].copy_from_slice(&signature.to_bytes());
    }
    der
}

/// The signature of the key `by` under these octets.
fn sign(octets: &[u8], context: &'static [u8], by: &'static str) -> Vec<u8> {
    static KEPT: Signed<(Vec<u8>, &[u8], &str)> = LazyLock::new(Mutex::default);
    once(&KEPT, (octets.to_vec(), context, by), || {
        let signature = key(by).open().sign(octets, context, &[7; RANDOMNESS_LEN]);
        signature.expect("a signature").to_bytes().to_vec()
    })
}

/// The context that ADR 0087, rule 7, gives the statement.
const CONTEXT: &[u8] = b"aspis.succession/1";

/// The context that ADR 0095, rule 2, gives what the new key says.
const ASKING: &[u8] = b"aspis.asking/1";

/// What the key `by` signs so that a request of the node `genesis` for the
/// key `new` counts at the CA on the node `ca`.
fn said_to(
    ca: &str,
    genesis: &str,
    new: &str,
    context: &'static [u8],
    by: &'static str,
) -> Vec<u8> {
    let octets = asking(&node_of(ca), &node_of(genesis), &sha3(&public(new)));
    sign(&octets, context, by)
}

fn statement(earlier: &str, present: &str, new: &str, other: bool) -> Statement {
    Statement {
        realm: realm_name(other).into(),
        earlier: node_of(earlier),
        present: node_of(present),
        key: sha3(&public(new)),
    }
}

/// Whether the statement is one that a key of [`BEFORE`] signed here, for the
/// key `new` of the node with the genesis key `genesis`.
fn is_said(shown: &Shown, genesis: &str, new: &str, other: bool) -> bool {
    let by = BEFORE.into_iter().find(|by| public(by) == shown.public_key);
    let known = GENESIS
        .iter()
        .any(|earlier| statement(earlier, genesis, new, other).write() == shown.statement);
    known && by.is_some_and(|by| sign(&shown.statement, CONTEXT, by) == shown.signature)
}

// ---- The oracle of a request ------------------------------------------------------

/// When and where a request is read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Desk {
    /// None if the node has no date.
    pub now: Option<i64>,
    /// Whether it is the other realm's CA.
    pub other: bool,
    /// Whether it is the CA on the other of [`CAS`].
    pub elsewhere: bool,
}

/// The two low bits say when, the third whose CA it is, and the fourth on
/// which node.
fn desk(how: u8) -> Desk {
    Desk {
        now: [Some(TODAY), None, Some(TODAY + 8 * DAY), Some(TODAY - DAY)][usize::from(how % 4)],
        other: how & 4 != 0,
        elsewhere: how & 8 != 0,
    }
}

kinds! {
    /// What `ca-request` reaches: a request and an answer that are good, with
    /// what they have, and each refusal of both.
    pub const CA_KINDS = [
        "request",
        "with-earlier-key",
        "former-node",
        "statement",
        "no-statement",
        "answer",
        "answer-to-a-member",
        "no-server",
        "emergency-key",
        "server",
        "no-node",
    ];
    fn refusal_kind(r: Refusal) {
        Refusal::NoDate => "no-date",
        Refusal::Malformed => "malformed",
        Refusal::Genesis => "genesis",
        Refusal::SigningRequest => "signing-request",
        Refusal::OtherCa => "other-ca",
        Refusal::Statement => "statement-refused",
    }
    fn bad_kind(b: Bad) {
        Bad::OtherRealm => "other-realm",
        Bad::OldKeyNumber => "old-key-number",
        Bad::Ended => "ended",
        Bad::Dates => "dates",
        Bad::Wrong => "wrong",
    }
}

/// The refusals that a request may have, or none if it is good.
fn refusals(octets: &[u8], desk: Desk) -> &'static [Refusal] {
    let Some(now) = desk.now else {
        return &[Refusal::NoDate];
    };
    let request = Request::read(octets).filter(|_| octets.len() <= REQUEST_MAX);
    let Some(request) = request.filter(|r| r.addresses.iter().all(|(_, port)| *port != 0)) else {
        return &[Refusal::Malformed];
    };
    let genesis = GENESIS
        .into_iter()
        .find(|name| public(name) == request.genesis_key);
    let in_force = |der: &[u8]| {
        let certificate = Certificate::decode(der).expect("made here");
        certificate.validity().contains(date(now))
    };
    let vouched = genesis.and_then(|genesis| {
        let new = NEW
            .into_iter()
            .find(|new| vouch(genesis, new, desk.other, genesis) == request.genesis_certificate)?;
        in_force(&request.genesis_certificate).then_some((genesis, new))
    });
    let own = NEW
        .into_iter()
        .find(|new| ask(new, new) == request.signing_request);
    let Some((genesis, new)) = vouched else {
        // The signing request's form comes before the certificate's
        // signature. One that a key here made has the right form.
        return match own {
            Some(_) => &[Refusal::Genesis],
            None => &[Refusal::Genesis, Refusal::SigningRequest],
        };
    };
    if own != Some(new) {
        return &[Refusal::SigningRequest];
    }
    let ca = CAS[usize::from(desk.elsewhere)];
    if request.asking != said_to(ca, genesis, new, ASKING, new) {
        return &[Refusal::OtherCa];
    }
    match &request.earlier {
        Some(shown) if !is_said(shown, genesis, new, desk.other) => &[Refusal::Statement],
        _ => &[],
    }
}

/// A request gets the result that it must, and one that is good says what it
/// says.
pub fn check_request(octets: &[u8], desk: Desk, got: &Result<Proven, Refusal>) {
    let may = refusals(octets, desk);
    let proven = match got {
        Ok(proven) => proven,
        Err(refusal) => {
            assert!(may.contains(refusal), "{refusal:?}, not {may:?}");
            return;
        }
    };
    assert!(may.is_empty(), "a request that was taken: {may:?}");
    let said = Request::read(octets).expect("a good request");
    let genesis_key = &said.genesis_key;
    assert_eq!(
        proven.node.octets(),
        crate::key_model::authority(genesis_key),
        "another node"
    );
    assert!(proven.genesis_key.to_bytes()[..] == genesis_key[..]);
    assert!(proven.genesis_certificate == said.genesis_certificate);
    let new = NEW
        .into_iter()
        .find(|new| ask(new, new) == said.signing_request);
    let new = public(new.expect("a good request"));
    assert!(proven.key.to_bytes()[..] == new[..], "another key");
    let earlier = said.earlier.as_ref().map(|shown| Earlier {
        node: Uuid::from_octets(Statement::read(&shown.statement).expect("good").earlier),
        key: sha3(&shown.public_key),
    });
    assert_eq!(proven.earlier, earlier, "another earlier key");
    assert_eq!((proven.boots, proven.counted), (said.boots, said.counted));
    let addresses: Vec<_> = proven.addresses.iter().map(|a| (a.ip, a.port)).collect();
    assert_eq!(addresses, said.addresses, "other addresses");
}

/// The request's part of a method's message, checked. A client's request is
/// read strictly there, but for the target the tolerant way says more.
macro_rules! by_method {
    ($method:ident, $message:expr, $desk:expr) => {{
        let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
        let read = decode_all($message, &mut cx, $method::Request::decode);
        read.map_err(|_| Refusal::Malformed).and_then(|read| {
            let ca = $desk.ca();
            let now = $desk.now.map(date);
            request::check(&read.request, &domain($desk.other), ca, now)
        })
    }};
}

impl Desk {
    /// The node that this CA is on.
    fn ca(self) -> Uuid {
        Uuid::from_octets(node_of(CAS[usize::from(self.elsewhere)]))
    }

    /// What aspis-registry says to a request.
    pub fn read(self, octets: &[u8]) -> Result<Proven, Refusal> {
        request::read(octets, &domain(self.other), self.ca(), self.now.map(date))
    }
}

fn request_run(octets: &[u8], desk: Desk) -> Vec<&'static str> {
    let got = desk.read(octets);
    check_request(octets, desk, &got);
    // The same in the messages of both methods, which have no field more.
    if desk.now.is_some() && octets.len() <= REQUEST_MAX {
        let message = [octets, &[0; 4]].concat();
        check_request(octets, desk, &by_method!(enroll, &message, desk));
        check_request(octets, desk, &by_method!(renew, &message, desk));
    }
    let proven = match got {
        Ok(proven) => proven,
        Err(refusal) => return vec![refusal_kind(refusal)],
    };
    match proven.earlier {
        None => vec!["request"],
        Some(earlier) if earlier.node == proven.node => vec!["request", "with-earlier-key"],
        Some(_) => vec!["request", "former-node"],
    }
}

/// A statement is read exactly if it is one. `again` is what was read,
/// written again.
pub fn check_statement(octets: &[u8], again: Option<&[u8]>) {
    let want = Statement::read(octets);
    assert_eq!(again.is_some(), want.is_some(), "whether it is a statement");
    if let (Some(again), Some(want)) = (again, want) {
        assert!(again == octets, "a statement writes back");
        assert!(want.write() == octets);
    }
}

fn statement_run(octets: &[u8]) -> Vec<&'static str> {
    let read = Succession::decode(octets);
    let again = read.map(|said| said.encode().expect("one that was read"));
    check_statement(octets, again.as_deref());
    vec![if again.is_some() {
        "statement"
    } else {
        "no-statement"
    }]
}

// ---- The realm that answers -----------------------------------------------------

/// The realm at one time, and what it gives to the node.
struct State {
    generation: u32,
    epoch: u64,
    crl_number: u64,
    /// Whether the founding node's certificate is in the tree, and whether
    /// this node is active.
    server: bool,
    active: bool,
    emergency: Option<Vec<u8>>,
    answer: Answer,
}

/// The realm's life. The first three follow each other: the node got its
/// certificate, the realm got an emergency key, and the realm was repaired,
/// with a second key of the tree and a second CRL. Then it goes two ways, in
/// one epoch: the node was suspended, or the founding node lost its
/// certificate.
struct World {
    states: Vec<State>,
    node: ObjectId,
    key_hash: [u8; 32],
    server: Server,
    server_leaf: Vec<u8>,
}

/// How many states there are.
const STATES: usize = 5;

static WORLD: LazyLock<World> = LazyLock::new(|| {
    let mut realm = Realm::new();
    let node = Uuid::from_octets(node_of(GENESIS[0]));
    let founder = authority::node(&key("genesis").public().to_bytes());
    realm.word.insert(node, Ok(()));
    let request = good_request().write(0);
    realm.ask(&request, TODAY).expect("a good request");
    let chain = realm.chain(TODAY);
    let pk = EMERGENCY.split_once("\"pk\": \"").expect("a key").1;
    let emergency = common::hex(pk.split_once('"').expect("a value").0);

    let state = |realm: &Realm, crl_number, server, active, emergency: Option<&Vec<u8>>| {
        let parts = realm.parts(node);
        State {
            generation: realm.generation,
            epoch: realm.signed().0,
            crl_number,
            server,
            active,
            emergency: emergency.cloned(),
            answer: Answer {
                parts: [
                    parts.certificate,
                    parts.ca_certificate,
                    parts.root_certificate,
                    parts.tree_certificate,
                    parts.crl,
                    parts.root,
                ],
                proofs: parts
                    .proofs
                    .into_iter()
                    .map(|(path, record, proof)| (path.octets(), record, proof))
                    .collect(),
            },
        }
    };
    let mut states = vec![state(&realm, 1, true, true, None)];
    realm.set_emergency_key(Some(&emergency));
    realm.publish();
    states.push(state(&realm, 1, true, true, Some(&emergency)));
    realm.repair(TODAY);
    states.push(state(&realm, 2, true, true, Some(&emergency)));
    let mut suspended = realm.clone();
    suspended.suspend(node);
    states.push(state(&suspended, 2, true, false, Some(&emergency)));
    realm.unlist(founder);
    states.push(state(&realm, 2, false, true, Some(&emergency)));
    assert_eq!(states.len(), STATES);
    let server = check_server(&chain, &domain(false), &realm::fingerprint(), date(TODAY));
    World {
        states,
        node: node_object(node).expect("a node"),
        key_hash: sha3(&public(NEW[0])),
        server: server.expect("a good chain"),
        server_leaf: chain.leaf,
    }
});

// ---- The oracle of an answer --------------------------------------------------------

/// What a node knows when it reads an answer, in the three octets that say
/// it.
///
/// 1. What it remembers: its low three bits, modulo 6, are 0 for nothing, or
///    one of the realm's states. Then a person gave a higher key number (8),
///    another fingerprint (16) or another domain (32), or the key of the
///    tree has signed two histories (64).
/// 2. What it asked: with no server to ask about (1), for another node (2) or
///    another key (4), without an enterprise number (8).
/// 3. The day: today, in 8 days, yesterday, or in 1,200 days.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Asker {
    remembers: Option<usize>,
    raised: bool,
    alien: [bool; 2],
    forked: bool,
    no_server: bool,
    other: [bool; 2],
    no_number: bool,
    now: i64,
}

impl Asker {
    pub fn read(octets: [u8; 3]) -> Self {
        let [stored, asked, day] = octets;
        let remembers = usize::from(stored % 8) % (STATES + 1);
        Self {
            remembers: remembers.checked_sub(1),
            raised: stored & 8 != 0,
            alien: [stored & 16 != 0, stored & 32 != 0],
            forked: stored & 64 != 0,
            no_server: asked & 1 != 0,
            other: [asked & 2 != 0, asked & 4 != 0],
            no_number: asked & 8 != 0,
            now: TODAY + [0, 8, -1, 1_200][usize::from(day % 4)] * DAY,
        }
    }

    /// The lowest number of the tree's key that it takes.
    fn key_number(&self) -> u32 {
        let known = self.remembers.map_or(1, |at| WORLD.states[at].generation);
        known + u32::from(self.raised)
    }

    fn stored(&self) -> Stored {
        let mut fingerprint = realm::fingerprint();
        fingerprint[0] ^= u8::from(self.alien[0]);
        let known = |at: usize| {
            let state = &WORLD.states[at];
            let [.., tree, _, signed] = &state.answer.parts;
            stored::Realm {
                id: MADE.ids.realm,
                root_certificate: state.answer.parts[ROOT].clone(),
                // What it knows of the tree says nothing about a key with a
                // higher number.
                key_number: state.generation,
                crl_number: state.crl_number,
                tree_certificate: Some(sha3(tree)),
                root: Some((state.epoch, hash_of_root(signed))),
                forked: self.forked,
                staleness_s: 600,
                emergency: state.emergency.clone(),
                registry: Some(MADE.ids.node),
            }
        };
        Stored {
            node: Uuid::from_octets(node_of(GENESIS[0])),
            founding: false,
            domain: domain(self.alien[1]),
            fingerprint,
            key_number: self.key_number(),
            addresses: Vec::new(),
            realm: self.remembers.map(known),
            current: None,
            next: None,
            ended: None,
        }
    }

    /// What aspis-node-identity says to an answer.
    pub fn check(&self, octets: &[u8]) -> Result<Checked, Bad> {
        let mut key_hash = WORLD.key_hash;
        key_hash[0] ^= u8::from(self.other[1]);
        let asked = Asked {
            node: if self.other[0] {
                &MADE.ids.node
            } else {
                &WORLD.node
            },
            key_hash: &key_hash,
            server: (!self.no_server).then_some(&WORLD.server),
        };
        let number = (!self.no_number).then(EnterpriseNumber::example);
        check(octets, &self.stored(), &asked, number, date(self.now))
    }
}

/// The hash that names a signed root.
fn hash_of_root(signed: &[u8]) -> [u8; 32] {
    tree_model::body_hash(&signed[..signed.len() - tree_model::SIGNATURE_LEN])
}

fn is_in_force(der: &[u8], now: i64) -> bool {
    let certificate = Certificate::decode(der).expect("made here");
    certificate.validity().contains(date(now))
}

/// Whether what the node remembers lets it take this state.
fn follows(asker: &Asker, state: usize) -> bool {
    let Some(at) = asker.remembers.filter(|_| !asker.raised) else {
        return true;
    };
    let (old, new) = (&WORLD.states[at], &WORLD.states[state]);
    if new.generation > old.generation {
        return true;
    }
    !asker.forked && (at == state || old.epoch < new.epoch)
}

/// The proofs that an answer needs, by their places in a state's own
/// answer: the realm's record, the CA's certificate, the server's and its
/// node's record, the node's own and its record.
fn needed(asker: &Asker) -> &'static [usize] {
    match asker.no_server {
        false => &[0, 1, 2, 3, 4, 5],
        true => &[0, 1, 4, 5],
    }
}

/// The number of the tree's key that a signed root says it is under, whether
/// or not its signature is good.
fn claimed_number(signed: &[u8]) -> Option<u32> {
    let is_long = signed.len() >= 193 + tree_model::SIGNATURE_LEN;
    let is_root = is_long && signed.starts_with(b"ASPISTRT\x00\x01");
    is_root.then(|| tree_model::Body::read(signed).0.generation)
}

/// What is wrong with an answer: the refusals that it may have, or none if it
/// is good.
fn faults(octets: &[u8], asker: &Asker) -> Vec<Bad> {
    let states = &WORLD.states;
    let answer = Answer::read(octets).filter(|_| octets.len() <= ANSWER_MAX);
    let Some(answer) = answer else {
        return vec![Bad::Wrong];
    };
    let good = &states[0].answer.parts;
    if answer.parts[ROOT] != good[ROOT] || asker.alien != [false; 2] {
        return vec![Bad::OtherRealm];
    }
    let is_own = answer.parts[LEAF] == good[LEAF] && !asker.other[1];
    // Whatever else is wrong, a certificate for this key that isn't in force
    // says that the date is. One that was changed still names the key, or
    // doesn't.
    let is_known = states[0].answer.parts[LEAF] == answer.parts[LEAF]
        || answer.parts[LEAF].is_empty()
        || answer.parts[LEAF] == WORLD.server_leaf;
    let wrong: &[Bad] = if is_own {
        match asker.now {
            TODAY => &[Bad::Wrong],
            _ => &[Bad::Dates],
        }
    } else if is_known {
        &[Bad::Wrong]
    } else {
        &[Bad::Wrong, Bad::Dates]
    };
    let ended = is_own && asker.now > TODAY + 7 * DAY;
    let signed = states
        .iter()
        .position(|state| state.answer.parts[SIGNED] == answer.parts[SIGNED]);
    // An older signed root than the key's certificate shows as an old key too.
    let tree = states
        .iter()
        .find(|state| state.answer.parts[TREE] == answer.parts[TREE]);
    let least = tree
        .map_or(0, |state| state.generation)
        .max(asker.key_number());
    // One that was changed is refused by the number that it claims, before its
    // signature is checked. Either way it is refused.
    let claimed = match signed {
        Some(at) => Some(states[at].generation),
        None => claimed_number(&answer.parts[SIGNED]),
    };
    // So does an older key's certificate beside a newer signed root.
    let old = claimed.is_some_and(|number| number < least)
        || tree.is_some_and(|state| state.generation < asker.key_number());

    let sound = signed.is_some_and(|at| {
        let state = &states[at];
        let known = asker.remembers.map(|at| &states[at]);
        // What was accepted before isn't held to its dates again.
        let tree = &answer.parts[TREE];
        let tree_is_known = known.is_some_and(|k| !asker.raised && k.answer.parts[TREE] == *tree);
        let tree_is_good = *tree == state.answer.parts[TREE]
            && !asker.no_number
            && (tree_is_known || is_in_force(tree, asker.now));
        let crl = states
            .iter()
            .find(|s| s.answer.parts[CRL] == answer.parts[CRL]);
        let crl_is_good = crl.is_some_and(|crl| {
            let first = known.map_or(0, |known| known.crl_number);
            let days = (asker.now - TODAY) / DAY;
            crl.crl_number > first && (0..365).contains(&days) || crl.crl_number == first
        });
        let proofs = needed(asker).iter().all(|which| {
            let own = &state.answer.proofs[*which];
            answer.proof(&own.0) == Some(own)
        });
        follows(asker, at)
            && tree_is_good
            && crl_is_good
            && proofs
            && state.active
            && (state.server || asker.no_server)
            && answer.parts[CA] == good[CA]
            && is_own
            && !asker.other[0]
    });
    match (sound, old, ended) {
        (true, false, false) if asker.now >= TODAY => return Vec::new(),
        // Only the node's own certificate has ended.
        (true, false, true) if asker.now < TODAY + 1_000 * DAY => return vec![Bad::Ended],
        (true, true, false) => return vec![Bad::OldKeyNumber],
        _ => {}
    }
    // More than one thing is wrong, and what is found first isn't said here.
    let more = [(old, Bad::OldKeyNumber), (ended, Bad::Ended)];
    let more = more.into_iter().filter(|(is_so, _)| *is_so);
    wrong
        .iter()
        .copied()
        .chain(more.map(|(_, bad)| bad))
        .collect()
}

/// An answer gets the result that it must, and one that is good says what the
/// realm says.
pub fn check_answer(octets: &[u8], asker: &Asker, got: &Result<Checked, Bad>) {
    let may = faults(octets, asker);
    let checked = match got {
        Ok(checked) => checked,
        Err(bad) => {
            assert!(may.contains(bad), "{bad:?}, not {may:?}");
            return;
        }
    };
    assert!(may.is_empty(), "an answer that was taken: {may:?}");
    let answer = Answer::read(octets).expect("a good answer");
    let state = WORLD
        .states
        .iter()
        .find(|state| state.answer.parts[SIGNED] == answer.parts[SIGNED])
        .expect("a good answer");
    assert!(checked.certificate == answer.parts[LEAF], "the certificate");
    assert!(checked.ca_certificate == answer.parts[CA], "the CA's");
    let crl_number = WORLD
        .states
        .iter()
        .find(|state| state.answer.parts[CRL] == answer.parts[CRL])
        .map(|state| state.crl_number);
    let known = stored::Realm {
        id: MADE.ids.realm,
        root_certificate: answer.parts[ROOT].clone(),
        key_number: state.generation,
        crl_number: crl_number.expect("a good answer"),
        tree_certificate: Some(sha3(&answer.parts[TREE])),
        root: Some((state.epoch, hash_of_root(&answer.parts[SIGNED]))),
        forked: false,
        staleness_s: 600,
        emergency: state.emergency.clone(),
        // By the realm's own record, also if nobody showed a certificate.
        registry: Some(MADE.ids.node),
    };
    assert_eq!(checked.realm, known, "what the node knows of its realm");
}

/// The three certificates that a server shows are taken exactly if they are a
/// node's, the CA's and the root's of the realm that a person named, and none
/// has ended.
pub fn check_chain(answer: &Answer, asker: &Asker, got: Result<ObjectId, Bad>) {
    let parts = &answer.parts;
    let good = &WORLD.states[0].answer.parts;
    let realm = parts[ROOT] == good[ROOT] && asker.alien == [false; 2];
    let node = if parts[LEAF] == good[LEAF] {
        Some(WORLD.node)
    } else {
        (parts[LEAF] == WORLD.server_leaf).then_some(MADE.ids.node)
    };
    let node = node.filter(|_| parts[CA] == good[CA]);
    let is_right = match node {
        _ if !realm => got == Err(Bad::OtherRealm),
        Some(node) if is_in_force(&parts[LEAF], asker.now) => got == Ok(node),
        Some(_) => got == Err(Bad::Dates),
        // Which of the two is found first depends on what is wrong.
        None => matches!(got, Err(Bad::Wrong | Bad::Dates)),
    };
    assert!(is_right, "a server's certificates: {got:?}");
}

fn answer_run(octets: &[u8], asker: &Asker) -> Vec<&'static str> {
    let got = asker.check(octets);
    check_answer(octets, asker, &got);
    let mut kinds = match &got {
        Ok(_) if asker.remembers.is_some() => vec!["answer", "answer-to-a-member"],
        Ok(_) => vec!["answer"],
        Err(bad) => vec![bad_kind(*bad)],
    };
    if let Ok(checked) = &got {
        if asker.no_server {
            kinds.push("no-server");
        }
        if checked.realm.emergency.is_some() {
            kinds.push("emergency-key");
        }
    }
    let Some(answer) = Answer::read(octets) else {
        return kinds;
    };
    let chain = Chain {
        leaf: answer.parts[LEAF].clone(),
        ca: answer.parts[CA].clone(),
        root: answer.parts[ROOT].clone(),
    };
    let stored = asker.stored();
    let (domain, fingerprint) = (&stored.domain, &stored.fingerprint);
    let server = check_server(&chain, domain, fingerprint, date(asker.now));
    let server = server.map(|server| server.node);
    check_chain(&answer, asker, server);
    assert_eq!(
        is_root(&chain.root, domain, fingerprint),
        server != Err(Bad::OtherRealm),
        "whether it is the realm's root"
    );
    kinds.push(if server.is_ok() { "server" } else { "no-node" });
    kinds
}

// ---- Descriptions ---------------------------------------------------------------

/// The description's octets. What is missing is 0.
struct Picks<'a>(&'a [u8]);

impl Picks<'_> {
    fn next(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }

    /// Changes one octet of `octets`, if the last of the four says how.
    fn flip(&mut self, octets: &mut [u8]) {
        let at = [0, self.next(), self.next(), self.next()];
        let (at, how) = (u32::from_be_bytes(at) as usize, self.next());
        if !octets.is_empty() {
            let at = at % octets.len();
            octets[at] ^= how;
        }
    }
}

/// The node `workload` asks for its key `spare`, and had the key `peer`.
fn good_request() -> Request {
    described(&mut Picks(&[0, 0, 0, 1]))
}

/// A request, from these octets:
///
/// 1. the genesis certificate: by the second genesis key (1), for the second
///    new key (2), of the other realm (4), signed by another key (8), and the
///    request has the other genesis key (16);
/// 2. the signing request: for the second new key (1), signed by another key
///    (2); and what the new key says of the CA: signed by another key (4), for
///    another node's CA (8), under the statement's context (16), of another
///    node (32);
/// 3. the genesis key that the statement names as the earlier node (1), the
///    present one (2), the other new key (4), the other realm (8), the second
///    of the earlier keys (16), another key shown than the one that signed
///    (32), another context (64);
/// 4. whether there is a statement;
/// 5. how many addresses, up to 5, and the last has no port (8);
/// 6. how often the node has started, and whether that is counted, by its
///    lowest bit.
fn described(picks: &mut Picks<'_>) -> Request {
    let [vouched, asked, said, has, places, boots] = std::array::from_fn(|_| picks.next());
    let bit = |octet: u8, n: u8| usize::from(octet >> n & 1);
    let (genesis, new) = (GENESIS[bit(vouched, 0)], NEW[bit(vouched, 1)]);
    let by = [genesis, "tree"][bit(vouched, 3)];
    let own = NEW[bit(asked, 0)];
    let signer = BEFORE[bit(said, 4)];
    let earlier = (has & 1 != 0).then(|| {
        let earlier = GENESIS[bit(vouched, 0) ^ bit(said, 0)];
        let present = GENESIS[bit(vouched, 0) ^ bit(said, 1)];
        let key = NEW[bit(vouched, 1) ^ bit(said, 2)];
        let other = (vouched >> 2 ^ said >> 3) & 1 != 0;
        let statement = statement(earlier, present, key, other).write();
        let context = [CONTEXT, b""][bit(said, 6)];
        Shown {
            signature: sign(&statement, context, signer),
            public_key: public([signer, "tree"][bit(said, 5)]),
            statement,
        }
    });
    let mut addresses: Vec<_> = (0..places % 8 % 6)
        .map(|n| ([0xfd ^ n; 16], 853 + u16::from(n)))
        .collect();
    if let Some(last) = addresses.last_mut().filter(|_| places & 8 != 0) {
        last.1 = 0;
    }
    Request {
        genesis_key: public(GENESIS[bit(vouched, 0) ^ bit(vouched, 4)]),
        genesis_certificate: vouch(genesis, new, vouched & 4 != 0, by),
        signing_request: ask(own, [own, "tree"][bit(asked, 1)]),
        asking: said_to(
            CAS[bit(asked, 3)],
            GENESIS[bit(vouched, 0) ^ bit(asked, 5)],
            new,
            [ASKING, CONTEXT][bit(asked, 4)],
            [new, "tree"][bit(asked, 2)],
        ),
        boots: boots.into(),
        counted: boots & 1 != 0,
        addresses,
        earlier,
    }
}

/// An answer, from these octets:
///
/// 1. the state of the realm that it is of;
/// 2. to 7. for each part, 0 for that state's, 1 to 5 for the one of another
///    state, 6 for none, and 7 for another certificate of the realm;
/// 8. the state that the proofs are of, in the same way;
/// 9. the proofs that are left out, by their bits;
/// 10. the proofs in the opposite order (1), or the first one twice (2).
fn described_answer(picks: &mut Picks<'_>) -> Answer {
    let states = &WORLD.states;
    let base = usize::from(picks.next()) % STATES;
    let state = |pick: u8| match pick {
        0 => base,
        other => usize::from(other - 1) % STATES,
    };
    let mut answer = Answer::default();
    for (n, part) in answer.parts.iter_mut().enumerate() {
        *part = match picks.next() % 8 {
            6 => Vec::new(),
            7 if n == LEAF => WORLD.server_leaf.clone(),
            7 if n == SIGNED => WORLD.server_leaf[..3_898].to_vec(),
            7 => MADE.https_ca.as_der().to_vec(),
            pick => states[state(pick)].answer.parts[n].clone(),
        };
    }
    let proofs = &states[state(picks.next() % 6)].answer.proofs;
    let (without, order) = (picks.next(), picks.next());
    answer.proofs = proofs
        .iter()
        .enumerate()
        .filter(|(n, _)| without >> n & 1 == 0)
        .map(|(_, proof)| proof.clone())
        .collect();
    if order & 1 != 0 {
        answer.proofs.reverse();
    }
    if let Some(first) = answer.proofs.first().cloned().filter(|_| order & 2 != 0) {
        answer.proofs.push(first);
    }
    answer
}

// ---- The entry ---------------------------------------------------------------------

/// `ca-request`'s entry. The first octet, modulo 5, says what the rest is:
///
/// - 0: how a request is read, and a request;
/// - 1: a statement;
/// - 2: what the node knows ([`Asker`]), in three octets, and an answer;
/// - 3: how a request is read, and a description of one;
/// - 4: what the node knows, and a description of an answer.
///
/// After a description comes how many KiB a field that nobody knows has, and
/// then which octet is changed, in three, and how.
pub fn ca_request(data: &[u8]) {
    ca_run(data);
}

pub fn ca_kinds(data: &[u8]) -> Vec<&'static str> {
    ca_run(data)
}

/// What an input is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Case {
    Request(Vec<u8>, Desk),
    Statement(Vec<u8>),
    Answer(Vec<u8>, Asker),
}

impl Case {
    pub fn read(data: &[u8]) -> Self {
        let mut picks = Picks(data);
        let mode = picks.next() % 5;
        if mode == 1 {
            return Self::Statement(picks.0.to_vec());
        }
        if mode % 3 == 0 {
            let desk = desk(picks.next());
            if mode == 0 {
                return Self::Request(picks.0.to_vec(), desk);
            }
            let request = described(&mut picks);
            let mut octets = request.write(usize::from(picks.next()) * KIB);
            picks.flip(&mut octets);
            return Self::Request(octets, desk);
        }
        let asker = Asker::read(std::array::from_fn(|_| picks.next()));
        if mode == 2 {
            return Self::Answer(picks.0.to_vec(), asker);
        }
        let answer = described_answer(&mut picks);
        let mut octets = answer.write(usize::from(picks.next()) * KIB);
        picks.flip(&mut octets);
        Self::Answer(octets, asker)
    }
}

fn ca_run(data: &[u8]) -> Vec<&'static str> {
    match Case::read(data) {
        Case::Request(octets, desk) => request_run(&octets, desk),
        Case::Statement(octets) => statement_run(&octets),
        Case::Answer(octets, asker) => answer_run(&octets, &asker),
    }
}

/// A good request, for the tests of the oracle.
pub fn good_request_octets() -> Vec<u8> {
    good_request().write(0)
}

/// The realm's answer in its state `at`, for the tests of the oracle.
pub fn good_answer_octets(at: usize) -> Vec<u8> {
    WORLD.states[at].answer.write(0)
}

/// The seeds: a request, a statement and an answer whole, and the
/// descriptions of good ones and of each thing that can be wrong.
pub fn ca_seeds() -> Seeds {
    let mut out: Seeds = vec![("empty".into(), Vec::new())];
    let mut push = |name: &str, octets: Vec<u8>| out.push((name.into(), octets));
    let (request, answer) = (good_request_octets(), good_answer_octets(2));
    let said = statement(GENESIS[1], GENESIS[0], NEW[0], false).write();
    push("request", [&[0, 0], &request[..]].concat());
    push(
        "request-cut",
        [&[0, 0], &request[..request.len() - 1]].concat(),
    );
    push("statement", [&[1], &said[..]].concat());
    push("statement-long", [&[1], &said[..], &[0]].concat());
    push("statement-version", put(&[&[1], &said[..]].concat(), 2, 2));
    push("answer", [&[2, 0, 0, 0], &answer[..]].concat());
    push(
        "answer-cut",
        [&[2, 0, 0, 0], &answer[..answer.len() - 1]].concat(),
    );

    // The desk, then the description's six octets, the padding and the change.
    let requests: &[(&str, &[u8])] = &[
        ("good", &[0]),
        ("earlier", &[0, 0, 0, 0, 1, 4, 7]),
        ("former-node", &[0, 0, 0, 1, 1, 1, 8]),
        ("no-date", &[1]),
        ("late", &[2]),
        ("early", &[3]),
        ("other-realm", &[4, 4, 0, 0, 1]),
        ("wrong-realm", &[4]),
        ("founder", &[0, 1, 0, 0, 1]),
        ("second-key", &[0, 2, 1, 0x10, 1]),
        ("genesis-signer", &[0, 8]),
        ("genesis-key", &[0, 16]),
        ("other-key", &[0, 0, 1]),
        ("not-its-own", &[0, 0, 2]),
        ("asking-signer", &[0, 0, 4]),
        ("asking-another", &[0, 0, 8]),
        ("asking-context", &[0, 0, 16]),
        ("asking-node", &[0, 0, 32]),
        ("elsewhere", &[8]),
        ("elsewhere-good", &[8, 0, 8]),
        ("said-present", &[0, 0, 0, 2, 1]),
        ("said-key", &[0, 0, 0, 4, 1]),
        ("said-realm", &[0, 0, 0, 8, 1]),
        ("said-shown", &[0, 0, 0, 32, 1]),
        ("said-context", &[0, 0, 0, 64, 1]),
        ("addresses", &[0, 0, 0, 0, 0, 4]),
        ("addresses-five", &[0, 0, 0, 0, 0, 5]),
        ("no-port", &[0, 0, 0, 0, 0, 10]),
        ("unknown-field", &[0, 0, 0, 0, 0, 0, 0, 1]),
        ("too-long", &[0, 0, 0, 0, 1, 0, 0, 20]),
        ("changed", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 1]),
    ];
    for (name, how) in requests {
        push(&format!("ask-{name}"), [&[3], *how].concat());
    }

    // What the node knows, then the description's ten octets, the padding and
    // the change.
    let answers: &[(&str, &[u8])] = &[
        ("good", &[0, 0, 0]),
        ("emergency", &[0, 0, 0, 1]),
        ("repaired", &[0, 0, 0, 2]),
        ("suspended", &[0, 0, 0, 3]),
        ("server-gone", &[0, 0, 0, 4]),
        ("server-unasked", &[0, 1, 0, 4]),
        ("again", &[1, 0, 0, 0]),
        ("next-root", &[1, 0, 0, 1]),
        ("next-key", &[2, 1, 0, 2]),
        ("older-root", &[2, 0, 0, 0]),
        ("other-history", &[5, 1, 0, 3]),
        ("old-key", &[3, 0, 0, 1]),
        ("raised", &[8, 0, 0, 0]),
        ("raised-repaired", &[10, 0, 0, 2]),
        ("forked", &[65, 0, 0, 0]),
        ("forked-repaired", &[66, 0, 0, 2]),
        ("fingerprint", &[16, 0, 0]),
        ("domain", &[32, 0, 0]),
        ("other-node", &[0, 2, 0]),
        ("other-key", &[0, 4, 0]),
        ("no-number", &[0, 8, 0]),
        ("ended", &[0, 0, 1]),
        ("early", &[0, 0, 2]),
        ("all-ended", &[0, 0, 3]),
        ("ended-member", &[1, 0, 3]),
        ("ended-old-key", &[5, 1, 3]),
        ("early-other-node", &[0, 2, 2]),
        ("leaf-server", &[0, 0, 0, 0, 7]),
        ("leaf-none", &[0, 0, 0, 0, 6]),
        ("ca-other", &[0, 0, 0, 0, 0, 7]),
        ("root-other", &[0, 0, 0, 0, 0, 0, 7]),
        ("tree-newer", &[0, 0, 0, 0, 0, 0, 0, 3]),
        ("tree-older", &[3, 0, 0, 2, 0, 0, 0, 1]),
        ("crl-newer", &[0, 0, 0, 0, 0, 0, 0, 0, 3]),
        ("crl-older", &[3, 0, 0, 2, 0, 0, 0, 0, 1]),
        ("signed-other", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 7]),
        ("proofs-newer", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        ("proofs-less", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20]),
        ("proofs-turned", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ("proofs-seven", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        ("proofs-twice", &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 2]),
        ("padded", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100]),
        ("too-long", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 190]),
        (
            "changed",
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 1],
        ),
    ];
    for (name, how) in answers {
        push(&format!("answer-{name}"), [&[4], *how].concat());
    }
    out
}

/// `octets` with the octet at `at` set.
fn put(octets: &[u8], at: usize, to: u8) -> Vec<u8> {
    let mut out = octets.to_vec();
    out[at] = to;
    out
}
