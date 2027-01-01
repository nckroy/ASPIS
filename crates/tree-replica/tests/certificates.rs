// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What C29 asks about a peer. The certificates are aspis-x509's golden ones,
//! so the questions are those that a real path leaves open.

mod common;

use aspis_crypto::hash::sha3_256;
use aspis_object_id::ObjectId;
use aspis_tree::{
    Key, Path,
    key::{IssuerPart, expiry_week},
    record::{self, Date, Entry, PrincipalKind, PrincipalRecord, PrincipalState, profile},
};
use aspis_tree_replica::{
    Certificates, Next, Pins, Problem, Roots, Seen, Time,
    certificates::{STARTS, Status},
    source::Refused,
};
use aspis_x509::{
    CaName, Certificate, EnterpriseNumber, PathError, TrustAnchor, UnixTime,
    path::{self, Lookup, NeedsTree, Purpose, TreeStatus, TreeStatuses, validate},
};
use common::{
    SECOND, at,
    authz::{model::KEYS, papers::*, records::*},
    model::*,
    papers::Papers,
};
use idl_rt::view::{Array, Seq, Unknown};

macro_rules! golden {
    ($name:literal) => {
        Certificate::decode(include_bytes!(concat!("../../x509/tests/data/", $name))).unwrap()
    };
}

/// A node's certificate, its CA's, and what the path asks.
struct Peer {
    rpc: Certificate,
    node: Certificate,
    path: NeedsTree,
}

impl Peer {
    fn new() -> Self {
        let (rpc, node) = (golden!("rpc-ca.cer"), golden!("node.cer"));
        let root = Certificate::decode(ROOT_CER).unwrap();
        let anchor = TrustAnchor::from_root(&root, &domain()).unwrap();
        let now = UnixTime::new(MADE).unwrap();
        let cas = [rpc.as_der()];
        let path = validate(&node, &cas, &anchor, &domain(), Purpose::RpcNode, now).unwrap();
        Self { rpc, node, path }
    }

    fn principal(&self) -> ObjectId {
        *self.path.lookup().principal.unwrap()
    }
}

/// The CA is an object, whose ID its certificate's record names.
fn rpc_ca() -> ObjectId {
    object(700)
}

fn place(issuer: &ObjectId, certificate: &Certificate) -> Path {
    let end = certificate.validity().not_after().seconds();
    let key = Key::Certificate {
        issuer: IssuerPart::of(issuer),
        week: expiry_week(end).unwrap(),
        serial: certificate.serial().as_octets().try_into().unwrap(),
    };
    key.path()
}

/// What differs from a right record.
#[derive(Clone, Copy)]
struct Listing {
    issuer: ObjectId,
    principal: ObjectId,
    signed: [u8; 32],
    profile: u8,
}

fn record_of(certificate: &Certificate, of: &Listing) -> Vec<u8> {
    let key = sha3_256(certificate.public_key_octets());
    let date = |time: UnixTime| Date {
        seconds: time.seconds(),
        nanos: 0,
    };
    record::encode(&Entry::Certificate(record::Certificate {
        issuer: of.issuer.octets(),
        serial: Array(Seq::Slice(certificate.serial().as_octets())),
        principal: of.principal.octets(),
        key: Array(Seq::Slice(&key)),
        signed_part: Array(Seq::Slice(&of.signed)),
        not_before: date(certificate.validity().not_before()),
        not_after: date(certificate.validity().not_after()),
        profile: of.profile,
        unknown_: Unknown::default(),
    }))
    .unwrap()
}

/// Where aspis-x509's list of keys has the node's genesis key.
const GENESIS: usize = 4;

fn node_record(id: &ObjectId, state: PrincipalState) -> Vec<u8> {
    // A node's ID comes from its genesis key, and the record is refused
    // without it.
    let genesis = KEYS[GENESIS].verifying_key().to_bytes();
    record::encode(&Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind: PrincipalKind::NODE,
        state,
        groups: Seq::default(),
        issuer: None,
        genesis_key: Some(genesis[..].into()),
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    }))
    .unwrap()
}

fn service_record(id: &ObjectId) -> Vec<u8> {
    record::encode(&Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind: PrincipalKind::SERVICE,
        state: PrincipalState::ACTIVE,
        groups: Seq::default(),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    }))
    .unwrap()
}

/// The three records that make the peer good.
struct Right {
    ca: (Path, Vec<u8>),
    leaf: (Path, Vec<u8>),
    principal: (Path, Vec<u8>),
}

fn right(peer: &Peer) -> Right {
    let node = peer.principal();
    let ca = Listing {
        issuer: realm(),
        principal: rpc_ca(),
        signed: peer.rpc.tbs_hash(),
        profile: profile::RPC_CA,
    };
    let leaf = Listing {
        issuer: rpc_ca(),
        principal: node,
        signed: peer.node.tbs_hash(),
        profile: profile::NODE,
    };
    let path = Key::Principal(node).path();
    Right {
        ca: (place(&realm(), &peer.rpc), record_of(&peer.rpc, &ca)),
        leaf: (place(&rpc_ca(), &peer.node), record_of(&peer.node, &leaf)),
        principal: (path, node_record(&node, PrincipalState::ACTIVE)),
    }
}

fn put((path, record): &(Path, Vec<u8>)) -> Ask {
    Ask::put(*path, record.clone(), None)
}

fn listed(peer: &Peer) -> Model {
    let model = Model::new(Papers::first());
    let right = right(peer);
    let all = [&right.ca, &right.leaf, &right.principal].map(put);
    model.at().make(&Asks::new(all));
    model
}

fn asker(model: &Model) -> Certificates<Model> {
    let pins = Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen: Seen::default(),
    };
    let number = Some(EnterpriseNumber::example());
    Certificates::new(Roots::new(model.clone(), number, &pins, 1).unwrap(), 1)
}

#[track_caller]
fn ask(asker: &mut Certificates<Model>, peer: &Peer, now: Time) -> Status {
    asker.ask(&peer.path.lookup(), now).unwrap()
}

const fn both(ca: TreeStatus, leaf: TreeStatus) -> TreeStatuses {
    TreeStatuses { ca, leaf }
}

use TreeStatus::{Listed, NotListed, Revoked};

#[test]
fn a_peer_whose_records_are_there_is_accepted() {
    let peer = Peer::new();
    let model = listed(&peer);
    let mut asker = asker(&model);
    let status = ask(&mut asker, &peer, at(5));
    assert_eq!(status.statuses, both(Listed, Listed));
    assert_eq!((status.epoch, status.stands_until), (2, at(605)));
    // Three calls for the root and its papers, then the realm's record and
    // three proofs.
    let prove = [Call::Prove; 4];
    assert!(model.calls().ends_with(&prove));
    assert_eq!(model.calls().len(), 7);
    // The next peer takes three.
    model.all_well();
    ask(&mut asker, &peer, at(20));
    assert_eq!(model.calls(), prove[1..]);
    assert!(peer.path.resolve(status.statuses).is_ok());
}

/// Each status for the CA, for the leaf and for the principal.
#[test]
fn each_record_that_is_missing_or_revoked_refuses_the_peer() {
    let peer = Peer::new();
    let (ca, leaf, principal) = {
        let right = right(&peer);
        (right.ca, right.leaf, right.principal)
    };
    let revoke = |path: &Path, octets: usize| Ask::Revoke(path.octets()[..octets].to_vec());
    let suspended = node_record(&peer.principal(), PrincipalState::SUSPENDED);
    let cases: [(&str, Ask, TreeStatuses, PathError); 9] = [
        (
            "no CA",
            Ask::delete(ca.0, &ca.1),
            both(NotListed, NotListed),
            PathError::CaNotListed,
        ),
        (
            "CA revoked",
            revoke(&ca.0, 33),
            both(Revoked, NotListed),
            PathError::CaRevoked,
        ),
        (
            "all of the root's",
            revoke(&issuer_path(realm()), 13),
            both(Revoked, NotListed),
            PathError::CaRevoked,
        ),
        (
            "no leaf",
            Ask::delete(leaf.0, &leaf.1),
            both(Listed, NotListed),
            PathError::NotListed,
        ),
        (
            "leaf revoked",
            revoke(&leaf.0, 33),
            both(Listed, Revoked),
            PathError::Revoked,
        ),
        (
            "all of the CA's",
            revoke(&issuer_path(rpc_ca()), 13),
            both(Listed, Revoked),
            PathError::Revoked,
        ),
        (
            "no principal",
            Ask::delete(principal.0, &principal.1),
            both(Listed, NotListed),
            PathError::NotListed,
        ),
        (
            "principal revoked",
            revoke(&principal.0, 33),
            both(Listed, Revoked),
            PathError::Revoked,
        ),
        (
            "principal suspended",
            Ask::put(principal.0, suspended, Some(principal.1.clone())),
            both(Listed, NotListed),
            PathError::NotListed,
        ),
    ];
    for (name, change, statuses, error) in cases {
        let model = listed(&peer);
        let mut asker = asker(&model);
        assert_eq!(ask(&mut asker, &peer, at(5)).statuses, both(Listed, Listed));
        model.at().make(&Asks::new([change]));
        asker.changed();
        let status = ask(&mut asker, &peer, at(6));
        assert_eq!((status.statuses, status.epoch), (statuses, 3), "{name}");
        let path = Peer::new().path;
        assert_eq!(path.resolve(status.statuses).err(), Some(error), "{name}");
    }
}

/// A record at the certificate's place that is of something else.
#[test]
fn a_record_of_another_certificate_lists_nothing() {
    let peer = Peer::new();
    let node = peer.principal();
    let good = Listing {
        issuer: rpc_ca(),
        principal: node,
        signed: peer.node.tbs_hash(),
        profile: profile::NODE,
    };
    let other_content = Listing {
        signed: [7; 32],
        ..good
    };
    let other_principal = Listing {
        principal: person(3),
        ..good
    };
    for listing in [other_content, other_principal] {
        let model = Model::new(Papers::first());
        let right = right(&peer);
        let leaf = (right.leaf.0, record_of(&peer.node, &listing));
        let active = (person_path(3), person_record(3, true));
        let mut set = [&right.ca, &leaf, &right.principal, &active]
            .map(put)
            .to_vec();
        set.sort_by_key(|ask| match ask {
            Ask::Put { path, .. } => *path,
            _ => unreachable!(),
        });
        model.at().make(&Asks::new(set));
        let status = ask(&mut asker(&model), &peer, at(5));
        assert_eq!(status.statuses, both(Listed, NotListed));
    }
    // The same for the CA's.
    let model = Model::new(Papers::first());
    let right = right(&peer);
    let listing = Listing {
        issuer: realm(),
        principal: rpc_ca(),
        signed: [7; 32],
        profile: profile::RPC_CA,
    };
    let ca = (right.ca.0, record_of(&peer.rpc, &listing));
    model
        .at()
        .make(&Asks::new([&ca, &right.leaf, &right.principal].map(put)));
    let status = ask(&mut asker(&model), &peer, at(5));
    assert_eq!(status.statuses, both(NotListed, NotListed));
}

/// A record lists a certificate for what it says, and for nothing else. Each
/// of the nine profiles, 0, and those that nobody has numbered.
#[test]
fn a_record_with_another_profile_lists_nothing() {
    let peer = Peer::new();
    let (ca, leaf) = (
        Listing {
            issuer: realm(),
            principal: rpc_ca(),
            signed: peer.rpc.tbs_hash(),
            profile: profile::RPC_CA,
        },
        Listing {
            issuer: rpc_ca(),
            principal: peer.principal(),
            signed: peer.node.tbs_hash(),
            profile: profile::NODE,
        },
    );
    let right = right(&peer);
    let status = |of_ca: u8, of_leaf: u8| {
        let model = Model::new(Papers::first());
        let ca = Listing {
            profile: of_ca,
            ..ca
        };
        let leaf = Listing {
            profile: of_leaf,
            ..leaf
        };
        let ca = (right.ca.0, record_of(&peer.rpc, &ca));
        let leaf = (right.leaf.0, record_of(&peer.node, &leaf));
        let all = [&ca, &leaf, &right.principal].map(put);
        model.at().make(&Asks::new(all));
        ask(&mut asker(&model), &peer, at(5)).statuses
    };
    for number in (0..=12).chain([255]) {
        let of_ca = number == 2;
        let want = if of_ca {
            both(Listed, Listed)
        } else {
            both(NotListed, NotListed)
        };
        assert_eq!(status(number, profile::NODE), want, "the CA's: {number}");
        let want = if number == 6 { Listed } else { NotListed };
        let got = status(profile::RPC_CA, number);
        assert_eq!(got, both(Listed, want), "the node's: {number}");
    }
}

/// The records of a workload's certificate and of an HTTPS server's, and of a
/// CA that isn't of this realm, by the numbers of ADR 0083.
#[test]
fn each_use_has_its_profiles() {
    let of = |name: &str| {
        let path = format!("{}/../x509/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
        Certificate::decode(&std::fs::read(path).unwrap()).unwrap()
    };
    let root = Certificate::decode(ROOT_CER).unwrap();
    let anchor = TrustAnchor::from_root(&root, &domain()).unwrap();
    let now = UnixTime::new(MADE).unwrap();
    let https = Purpose::HttpsServer {
        host: "www.realm.test",
    };
    for (leaf, ca, purpose, profiles) in [
        ("workload.cer", "rpc-ca.cer", Purpose::Workload, (2, 7)),
        ("server.cer", "https-ca.cer", https, (3, 8)),
    ] {
        let (leaf, ca) = (of(leaf), of(ca));
        let path = validate(&leaf, &[ca.as_der()], &anchor, &domain(), purpose, now).unwrap();
        let named = path.lookup().principal.copied();
        let by = object(701);
        for (number, want) in (0..=12).map(|n| (n, n == profiles.1)) {
            let model = Model::new(Papers::first());
            let ca_record = Listing {
                issuer: realm(),
                principal: by,
                signed: ca.tbs_hash(),
                profile: profiles.0,
            };
            let leaf_record = Listing {
                issuer: by,
                principal: named.unwrap_or(person(0)),
                signed: leaf.tbs_hash(),
                profile: number,
            };
            let mut set = vec![
                put(&(place(&realm(), &ca), record_of(&ca, &ca_record))),
                put(&(place(&by, &leaf), record_of(&leaf, &leaf_record))),
            ];
            // A workload is a principal, and so must be there and active.
            if let Some(id) = named {
                set.push(Ask::put(
                    Key::Principal(id).path(),
                    service_record(&id),
                    None,
                ));
            }
            model.at().make(&Asks::new(set));
            let status = asker(&model).ask(&path.lookup(), at(5)).unwrap();
            let want = if want { Listed } else { NotListed };
            assert_eq!(status.statuses, both(Listed, want), "{purpose:?}: {number}");
        }
    }
}

/// The CA of another realm has a profile of its own, whatever its nodes ask.
/// This realm's tree says nothing of those.
#[test]
fn the_ca_of_another_realm_is_listed_as_one() {
    let cross = golden!("cross.cer");
    let root = Certificate::decode(ROOT_CER).unwrap();
    let anchor = TrustAnchor::from_root(&root, &domain()).unwrap();
    let theirs = CaName::parse(cross.subject()).unwrap();
    assert_ne!(*theirs.realm(), domain());
    let peer = Peer::new();
    let hash = cross.tbs_hash();
    let own = peer.path.lookup();
    let lookup = Lookup {
        ca: path::Listing {
            issuer: anchor.name(),
            issuer_key: anchor.key_id(),
            serial: cross.serial(),
            not_after: cross.validity().not_after(),
            tbs_hash: &hash,
        },
        leaf: path::Listing {
            issuer: &theirs,
            ..own.leaf
        },
        ..own
    };
    for number in (0..=12).chain([255]) {
        let listing = Listing {
            issuer: realm(),
            principal: rpc_ca(),
            signed: hash,
            profile: number,
        };
        let model = Model::new(Papers::first());
        let record = (place(&realm(), &cross), record_of(&cross, &listing));
        model.at().make(&Asks::new([put(&record)]));
        let ca = if number == 9 { Listed } else { NotListed };
        let status = asker(&model).ask(&lookup, at(5)).unwrap();
        assert_eq!(status.statuses, both(ca, NotListed), "{number}");
    }
}

/// One answer never mixes two epochs. If they always move, there is none.
#[test]
fn an_epoch_that_moves_between_two_proofs_begins_the_answer_anew() {
    let peer = Peer::new();
    let model = listed(&peer);
    let mut asker = asker(&model);
    ask(&mut asker, &peer, at(5));
    // The leaf is revoked after the CA's record was proven.
    let gone = Ask::Revoke(right(&peer).leaf.0.octets().to_vec());
    let gone = Asks::new([gone]);
    model.hook(move |s, number, _| {
        if number == 1 {
            s.make(&gone);
        }
        Fate::Well
    });
    let status = ask(&mut asker, &peer, at(6));
    assert_eq!((status.statuses, status.epoch), (both(Listed, Revoked), 3));
    use Call::{Newest, Prove};
    // One proof, one of another epoch, the new root with its realm's record,
    // and two proofs.
    assert_eq!(model.calls(), [Prove, Prove, Newest, Prove, Prove, Prove]);

    let mut n = 10;
    model.hook(move |s, _, call| {
        if call == Call::Prove {
            n += 1;
            s.make(&Asks::new([Ask::put(
                person_path(n),
                person_record(n, true),
                None,
            )]));
        }
        Fate::Well
    });
    asker.changed();
    let stale = asker.ask(&peer.path.lookup(), at(7)).err().unwrap();
    assert!((1_000..=30_000).contains(&stale.retry_after_ms));
    assert_eq!(asker.problem(), Some(Problem::NoAnswer));
    let proofs = model.calls().iter().filter(|c| **c == Prove).count();
    assert_eq!(proofs as u32, STARTS);
}

#[test]
fn a_wrong_proof_or_record_says_nothing_about_the_peer() {
    let peer = Peer::new();
    let model = listed(&peer);
    // The changed record is the last of the tree, which is the CA's or the
    // leaf's: its proof leads to another root, as do all the others.
    model.hook(|_, _, call| match call {
        Call::Prove => Fate::Wrong,
        _ => Fate::Well,
    });
    let mut asker = asker(&model);
    assert!(asker.ask(&peer.path.lookup(), at(5)).is_err());
    assert_eq!(asker.problem(), Some(Problem::WrongTree));
    model.all_well();
    ask(&mut asker, &peer, at(6));
    assert_eq!(asker.problem(), None);
    // The service is away.
    model.hook(|_, _, _| Fate::Refused(Refused::NotNow));
    assert!(asker.ask(&peer.path.lookup(), at(7)).is_err());
    assert_eq!(model.calls().len(), 1, "it doesn't insist");
}

/// The limit of a connection is the realm's own, to the millisecond, and
/// counts from the confirmation.
#[test]
fn an_answer_stands_until_the_realms_limit() {
    let peer = Peer::new();
    let model = listed(&peer);
    let mut asker = asker(&model);
    assert_eq!(ask(&mut asker, &peer, at(5)).stands_until, at(605));
    // Proofs go on, and no root is current any more.
    model.at().make(&Asks::default());
    model.at().waiting = 1;
    let last = Time(at(605).0 - SECOND / 1_000);
    for now in [at(300), last] {
        let status = ask(&mut asker, &peer, now);
        assert_eq!((status.epoch, status.stands_until), (2, at(605)));
    }
    let stale = asker.ask(&peer.path.lookup(), at(605)).err().unwrap();
    assert!((1_000..=30_000).contains(&stale.retry_after_ms));
    model.at().waiting = 0;
    asker.changed();
    assert_eq!(ask(&mut asker, &peer, at(606)).stands_until, at(1_206));
    // A restored tree has no root, so nobody new is accepted by it.
    model.at().serves = false;
    let mut new = self::asker(&model);
    assert!(new.ask(&peer.path.lookup(), at(5)).is_err());
    assert_eq!(new.problem(), Some(Problem::NoRoot));
}

/// The owner steps it, so that a question finds a fresh root.
#[test]
fn steps_keep_the_root_fresh() {
    let peer = Peer::new();
    let model = listed(&peer);
    let mut asker = asker(&model);
    ask(&mut asker, &peer, at(5));
    assert_eq!(asker.roots().next(), Next::At(at(35)));
    assert_eq!(asker.step(at(35)), Next::At(at(65)));
    model.all_well();
    assert_eq!(ask(&mut asker, &peer, at(64)).stands_until, at(635));
    assert!(!model.calls().contains(&Call::Newest));
}
