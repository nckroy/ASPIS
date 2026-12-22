// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tree lists what the root issues, and says of each certificate
//! whether it is listed (ADR 0083, rule 1; ADR 0084, rules 4 and 9). The
//! certificates are aspis-x509's golden ones, so the serial numbers, dates
//! and hashes are those that a real issuer writes.

mod common;

use std::collections::BTreeMap;

use aspis_crypto::hash::sha3_256;
use aspis_object_id::{Class, ObjectId};
use aspis_tree::{
    Addr, Change, Found, Key, Link, Path, Prefix, RecordRef, Was, apply, get, hash,
    key::{IssuerPart, Unit, expiry_week},
    record::{self, Date, Entry},
};
use aspis_x509::{
    Certificate, PathError, RealmDomain, SerialNumber, TrustAnchor, UnixTime,
    path::{NeedsTree, Purpose, TreeStatus, TreeStatuses, validate},
};
use common::{id, read, store::Store};
use idl_rt::view::{Array, Seq, Unknown};

/// 2027-01-01, a day after the golden certificates were issued.
const NOW: i64 = 1_798_761_600;

fn golden(name: &str) -> Certificate {
    Certificate::decode(&read(&format!("crates/x509/tests/data/{name}.cer"))).unwrap()
}

// The certificate authorities are objects (ADR 0020, rule 6).

fn root_ca() -> ObjectId {
    id(1, 0x1_0001, Class::GENERAL)
}

fn rpc_ca() -> ObjectId {
    id(1, 0x1_0002, Class::GENERAL)
}

fn https_ca() -> ObjectId {
    id(1, 0x1_0003, Class::GENERAL)
}

/// The other realm's, so another authority minted its ID.
fn partner_ca() -> ObjectId {
    id(2, 0x1_0002, Class::GENERAL)
}

/// The key of a certificate, from what a path's lookup shows of it.
fn key(issuer: &ObjectId, serial: &SerialNumber, not_after: UnixTime) -> Key {
    Key::Certificate {
        issuer: IssuerPart::of(issuer),
        week: expiry_week(not_after.seconds()).unwrap(),
        // Every serial number that ASPIS issues has all 16 octets.
        serial: serial.as_octets().try_into().unwrap(),
    }
}

fn key_of(issuer: &ObjectId, certificate: &Certificate) -> Key {
    let not_after = certificate.validity().not_after();
    key(issuer, certificate.serial(), not_after)
}

/// The prefix that a marker on an issuer or a certificate has.
fn branch(path: &Path, octets: u16) -> Prefix {
    let prefix = Prefix::new(path, octets * 8).unwrap();
    assert!(Unit::parse(&prefix).is_some(), "a writer may mark it");
    prefix
}

/// The realm's tree, with its records.
#[derive(Default)]
struct Tree {
    store: Store,
    top: Option<Link>,
    epoch: u64,
    records: BTreeMap<u64, Vec<u8>>,
}

impl Tree {
    fn change(&mut self, change: Change) {
        self.epoch += 1;
        self.top = apply(&mut self.store, self.top, self.epoch, &[change]).unwrap();
        self.store.commit();
    }

    /// Records a certificate that `issuer` made for `principal`.
    fn list(&mut self, issuer: ObjectId, principal: ObjectId, certificate: &Certificate) {
        let (public, signed) = (
            sha3_256(certificate.public_key_octets()),
            certificate.tbs_hash(),
        );
        let serial: [u8; 16] = certificate.serial().as_octets().try_into().unwrap();
        let date = |time: UnixTime| Date {
            seconds: time.seconds(),
            nanos: 0,
        };
        let octets = record::encode(&Entry::Certificate(record::Certificate {
            issuer: issuer.octets(),
            serial: Array(Seq::Slice(&serial)),
            principal: principal.octets(),
            key: Array(Seq::Slice(&public)),
            signed_part: Array(Seq::Slice(&signed)),
            not_before: date(certificate.validity().not_before()),
            not_after: date(certificate.validity().not_after()),
            profile: 1,
            unknown_: Unknown::default(),
        }))
        .unwrap();
        let at = self.records.len() as u64;
        let record = RecordRef {
            hash: hash::record(&octets),
            len: octets.len() as u32,
            at: Addr(at),
        };
        self.records.insert(at, octets);
        self.change(Change::Put {
            path: key_of(&issuer, certificate).path(),
            record,
            was: Was::Absent,
        });
    }

    fn revoke(&mut self, prefix: Prefix) {
        self.change(Change::Revoke { prefix });
    }

    /// What the tree says of a certificate with this signed part, and whom
    /// its record names.
    fn ask(&mut self, path: Path, signed: &[u8; 32]) -> (TreeStatus, Option<ObjectId>) {
        let record = match get(&mut self.store, self.top, &path).unwrap() {
            Found::Present(record) => record,
            Found::Absent => return (TreeStatus::NotListed, None),
            Found::Revoked { .. } => return (TreeStatus::Revoked, None),
        };
        let octets = &self.records[&record.at.0];
        assert_eq!(hash::record(octets), record.hash);
        let Ok(Entry::Certificate(found)) = record::check(&path, octets) else {
            panic!("another record at a certificate's path");
        };
        if found.signed_part != Array(Seq::Slice(signed)) {
            return (TreeStatus::NotListed, None);
        }
        let principal = ObjectId::from_octets(found.principal);
        (TreeStatus::Listed, Some(principal))
    }

    fn status(&mut self, issuer: ObjectId, certificate: &Certificate) -> TreeStatus {
        let path = key_of(&issuer, certificate).path();
        self.ask(path, &certificate.tbs_hash()).0
    }

    /// Answers a valid path as a node does. It knows its root's ID, and
    /// takes the CA's ID from the record of the CA's certificate.
    fn answer(&mut self, path: &NeedsTree) -> TreeStatuses {
        let lookup = path.lookup();
        let at = key(&root_ca(), lookup.ca.serial, lookup.ca.not_after).path();
        let (ca, issuer) = self.ask(at, lookup.ca.tbs_hash);
        let Some(issuer) = issuer else {
            // Without the CA's record there is no leaf to look for.
            let leaf = TreeStatus::NotListed;
            return TreeStatuses { ca, leaf };
        };
        let at = key(&issuer, lookup.leaf.serial, lookup.leaf.not_after).path();
        let (leaf, principal) = self.ask(at, lookup.leaf.tbs_hash);
        if leaf == TreeStatus::Listed {
            assert_eq!(principal.as_ref(), lookup.principal);
        }
        TreeStatuses { ca, leaf }
    }
}

/// What the root issued for CAs: its own realm's two, and a partner's.
fn issued() -> [(ObjectId, Certificate); 3] {
    [
        (rpc_ca(), golden("rpc-ca")),
        (https_ca(), golden("https-ca")),
        (partner_ca(), golden("cross")),
    ]
}

#[test]
fn the_tree_lists_what_the_root_issues() {
    let mut tree = Tree::default();
    for (_, certificate) in &issued() {
        assert_eq!(tree.status(root_ca(), certificate), TreeStatus::NotListed);
    }
    for (ca, certificate) in &issued() {
        // All 16 octets of the serial number are in the key.
        let serial = certificate.serial().as_octets();
        assert_eq!(serial.len(), 16);
        let key = key_of(&root_ca(), certificate);
        let path = key.path();
        assert_eq!(&path.octets()[17..], serial);
        assert_eq!(Key::parse(&path), Some(key));

        tree.list(root_ca(), *ca, certificate);
        let found = tree.ask(path, &certificate.tbs_hash());
        assert_eq!(found, (TreeStatus::Listed, Some(*ca)));
        // Another certificate with its number and dates isn't it.
        assert_eq!(tree.ask(path, &[0; 32]).0, TreeStatus::NotListed);
        // Nor does another issuer list it.
        assert_eq!(tree.status(*ca, certificate), TreeStatus::NotListed);
    }

    // The realm stops trusting its partner, and only the partner.
    let [rpc, https, cross] = issued().map(|(_, certificate)| certificate);
    tree.revoke(branch(&key_of(&root_ca(), &cross).path(), 33));
    assert_eq!(tree.status(root_ca(), &cross), TreeStatus::Revoked);
    assert_eq!(tree.status(root_ca(), &rpc), TreeStatus::Listed);
    assert_eq!(tree.status(root_ca(), &https), TreeStatus::Listed);

    // The root's whole branch.
    let head = Key::IssuerHead(IssuerPart::of(&root_ca())).path();
    tree.revoke(branch(&head, 13));
    for (_, certificate) in &issued() {
        assert_eq!(tree.status(root_ca(), certificate), TreeStatus::Revoked);
    }
}

/// A node's certificate through the RPC CA's, from the validator's answer
/// to the peer's key, with nothing but the root's ID known beforehand.
#[test]
fn a_node_resolves_a_path_from_the_roots_id() {
    let realm = RealmDomain::parse("realm.test").unwrap();
    let anchor = TrustAnchor::from_root(&golden("root"), &realm).unwrap();
    let (rpc, node) = (golden("rpc-ca"), golden("node"));
    let path = || {
        let now = UnixTime::new(NOW).unwrap();
        let candidates = [rpc.as_der()];
        validate(&node, &candidates, &anchor, &realm, Purpose::RpcNode, now).unwrap()
    };
    let resolve = |tree: &mut Tree| {
        let path = path();
        let answer = tree.answer(&path);
        path.resolve(answer).map(drop)
    };
    let principal = *path().lookup().principal.unwrap();

    let mut tree = Tree::default();
    assert_eq!(resolve(&mut tree), Err(PathError::CaNotListed));
    tree.list(root_ca(), rpc_ca(), &rpc);
    assert_eq!(resolve(&mut tree), Err(PathError::NotListed));
    tree.list(rpc_ca(), principal, &node);
    assert_eq!(resolve(&mut tree), Ok(()));

    // The leaf's own record, then its CA's.
    tree.revoke(branch(&key_of(&rpc_ca(), &node).path(), 33));
    assert_eq!(resolve(&mut tree), Err(PathError::Revoked));
    tree.revoke(branch(&key_of(&root_ca(), &rpc).path(), 33));
    assert_eq!(resolve(&mut tree), Err(PathError::CaRevoked));
}
