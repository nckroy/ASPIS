// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's first certificates: a relying party takes them, and what
//! isn't this realm's is refused before the root signs it. Every key is a
//! committed TEST key.

mod common;

use aspis_ceremony::certificates::{CRL_LIFE, Error, KeySet, Keys, Realm};
use aspis_object_id::ObjectId;
use aspis_x509::{
    CaCertificate, CaName, Certificate, Crl, EnterpriseNumber, PathError, ProfileError,
    RealmDomain, RealmPolicy, Request, Role, UnixTime, Validity, issue::GenesisSpec,
    path::validate_tree_signer, request::CaRequestSpec, time::life,
};
use common::{
    ids, key,
    realm::{Made, NOW, key_set, now, realm, serial, sign},
};

const REALM: &str = "realm.test";
const DAY: i64 = life::DAY;

fn number() -> EnterpriseNumber {
    EnterpriseNumber::example()
}

fn policy(id: &ObjectId) -> RealmPolicy {
    RealmPolicy::derive(number(), id).unwrap()
}

#[test]
fn a_relying_party_takes_every_certificate() {
    let made = Made::new(REALM);
    // From the octets, as another node gets them.
    let again = |c: &Certificate| Certificate::decode(c.as_der()).unwrap();
    again(&made.root).verify(made.anchor.key()).unwrap();
    for (ca, role, by) in [
        (&made.rpc_ca, Role::RpcCa, "rpc-ca"),
        (&made.https_ca, Role::HttpsCa, "https-ca"),
    ] {
        let policy = *policy(&ids().realm).of(role).unwrap();
        let ca = CaCertificate::from_certificate(&again(ca), &made.anchor).unwrap();
        assert_eq!(*ca.policy(), policy);
        assert_eq!(*ca.key(), key(by).public());
        assert_eq!((ca.name().role(), ca.name().generation()), (role, 1));
        assert_eq!(ca.validity().seconds(), life::CA);
    }
    let crl = Crl::decode(made.crl.as_der()).unwrap();
    let crl = crl.verify(&made.anchor).unwrap();
    let signer = validate_tree_signer(&again(&made.tree), &made.anchor, number(), now())
        .unwrap()
        .resolve(&crl)
        .unwrap();
    assert_eq!(*signer.key(), key("tree").public());
    assert_eq!(signer.generation(), 1);
    // ADR 0083, rule 8. The library holds only leaves to a fixed ceiling, so
    // nobody else would notice another life here.
    assert_eq!(
        (life::ROOT, life::CA, life::NODE),
        (7_305 * DAY, 1_096 * DAY, 7 * DAY)
    );
    for (what, certificate, seconds) in [
        ("the root", &made.root, life::ROOT),
        ("the CA for calls between nodes", &made.rpc_ca, life::CA),
        ("the CA for HTTPS", &made.https_ca, life::CA),
        ("the tree's key", &made.tree, life::CA),
        ("the founding node", &made.node, life::NODE),
    ] {
        let certificate = again(certificate);
        let validity = certificate.validity();
        assert_eq!(validity.seconds(), seconds, "{what}");
        let from = validity.not_before().seconds();
        assert_eq!(from, NOW - life::BACKDATE, "{what}");
    }
}

#[test]
fn the_list_of_12_months_is_empty_and_is_accepted() {
    let made = Made::new(REALM);
    let crl = Crl::decode(made.crl.as_der()).unwrap();
    let crl = crl.verify(&made.anchor).unwrap();
    assert_eq!((crl.number(), crl.revocations().len()), (1, 0));
    let later = |days: i64| UnixTime::new(NOW + days * life::DAY).unwrap();
    assert_eq!(CRL_LIFE, 366 * life::DAY);
    // It begins a minute early, for a node whose clock is behind, and that
    // minute is part of its life.
    assert_eq!(crl.this_update().seconds(), NOW - life::BACKDATE);
    let end = later(366).seconds() - life::BACKDATE;
    assert_eq!(crl.next_update().seconds(), end - 1);
    for days in [0, 1, 365] {
        assert!(!crl.is_expired(later(days)), "{days}");
    }
    assert!(crl.is_expired(later(366)));
    // The next one, from the same root.
    let next = made.realm.crl(&made.anchor, 2, &[], later(300)).unwrap();
    let next = sign(&next, "root").verify(&made.anchor).unwrap();
    assert_eq!(next.number(), 2);
}

/// What the ceremony says of this request of the CA for calls between
/// nodes.
fn take(realm: &Realm, role: Role, request: &[u8]) -> Result<(), Error> {
    let root = sign(&realm.root(serial(1), now()).unwrap(), "root");
    let anchor = realm.anchor(&root).unwrap();
    realm.ca(role, request, &anchor, serial(2), now()).map(drop)
}

/// A request with everything chosen, which its own key signs.
fn request(domain: &str, role: Role, generation: u32, id: &ObjectId, by: &str) -> Request {
    let domain = RealmDomain::parse(domain).unwrap();
    let name = CaName::new(domain, role, generation).unwrap();
    let spec = CaRequestSpec {
        name: &name,
        policy: &policy(id),
        key: &key(by).public(),
    };
    sign(&spec.unsigned().unwrap(), by)
}

#[test]
fn a_request_must_be_exactly_the_one_expected() {
    let realm = realm(REALM, key_set());
    let id = ids().realm;
    let good = request(REALM, Role::RpcCa, 1, &id, "rpc-ca");
    let ours = sign(&realm.request(Role::RpcCa).unwrap(), "rpc-ca");
    assert_eq!(good.as_der(), ours.as_der());
    assert_eq!(take(&realm, Role::RpcCa, good.as_der()), Ok(()));

    let subject = Err(Error::Profile(ProfileError::Subject));
    for (what, other, expected) in [
        (
            "another realm",
            request("other.test", Role::RpcCa, 1, &id, "rpc-ca"),
            subject,
        ),
        (
            "another role",
            request(REALM, Role::HttpsCa, 1, &id, "https-ca"),
            subject,
        ),
        (
            "another generation",
            request(REALM, Role::RpcCa, 2, &id, "rpc-ca"),
            subject,
        ),
        (
            "another key",
            request(REALM, Role::RpcCa, 1, &id, "spare"),
            Err(Error::Key),
        ),
        (
            "the root's key",
            request(REALM, Role::RpcCa, 1, &id, "root"),
            Err(Error::Key),
        ),
    ] {
        assert_eq!(
            take(&realm, Role::RpcCa, other.as_der()),
            expected,
            "{what}"
        );
    }
    // Another realm's policies: its ID is another.
    let mut other = id.octets();
    other[31] ^= 1;
    let other = ObjectId::from_octets(other);
    let other = request(REALM, Role::RpcCa, 1, &other, "rpc-ca");
    let found = take(&realm, Role::RpcCa, other.as_der());
    assert!(matches!(found, Err(Error::Profile(_))), "{found:?}");
    // Neither the root nor the tree's key has a request.
    for role in [Role::Root, Role::Tree] {
        assert_eq!(realm.request(role).err(), Some(Error::Role));
        assert_eq!(take(&realm, role, good.as_der()), Err(Error::Role));
    }
}

/// One changed bit in each 7th octet. The signature is over all of it, so
/// none is taken.
#[test]
fn an_altered_request_is_refused() {
    let realm = realm(REALM, key_set());
    let root = sign(&realm.root(serial(1), now()).unwrap(), "root");
    let anchor = realm.anchor(&root).unwrap();
    let good = request(REALM, Role::RpcCa, 1, &ids().realm, "rpc-ca");
    let good = good.as_der();
    let take = |der: &[u8]| realm.ca(Role::RpcCa, der, &anchor, serial(2), now());
    assert!(take(good).is_ok());
    for at in (0..good.len()).step_by(7).chain([good.len() - 1]) {
        let mut der = good.to_vec();
        der[at] ^= 1;
        assert!(take(&der).is_err(), "octet {at}");
    }
    assert!(take(&good[..good.len() - 1]).is_err());
    assert!(take(&[good, &[0]].concat()).is_err());
    assert!(take(&[]).is_err());
}

type Field = fn(&mut KeySet) -> &mut aspis_crypto::composite::CompositeVerifyingKey;

#[test]
fn one_key_has_one_use() {
    assert!(Keys::new(key_set()).is_ok());
    let fields: [Field; 6] = [
        |k| &mut k.root,
        |k| &mut k.rpc_ca,
        |k| &mut k.https_ca,
        |k| &mut k.tree,
        |k| &mut k.node,
        |k| &mut k.genesis,
    ];
    for (i, a) in fields.iter().enumerate() {
        for b in &fields[i + 1..] {
            let mut keys = key_set();
            *b(&mut keys) = a(&mut keys).clone();
            assert_eq!(Keys::new(keys).err(), Some(Error::Key));
        }
    }
}

#[test]
fn another_root_is_refused() {
    let realm = realm(REALM, key_set());
    // Another key's certificate of the same name, and the same key's of
    // another name.
    let other = KeySet {
        root: key("spare").public(),
        ..key_set()
    };
    let theirs = common::realm::realm(REALM, other);
    let root = sign(&theirs.root(serial(1), now()).unwrap(), "spare");
    assert_eq!(realm.anchor(&root).err(), Some(Error::Key));
    let anchor = theirs.anchor(&root).unwrap();
    assert_eq!(
        realm.tree(&anchor, serial(4), now()).err(),
        Some(Error::Key)
    );
    assert_eq!(realm.crl(&anchor, 1, &[], now()).err(), Some(Error::Key));
    let request = request(REALM, Role::RpcCa, 1, &ids().realm, "rpc-ca");
    let ca = realm.ca(Role::RpcCa, request.as_der(), &anchor, serial(2), now());
    assert_eq!(ca.err(), Some(Error::Key));

    let theirs = common::realm::realm("other.test", key_set());
    let root = sign(&theirs.root(serial(1), now()).unwrap(), "root");
    assert!(matches!(realm.anchor(&root), Err(Error::Profile(_))));
}

#[test]
fn the_nodes_certificate_is_for_this_realm_node_and_key() {
    let realm = realm(REALM, key_set());
    let check = |domain: &str, genesis: &str, operational: &str, at: i64| {
        let spec = GenesisSpec {
            realm: &RealmDomain::parse(domain).unwrap(),
            genesis_key: &key(genesis).public(),
            key: &key(operational).public(),
            validity: Validity::issued(now(), life::NODE).unwrap(),
        };
        let certificate = sign(&spec.unsigned(serial(5)).unwrap(), genesis);
        realm.check_node(&certificate, UnixTime::new(at).unwrap())
    };
    assert_eq!(check(REALM, "genesis", "node", NOW), Ok(()));
    assert_eq!(check(REALM, "genesis", "spare", NOW), Err(Error::Key));
    for (domain, genesis, at) in [
        ("other.test", "genesis", NOW),
        (REALM, "spare", NOW),
        (REALM, "genesis", NOW + 8 * life::DAY),
    ] {
        let found = check(domain, genesis, "node", at);
        assert!(matches!(found, Err(Error::Node(_))), "{found:?}");
    }
    let late = check(REALM, "genesis", "node", NOW + 8 * life::DAY);
    assert_eq!(late, Err(Error::Node(PathError::Dates)));
}
