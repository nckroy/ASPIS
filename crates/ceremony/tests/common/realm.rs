// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A realm founded with the committed TEST keys, by the calls that the
//! ceremony makes, in its order.

use aspis_ceremony::{
    certificates::{KeySet, Keys, Realm},
    genesis::Material,
    ids::Ids,
};
use aspis_crypto::{
    composite::{CompositeVerifyingKey, RANDOMNESS_LEN},
    xwing::XWingSecretKey,
};
use aspis_x509::{
    Certificate, Crl, EnterpriseNumber, RealmDomain, Request, Role, Serial, TrustAnchor, UnixTime,
    Validity,
    issue::{GenesisSpec, Signable, Unsigned},
    time::life,
};

use super::{ids, key};

/// 2027-01-01, midnight.
pub const NOW: i64 = 1_798_761_600;

pub fn now() -> UnixTime {
    UnixTime::new(NOW).unwrap()
}

/// A serial number of these octets.
pub fn serial(n: u8) -> Serial {
    Serial::from_random(&[n; 16]).unwrap()
}

/// Signs with the test key `by`, and a fixed value where a real signer
/// draws a random one.
pub fn sign<T: Signable>(unsigned: &Unsigned<T>, by: &str) -> T {
    let signature = key(by)
        .open()
        .sign_prehashed(&unsigned.prehash(), b"", &[7; RANDOMNESS_LEN])
        .unwrap();
    unsigned.finish(&signature).unwrap()
}

pub fn key_set() -> KeySet {
    KeySet {
        root: key("root").public(),
        rpc_ca: key("rpc-ca").public(),
        https_ca: key("https-ca").public(),
        tree: key("tree").public(),
        node: key("node").public(),
        genesis: key("genesis").public(),
    }
}

/// The realm called `domain`, with these keys.
pub fn realm(domain: &str, keys: KeySet) -> Realm {
    let domain = RealmDomain::parse(domain).unwrap();
    let number = EnterpriseNumber::example();
    Realm::new(domain, &ids().realm, number, Keys::new(keys).unwrap()).unwrap()
}

/// Everything that a founding is made of.
pub struct Made {
    pub realm: Realm,
    pub domain: RealmDomain,
    pub ids: Ids,
    pub genesis_key: CompositeVerifyingKey,
    pub anchor: TrustAnchor,
    pub root: Certificate,
    pub rpc_request: Request,
    pub https_request: Request,
    pub rpc_ca: Certificate,
    pub https_ca: Certificate,
    pub tree: Certificate,
    pub crl: Crl,
    pub node: Certificate,
    pub emergency_key: Vec<u8>,
}

/// The emergency public key of the test realm.
pub fn emergency_key() -> Vec<u8> {
    let secret = XWingSecretKey::from_bytes(&[0xe5; 32]).unwrap();
    secret.public_key().to_bytes().to_vec()
}

/// The first administrator's name.
pub const ADMINISTRATOR: &str = "test-administrator";

impl Made {
    pub fn new(domain: &str) -> Self {
        let realm = realm(domain, key_set());
        let domain = RealmDomain::parse(domain).unwrap();
        let root = sign(&realm.root(serial(1), now()).unwrap(), "root");
        let anchor = realm.anchor(&root).unwrap();
        let rpc_request = sign(&realm.request(Role::RpcCa).unwrap(), "rpc-ca");
        let https_request = sign(&realm.request(Role::HttpsCa).unwrap(), "https-ca");
        let ca = |role, request: &Request, n| {
            let unsigned = realm.ca(role, request.as_der(), &anchor, serial(n), now());
            sign(&unsigned.unwrap(), "root")
        };
        // The key service writes this one itself.
        let node = GenesisSpec {
            realm: &domain,
            genesis_key: &key("genesis").public(),
            key: &key("node").public(),
            validity: Validity::issued(now(), life::NODE).unwrap(),
        };
        let node = sign(&node.unsigned(serial(5)).unwrap(), "genesis");
        realm.check_node(&node, now()).unwrap();
        Self {
            rpc_ca: ca(Role::RpcCa, &rpc_request, 2),
            https_ca: ca(Role::HttpsCa, &https_request, 3),
            tree: sign(&realm.tree(&anchor, serial(4), now()).unwrap(), "root"),
            crl: sign(&realm.crl(&anchor, 1, &[], now()).unwrap(), "root"),
            genesis_key: key("genesis").public(),
            ids: ids(),
            realm,
            domain,
            anchor,
            root,
            rpc_request,
            https_request,
            node,
            emergency_key: emergency_key(),
        }
    }

    pub fn material(&self) -> Material<'_> {
        Material {
            domain: &self.domain,
            ids: &self.ids,
            administrator_name: ADMINISTRATOR,
            genesis_key: &self.genesis_key,
            root: &self.root,
            rpc_ca: &self.rpc_ca,
            https_ca: &self.https_ca,
            tree: &self.tree,
            node: &self.node,
            crl: &self.crl,
            rpc_request: &self.rpc_request,
            https_request: &self.https_request,
            emergency_key: &self.emergency_key,
        }
    }
}
