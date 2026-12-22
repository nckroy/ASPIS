// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two test realms, with everything the library writes, made from the
//! committed keys (`tests/data/keys.json`) and fixed randomness. So every
//! run writes the same octets.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::LazyLock;

use aspis_crypto::composite::{
    CompositeSigningKey, CompositeVerifyingKey, PRIVATE_KEY_LEN, RANDOMNESS_LEN,
};
use aspis_crypto::hash::sha3_256;
use aspis_object_id::{Class, ObjectId, Random, Uuid, authority};
use aspis_x509::crl::{CrlSpec, Reason, Revocation};
use aspis_x509::issue::{
    CaSpec, CrossSpec, GenesisSpec, NodeSpec, RootSpec, ServerSpec, Signable, TreeSpec, Unsigned,
    WorkloadSpec,
};
use aspis_x509::profile::Profile;
use aspis_x509::request::{CaRequest, CaRequestSpec, KeyRequestSpec};
use aspis_x509::time::life;
use aspis_x509::{
    Bundle, CaCertificate, CaName, Certificate, Crl, EnterpriseNumber, RealmDomain, RealmPolicy,
    Request, Role, Serial, TrustAnchor, UnixTime, Validity, testing,
};

use super::vectors;

/// When everything is issued: 2027-01-01T00:00:00Z.
pub const NOW: i64 = 1_798_761_600;

/// The other realm's domain.
pub const PARTNER: &str = "partner.test";

/// The keys, in the order of the file. Each has the name of what it signs
/// or is certified as. **A new one goes at the end,** so that nothing that is
/// here changes.
pub const KEYS: [&str; 14] = [
    "root",
    "rpc-ca",
    "https-ca",
    "tree",
    "genesis",
    "node",
    "workload",
    "server",
    "partner-root",
    "partner-rpc-ca",
    "next-root",
    "spare",
    "peer",
    "bad-node",
];

/// `tests/data/<name>`.
pub fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

/// The octets of `tests/data/<name>`, embedded, so that `fuzz/`, which
/// includes this file from other packages, has them too.
pub fn golden(name: &str) -> &'static [u8] {
    macro_rules! files {
        ($($name:literal)*) => {
            match name {
                $($name => include_bytes!(concat!("../data/", $name)),)*
                _ => panic!("{name} isn't a golden file"),
            }
        };
    }
    files! {
        "root.cer" "partner-root.cer" "rpc-ca.cer" "https-ca.cer" "cross.cer"
        "node.cer" "workload.cer" "server.cer" "tree.cer" "genesis.cer"
        "rpc-ca.csr" "https-ca.csr" "node.csr" "root.crl" "root-empty.crl"
        "rpc.p7c" "peer.cer" "bad-node.cer"
    }
}

/// `N` octets that depend on `label` alone, and look random.
pub fn octets<const N: usize>(label: &str) -> [u8; N] {
    let block = |i: usize| sha3_256(format!("aspis-x509 test {i} {label}").as_bytes());
    let mut octets = (0..).flat_map(block);
    core::array::from_fn(|_| octets.next().unwrap())
}

static LOADED: LazyLock<Vec<CompositeSigningKey>> = LazyLock::new(|| {
    let file = vectors::vectors(include_str!("../data/keys.json"));
    let keys = file.get("keys").as_array();
    assert_eq!(keys.len(), KEYS.len(), "keys.json has another list");
    keys.iter()
        .zip(KEYS)
        .map(|(key, name)| {
            assert_eq!(key.get("name").as_str(), name);
            let public = CompositeVerifyingKey::from_bytes(&vectors::field(key, "public")).unwrap();
            let private: [u8; PRIVATE_KEY_LEN] = vectors::array(key, "private");
            CompositeSigningKey::from_bytes(&private, &public).unwrap()
        })
        .collect()
});

/// The private key `name`.
pub fn key(name: &str) -> &'static CompositeSigningKey {
    let at = KEYS.iter().position(|k| *k == name).unwrap();
    &LOADED[at]
}

/// The public key `name`.
pub fn public(name: &str) -> &'static CompositeVerifyingKey {
    key(name).verifying_key()
}

/// Signs with the key `by`, as the key service does: from the pre-hash.
pub fn sign<T: Signable>(unsigned: &Unsigned<T>, by: &str) -> T {
    let random: [u8; RANDOMNESS_LEN] = octets(&format!("signature by {by}"));
    let signature = key(by)
        .sign_prehashed(&unsigned.prehash(), b"", &random)
        .unwrap();
    unsigned.finish(&signature).unwrap()
}

pub fn serial(label: &str) -> Serial {
    Serial::from_random(&octets(&format!("serial of {label}"))).unwrap()
}

pub fn now() -> UnixTime {
    UnixTime::new(NOW).unwrap()
}

/// The dates of a certificate issued at [`NOW`].
pub fn dates(seconds: i64) -> Validity {
    Validity::issued(now(), seconds).unwrap()
}

pub fn realm() -> RealmDomain {
    RealmDomain::parse(testing::REALM).unwrap()
}

pub fn partner() -> RealmDomain {
    RealmDomain::parse(PARTNER).unwrap()
}

pub fn policy() -> RealmPolicy {
    testing::realm_policy().unwrap()
}

/// The other realm's policies.
pub fn partner_policy() -> RealmPolicy {
    let id = ObjectId::from_parts(
        Uuid::v8_from_hash(&[0xa5; Uuid::LEN]),
        ObjectId::FIRST_MINTED + 1,
        ObjectId::VERSION_1,
        Class::REALM,
        Random::from_octets([5, 4, 3, 2, 1]),
    );
    RealmPolicy::derive(EnterpriseNumber::example(), &id).unwrap()
}

/// The name of the first generation of `role` in `realm`.
pub fn name(realm: RealmDomain, role: Role) -> CaName {
    CaName::new(realm, role, 1).unwrap()
}

/// The node's authority, from its genesis key.
pub fn node() -> Uuid {
    authority::node(&public("genesis").to_bytes())
}

/// The authority of the node that [`Pki::peer`] is for. It is made from a
/// genesis key, which may not be the key that is certified. Two keys that
/// have no other use here are the genesis keys of these two nodes.
pub fn peer() -> Uuid {
    authority::node(&public("spare").to_bytes())
}

/// The authority of the node that [`Pki::bad_node`] is for.
pub fn bad_node() -> Uuid {
    authority::node(&public("next-root").to_bytes())
}

/// The workload's object ID.
pub fn workload() -> ObjectId {
    ObjectId::from_parts(
        node(),
        ObjectId::FIRST_MINTED + 7,
        ObjectId::VERSION_1,
        Class::PRINCIPAL,
        Random::from_octets([9, 8, 7, 6, 5]),
    )
}

/// The server's names.
pub const HOSTS: [&str; 2] = ["realm.test", "www.realm.test"];

/// Everything the library writes for the two realms.
pub struct Pki {
    pub root: Certificate,
    pub anchor: TrustAnchor,
    pub rpc_request: Request,
    pub https_request: Request,
    pub rpc_ca_request: CaRequest,
    pub https_ca_request: CaRequest,
    pub rpc_ca: Certificate,
    pub https_ca: Certificate,
    pub rpc: CaCertificate,
    pub https: CaCertificate,
    pub partner_root: Certificate,
    pub partner_request: CaRequest,
    pub cross: Certificate,
    pub node: Certificate,
    pub node_request: Request,
    pub workload: Certificate,
    pub server: Certificate,
    pub tree: Certificate,
    pub genesis: Certificate,
    pub crl: Crl,
    pub empty_crl: Crl,
    pub bundle: Bundle,
    /// Another node of the realm: the peer that means well, in C29's tests of
    /// connections.
    pub peer: Certificate,
    /// A third one, whose certificate is as good as the others' and which
    /// breaks the rules.
    pub bad_node: Certificate,
    /// The profile of each kind of certificate, by the name of its golden
    /// file.
    pub profiles: BTreeMap<&'static str, Profile>,
}

/// The two realms, made once in a test program.
pub static PKI: LazyLock<Pki> = LazyLock::new(make);

/// The certificate a root of `realm` signs for itself, and its profile.
fn root(realm: RealmDomain, by: &str) -> (Certificate, Profile) {
    let name = name(realm, Role::Root);
    let spec = RootSpec {
        name: &name,
        key: public(by),
        validity: dates(life::ROOT),
    };
    let certificate = sign(&spec.unsigned(serial(by)).unwrap(), by);
    (certificate, spec.profile().unwrap())
}

/// The request that the CA with the key `by` makes.
pub fn ca_request(name: &CaName, policy: &RealmPolicy, by: &str) -> Request {
    let spec = CaRequestSpec {
        name,
        policy,
        key: public(by),
    };
    sign(&spec.unsigned().unwrap(), by)
}

fn make() -> Pki {
    let mut profiles = BTreeMap::new();
    let (root_certificate, profile) = root(realm(), "root");
    profiles.insert("root", profile);
    let anchor = TrustAnchor::from_root(&root_certificate, &realm()).unwrap();

    let rpc_request = ca_request(&name(realm(), Role::RpcCa), &policy(), "rpc-ca");
    let https_request = ca_request(&name(realm(), Role::HttpsCa), &policy(), "https-ca");
    let rpc_ca_request = rpc_request.as_ca_request(&realm(), &policy()).unwrap();
    let https_ca_request = https_request.as_ca_request(&realm(), &policy()).unwrap();
    let mut certify = |request: &CaRequest, label: &'static str| {
        let spec = CaSpec {
            anchor: &anchor,
            request,
            validity: dates(life::CA),
        };
        profiles.insert(label, spec.profile().unwrap());
        sign(&spec.unsigned(serial(label)).unwrap(), "root")
    };
    let rpc_ca = certify(&rpc_ca_request, "rpc-ca");
    let https_ca = certify(&https_ca_request, "https-ca");
    let rpc = CaCertificate::from_certificate(&rpc_ca, &anchor).unwrap();
    let https = CaCertificate::from_certificate(&https_ca, &anchor).unwrap();

    let (partner_root, profile) = root(partner(), "partner-root");
    profiles.insert("partner-root", profile);
    let request = ca_request(
        &name(partner(), Role::RpcCa),
        &partner_policy(),
        "partner-rpc-ca",
    );
    let partner_request = request
        .as_ca_request(&partner(), &partner_policy())
        .unwrap();
    let cross = CrossSpec {
        anchor: &anchor,
        request: &partner_request,
        validity: dates(life::CA),
    };
    profiles.insert("cross", cross.profile().unwrap());
    let cross = sign(&cross.unsigned(serial("cross")).unwrap(), "root");

    let node_certificate = NodeSpec {
        ca: &rpc,
        node: node(),
        key: public("node"),
        validity: dates(life::NODE),
    };
    profiles.insert("node", node_certificate.profile().unwrap());
    let node_certificate = sign(
        &node_certificate.unsigned(serial("node")).unwrap(),
        "rpc-ca",
    );
    let another_node = |label: &str, node| {
        let spec = NodeSpec {
            ca: &rpc,
            node,
            key: public(label),
            validity: dates(life::NODE),
        };
        sign(&spec.unsigned(serial(label)).unwrap(), "rpc-ca")
    };
    let peer = another_node("peer", peer());
    let bad_node = another_node("bad-node", bad_node());
    let node_request = KeyRequestSpec {
        key: public("node"),
    };
    let node_request = sign(&node_request.unsigned().unwrap(), "node");
    let workload = WorkloadSpec {
        ca: &rpc,
        principal: workload(),
        key: public("workload"),
        validity: dates(life::WORKLOAD),
    };
    profiles.insert("workload", workload.profile().unwrap());
    let workload = sign(&workload.unsigned(serial("workload")).unwrap(), "rpc-ca");
    let server = ServerSpec {
        ca: &https,
        hosts: &HOSTS,
        key: public("server"),
        validity: dates(life::NODE),
    };
    profiles.insert("server", server.profile().unwrap());
    let server = sign(&server.unsigned(serial("server")).unwrap(), "https-ca");
    let tree = TreeSpec {
        anchor: &anchor,
        name: &name(realm(), Role::Tree),
        key: public("tree"),
        number: EnterpriseNumber::example(),
        validity: dates(life::CA),
    };
    profiles.insert("tree", tree.profile().unwrap());
    let tree = sign(&tree.unsigned(serial("tree")).unwrap(), "root");
    let genesis = GenesisSpec {
        realm: &realm(),
        genesis_key: public("genesis"),
        key: public("node"),
        validity: dates(life::NODE),
    };
    profiles.insert("genesis", genesis.profile().unwrap());
    let genesis = sign(&genesis.unsigned(serial("genesis")).unwrap(), "genesis");

    let revoked = |label: &str, reason| Revocation {
        serial: serial(label).into(),
        at: now(),
        reason,
    };
    let crl = |number, revocations: &[Revocation]| {
        let spec = CrlSpec {
            anchor: &anchor,
            number,
            updates: Validity::new(now(), now().plus(365 * life::DAY).unwrap()).unwrap(),
            revocations,
        };
        sign(&spec.unsigned().unwrap(), "root")
    };
    let empty_crl = crl(1, &[]);
    let crl = crl(
        300,
        &[
            revoked("cross", Some(Reason::PrivilegeWithdrawn)),
            revoked("an old tree key", Some(Reason::KeyCompromise)),
            revoked("an old CA", None),
        ],
    );
    let bundle = Bundle::new(&[rpc_ca.as_der(), cross.as_der()]).unwrap();

    Pki {
        root: root_certificate,
        anchor,
        rpc_request,
        https_request,
        rpc_ca_request,
        https_ca_request,
        rpc_ca,
        https_ca,
        rpc,
        https,
        partner_root,
        partner_request,
        cross,
        node: node_certificate,
        node_request,
        workload,
        server,
        tree,
        genesis,
        crl,
        empty_crl,
        bundle,
        peer,
        bad_node,
        profiles,
    }
}
