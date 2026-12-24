// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test realm of a build: a root, the CA of its nodes, and three nodes.
//!
//! **It is made at each test build,** because a node's certificate holds for
//! a week, and the time service takes no date before the build's. The golden
//! certificates of `crates/x509` hold in one week alone.
//!
//! The keys are those that everybody can read in
//! `crates/x509/tests/data/keys.json`, and the serial numbers and the
//! signatures' randomness are fixed. So whoever builds with the same date
//! gets the same octets (ADR 0038, rule 1).

use aspis_crypto::composite::{
    CompositeSigningKey, CompositeVerifyingKey, PRIVATE_KEY_LEN, RANDOMNESS_LEN,
};
use aspis_crypto::hash::sha3_256;
use aspis_object_id::{Class, ObjectId, Random, Uuid, authority, well_known};
use aspis_x509::issue::{CaSpec, NodeSpec, RootSpec, Signable, Unsigned};
use aspis_x509::request::CaRequestSpec;
use aspis_x509::time::life;
use aspis_x509::{
    CaCertificate, CaName, EnterpriseNumber, RealmDomain, RealmPolicy, Role, Serial, TrustAnchor,
    UnixTime, Validity,
};

/// The realm's domain, under a name reserved for tests (RFC 6761).
pub const REALM: &str = "realm.test";

/// A node of the realm: its name, which is that of its key too, and the key
/// that its authority is derived from.
#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub name: &'static str,
    genesis: &'static str,
}

/// The node in QEMU.
pub const GUEST: Node = node("node", "genesis");
/// One that means well.
pub const PEER: Node = node("peer", "spare");
/// One whose certificate is as good as theirs, and which breaks the rules.
pub const BAD: Node = node("bad-node", "next-root");

pub const NODES: [Node; 3] = [GUEST, PEER, BAD];

const fn node(name: &'static str, genesis: &'static str) -> Node {
    Node { name, genesis }
}

impl Node {
    fn authority(&self) -> Uuid {
        authority::node(&key(self.genesis).verifying_key().to_bytes())
    }

    /// Its object ID, which is in its certificate.
    pub fn id(&self) -> ObjectId {
        well_known::node_object(self.authority()).expect("an authority of a node's")
    }

    /// Its operational key.
    pub fn key(&self) -> CompositeSigningKey {
        key(self.name)
    }
}

/// A key of `crates/x509`'s tests.
fn key(name: &str) -> CompositeSigningKey {
    let (private, public) = octets_of(name);
    let public = CompositeVerifyingKey::from_bytes(&public).expect("a public key");
    CompositeSigningKey::from_bytes(&private, &public).expect("a private key")
}

/// The octets of one, private and public.
fn octets_of(name: &str) -> ([u8; PRIVATE_KEY_LEN], Vec<u8>) {
    let file = include_str!("../../../crates/x509/tests/data/keys.json");
    let entry = format!("{{\"name\": \"{name}\",");
    let (_, entry) = file.split_once(&entry).expect("a key of this name");
    let field = |field: &str| -> Vec<u8> {
        let (_, rest) = entry.split_once(&format!("\"{field}\": \"")).unwrap();
        let (hex, _) = rest.split_once('"').unwrap();
        let octet = |pair: &[u8]| {
            let pair = str::from_utf8(pair).unwrap();
            u8::from_str_radix(pair, 16).expect("hexadecimal digits")
        };
        hex.as_bytes().chunks(2).map(octet).collect()
    };
    let private = field("private").try_into().expect("a private key's length");
    (private, field("public"))
}

/// `N` octets that depend on `label` alone, and look random.
fn octets<const N: usize>(label: &str) -> [u8; N] {
    let block = |i: usize| sha3_256(format!("rpc-peer test realm {i} {label}").as_bytes());
    let mut octets = (0..).flat_map(block);
    core::array::from_fn(|_| octets.next().unwrap())
}

/// Signs with the key `by`, from the pre-hash, as the key service does.
fn sign<T: Signable>(unsigned: &Unsigned<T>, by: &str) -> T {
    let prehash = unsigned.prehash();
    let random: [u8; RANDOMNESS_LEN] = octets(&format!("signature by {by} {prehash:x?}"));
    let signature = key(by).sign_prehashed(&prehash, b"", &random);
    unsigned
        .finish(&signature.expect("a signature"))
        .expect("a signed certificate")
}

fn serial(label: &str) -> Serial {
    Serial::from_random(&octets(&format!("serial of {label}"))).expect("a serial number")
}

/// The realm's policies, under the enterprise number for documentation.
fn policy() -> RealmPolicy {
    let realm = ObjectId::from_parts(
        Uuid::v8_from_hash(&[0x5a; Uuid::LEN]),
        ObjectId::FIRST_MINTED,
        ObjectId::VERSION_1,
        Class::REALM,
        Random::from_octets([1, 2, 3, 4, 5]),
    );
    RealmPolicy::derive(EnterpriseNumber::example(), &realm).expect("the realm's policies")
}

/// The files of the realm, by their names. What each is is in [`issue`].
pub type Files = Vec<(String, Vec<u8>)>;

/// Issues everything `built` seconds after 1970:
///
/// | File | Holds |
/// |---|---|
/// | `root.cer`, `rpc-ca.cer` | The CAs' certificates, in DER |
/// | `node.cer`, `peer.cer`, `bad-node.cer` | Those of the [`NODES`] |
/// | `node.key` | The private key of the [`GUEST`], as `aspis-crypto` has it, and then its public half |
///
/// The keys of the other two stay in this tool.
pub fn issue(built: i64) -> Files {
    let now = UnixTime::new(built).expect("a date that a certificate can have");
    let dates = |life| Validity::issued(now, life).expect("dates that a certificate can have");
    let realm = || RealmDomain::parse(REALM).expect("a domain");
    let name = |role| CaName::new(realm(), role, 1).expect("the name of a CA");

    let root_key = key("root");
    let root = RootSpec {
        name: &name(Role::Root),
        key: root_key.verifying_key(),
        validity: dates(life::ROOT),
    };
    let root = sign(&root.unsigned(serial("root")).expect("a root"), "root");
    let anchor = TrustAnchor::from_root(&root, &realm()).expect("the realm's root");

    let ca_key = key("rpc-ca");
    let request = CaRequestSpec {
        name: &name(Role::RpcCa),
        policy: &policy(),
        key: ca_key.verifying_key(),
    };
    let request = sign(&request.unsigned().expect("a request"), "rpc-ca")
        .as_ca_request(&realm(), &policy())
        .expect("a CA's request");
    let ca = CaSpec {
        anchor: &anchor,
        request: &request,
        validity: dates(life::CA),
    };
    let ca = sign(&ca.unsigned(serial("rpc-ca")).expect("a CA"), "root");
    let issuer = CaCertificate::from_certificate(&ca, &anchor).expect("the nodes' CA");

    let mut files: Files = vec![
        ("root.cer".into(), root.as_der().to_vec()),
        ("rpc-ca.cer".into(), ca.as_der().to_vec()),
    ];
    for node in NODES {
        let key = node.key();
        let leaf = NodeSpec {
            ca: &issuer,
            node: node.authority(),
            key: key.verifying_key(),
            validity: dates(life::NODE),
        };
        let leaf = leaf.unsigned(serial(node.name)).expect("a node");
        let leaf = sign(&leaf, "rpc-ca");
        files.push((format!("{}.cer", node.name), leaf.as_der().to_vec()));
    }
    let (private, public) = octets_of(GUEST.name);
    files.push(("node.key".into(), [&private[..], &public].concat()));
    files
}
