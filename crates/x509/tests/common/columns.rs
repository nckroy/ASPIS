// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every column of ADR 0083, rule 5, written by hand: a second statement of
//! the profile, whose parts a test changes one at a time.

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_crypto::hash::sha3_256;
use aspis_x509::{Certificate, ProfileError};

use super::pki::{self, public, serial};
use super::{CN, Parts, common_name, extension, id_ce, rdn, tlv};

/// `authorityInfoAccess`'s OBJECT IDENTIFIER, 1.3.6.1.5.5.7.1.1.
pub const AIA: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 1, 1];
/// 1.3.6.1.5.5.7.3.1 and .2: `serverAuth` and `clientAuth`.
pub const SERVER: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1];
pub const CLIENT: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 2];
/// 2.5.29.37.0: `anyExtendedKeyUsage`.
pub const ANY_PURPOSE: [u8; 6] = [6, 4, 0x55, 0x1d, 0x25, 0];
/// 1.3.6.1.4.1.32473.2.1: the tree-signing key's purpose.
pub const TREE: [u8; 12] = [6, 10, 0x2b, 6, 1, 4, 1, 0x81, 0xfd, 0x59, 2, 1];
/// 1.3.6.1.5.5.7.48.1 and .2: `ocsp` and `caIssuers`.
pub const OCSP: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 0x30, 1];
pub const ISSUERS: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 0x30, 2];

pub const CA_USAGE: [u8; 4] = [3, 2, 1, 6];
pub const LEAF_USAGE: [u8; 4] = [3, 2, 7, 0x80];
pub const CA: [u8; 5] = [0x30, 3, 1, 1, 0xff];
pub const CA_0: [u8; 8] = [0x30, 6, 1, 1, 0xff, 2, 1, 0];
pub const NO_CA: [u8; 2] = [0x30, 0];
pub const NULL: [u8; 2] = [5, 0];

/// One extension: its OBJECT IDENTIFIER, whether it is critical, its value.
pub type Ext = (Vec<u8>, bool, Vec<u8>);

pub fn text(tag: u8, text: &str) -> Vec<u8> {
    tlv(tag, &[text.as_bytes()])
}

/// A SEQUENCE of these elements.
pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &[&parts.concat()])
}

pub fn san(names: &[Vec<u8>]) -> Vec<u8> {
    seq(names)
}

pub fn constraints(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
    let subtrees = |tag, bases: &[Vec<u8>]| {
        let list: Vec<_> = bases.iter().map(|b| tlv(0x30, &[b])).collect();
        tlv(tag, &[&list.concat()])
    };
    seq(&[subtrees(0xa0, permitted), subtrees(0xa1, excluded)])
}

/// Every IPv4 address, and every IPv6 address.
pub fn any_ip() -> [Vec<u8>; 2] {
    [tlv(0x87, &[&[0; 8]]), tlv(0x87, &[&[0; 32]])]
}

pub fn rpc_constraints(realm: &str) -> Vec<u8> {
    let [v4, v6] = any_ip();
    constraints(&[text(0x86, realm)], &[vec![0x82, 0], v4, v6])
}

pub fn https_constraints(realm: &str) -> Vec<u8> {
    constraints(&[text(0x82, realm), text(0x86, "none.invalid")], &any_ip())
}

pub fn policies(list: &[&[u8]]) -> Vec<u8> {
    let list: Vec<_> = list
        .iter()
        .map(|content| tlv(0x30, &[&tlv(6, &[content])]))
        .collect();
    seq(&list)
}

pub fn key_id(key: &str) -> Vec<u8> {
    sha3_256(&public(key).to_bytes())[..20].to_vec()
}

pub fn ski(key: &str) -> Vec<u8> {
    tlv(4, &[&key_id(key)])
}

pub fn aki(key: &str) -> Vec<u8> {
    tlv(0x30, &[&tlv(0x80, &[&key_id(key)])])
}

pub fn aia(method: &[u8], url: &str) -> Vec<u8> {
    seq(&[tlv(0x30, &[method, &text(0x86, url)])])
}

pub fn crl_at(url: &str) -> Vec<u8> {
    let name = tlv(0xa0, &[&tlv(0xa0, &[&text(0x86, url)])]);
    seq(&[tlv(0x30, &[&name])])
}

/// The name of a CA of `<realm>.test`.
pub fn ca_name(realm: &str, common: &str) -> Vec<u8> {
    /// 0.9.2342.19200300.100.1.25: `domainComponent`.
    const DC: [u8; 12] = [
        6, 10, 0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 1, 0x19,
    ];
    seq(&[
        rdn(&DC, 0x16, b"test"),
        rdn(&DC, 0x16, realm.as_bytes()),
        rdn(&CN, 0x0c, common.as_bytes()),
    ])
}

/// One certificate, written by hand.
#[derive(Clone)]
pub struct Column {
    /// The name of its golden file.
    pub file: &'static str,
    pub parts: Parts,
    pub extensions: Vec<Ext>,
    /// Whether it is held to 7 days.
    pub leaf: bool,
}

impl Column {
    pub fn build(&self) -> Vec<u8> {
        let mut parts = self.parts.clone();
        parts.extensions = self.extension_elements();
        parts.build()
    }

    fn extension_elements(&self) -> Vec<Vec<u8>> {
        self.extensions
            .iter()
            .map(|(oid, critical, value)| extension(oid, *critical, value))
            .collect()
    }

    /// The certificate with the signature of the key `by`.
    pub fn signed(&self, by: &str) -> Vec<u8> {
        let random = pki::octets(&format!("signature by {by}"));
        let sign = |tbs: &[u8]| pki::key(by).sign(tbs, b"", &random).unwrap();
        self.with_signature(|tbs| sign(tbs).to_bytes().to_vec())
    }

    /// The certificate with the stub signature of the key `by`, which
    /// [`stub_check`] accepts under that key alone.
    pub fn stubbed(&self, by: &str) -> Vec<u8> {
        self.with_signature(|tbs| stub_signature(public(by), tbs))
    }

    fn with_signature(&self, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
        let mut signed = self.clone();
        signed.parts.extensions = self.extension_elements();
        let signature = sign(&signed.parts.tbs());
        signed.parts.signature = tlv(3, &[&[0], &signature]);
        signed.build()
    }

    pub fn certificate(&self) -> Certificate {
        Certificate::decode(&self.build()).unwrap()
    }

    pub fn check(&self) -> Result<(), ProfileError> {
        pki::PKI.profiles[self.file].check(&self.certificate())
    }

    /// This column with one extension replaced, removed or, at the end,
    /// added.
    pub fn with(&self, oid: &[u8], change: Option<(bool, Vec<u8>)>) -> Self {
        let mut changed = self.clone();
        let at = changed.extensions.iter().position(|e| e.0 == oid);
        match (at, change) {
            (Some(at), None) => drop(changed.extensions.remove(at)),
            (Some(at), Some((critical, value))) => {
                changed.extensions[at] = (oid.to_vec(), critical, value);
            }
            (None, Some((critical, value))) => {
                changed.extensions.push((oid.to_vec(), critical, value));
            }
            (None, None) => panic!("nothing to remove"),
        }
        changed
    }
}

/// A signature's length in octets.
const SIGNATURE: usize = 3693;

/// What stands for a signature by `key` where a test needs no real one. It
/// depends on the key and on every octet it covers.
fn stub_signature(key: &CompositeVerifyingKey, tbs: &[u8]) -> Vec<u8> {
    let digest = sha3_256(&[&key.to_bytes()[..], tbs].concat());
    digest.into_iter().cycle().take(SIGNATURE).collect()
}

/// Whether `certificate` has [`stub_signature`]'s octets for `key`.
pub fn stub_check(
    certificate: &Certificate,
    key: &CompositeVerifyingKey,
) -> Result<(), ProfileError> {
    let der = certificate.as_der();
    if der[der.len() - SIGNATURE..] == stub_signature(key, certificate.tbs()) {
        Ok(())
    } else {
        Err(ProfileError::Signature)
    }
}

pub const ISSUED: &[u8] = b"261231235900Z";
pub const YEARS_3: &[u8] = b"291231235859Z";
pub const WEEK: &[u8] = b"270107235859Z";

/// Every column of ADR 0083, rule 5, in the order of its table.
pub fn columns() -> Vec<Column> {
    let policy = |of: &aspis_x509::RealmPolicy, last: u8| {
        let mut content = of.nodes().as_bytes().to_vec();
        *content.last_mut().unwrap() = last;
        policies(&[&content])
    };
    let (nodes, servers) = (policy(&pki::policy(), 1), policy(&pki::policy(), 2));
    let both = seq(&[SERVER.to_vec(), CLIENT.to_vec()]);
    let server = seq(&[SERVER.to_vec()]);
    let root_crl = crl_at("http://pki.realm.test/root-g1.crl");
    let root = ca_name("realm", "ASPIS Root CA G1");

    let column = |file, key: &str, issuer: &[u8], subject: &[u8], end: &[u8], list| {
        let golden = std::fs::read(pki::data(&format!("{file}.cer"))).unwrap();
        let signature = &golden[golden.len() - SIGNATURE..];
        Column {
            file,
            parts: Parts {
                serial: tlv(2, &[&serial(file).octets()]),
                issuer: issuer.to_vec(),
                not_before: tlv(0x17, &[ISSUED]),
                not_after: tlv(0x17, &[end]),
                subject: subject.to_vec(),
                key: tlv(3, &[&[0], &public(key).to_bytes()]),
                signature: tlv(3, &[&[0], signature]),
                ..Parts::default()
            },
            extensions: list,
            leaf: end == WEEK || end == b"270101235859Z",
        }
    };
    let ce = id_ce;
    let root_extensions = |key: &str| {
        vec![
            (ce(19), true, CA.to_vec()),
            (ce(15), true, CA_USAGE.to_vec()),
            (ce(14), false, ski(key)),
        ]
    };
    let rpc_ca = |realm: &str, policy: &Vec<u8>, key: &str| {
        vec![
            (ce(19), true, CA_0.to_vec()),
            (ce(15), true, CA_USAGE.to_vec()),
            (
                ce(17),
                false,
                san(&[text(0x86, &format!("spiffe://{realm}"))]),
            ),
            (ce(30), true, rpc_constraints(realm)),
            (ce(37), false, both.clone()),
            (ce(32), false, policy.clone()),
            (ce(14), false, ski(key)),
            (ce(35), false, aki("root")),
            (ce(31), false, root_crl.clone()),
        ]
    };
    let principal = |id: &str, key: &str| {
        vec![
            (ce(19), true, NO_CA.to_vec()),
            (ce(15), true, LEAF_USAGE.to_vec()),
            (
                ce(17),
                true,
                san(&[text(0x86, &format!("spiffe://realm.test/{id}"))]),
            ),
            (ce(37), false, both.clone()),
            (ce(32), false, nodes.clone()),
            (ce(14), false, ski(key)),
            (ce(35), false, aki("rpc-ca")),
            (
                AIA.to_vec(),
                false,
                aia(&ISSUERS, "http://pki.realm.test/rpc-g1.p7c"),
            ),
            (ce(56), false, NULL.to_vec()),
        ]
    };
    let node = pki::node();
    let node_id = format!("{node}-000000000000f000-01-0001-0000000000");
    let workload_id = format!("{node}-0000000000010007-01-0003-0908070605");
    let partner_root = ca_name("partner", "ASPIS Root CA G1");
    let rpc = ca_name("realm", "ASPIS RPC CA G1");
    let https = ca_name("realm", "ASPIS HTTPS CA G1");
    let empty = tlv(0x30, &[]);
    let genesis = common_name(&node.to_string());

    vec![
        column(
            "root",
            "root",
            &root,
            &root,
            b"461231235859Z",
            root_extensions("root"),
        ),
        column(
            "partner-root",
            "partner-root",
            &partner_root,
            &partner_root,
            b"461231235859Z",
            root_extensions("partner-root"),
        ),
        column(
            "rpc-ca",
            "rpc-ca",
            &root,
            &rpc,
            YEARS_3,
            rpc_ca("realm.test", &nodes, "rpc-ca"),
        ),
        column(
            "https-ca",
            "https-ca",
            &root,
            &https,
            YEARS_3,
            vec![
                (ce(19), true, CA_0.to_vec()),
                (ce(15), true, CA_USAGE.to_vec()),
                (ce(30), true, https_constraints("realm.test")),
                (ce(37), false, server.clone()),
                (ce(32), false, servers.clone()),
                (ce(14), false, ski("https-ca")),
                (ce(35), false, aki("root")),
                (ce(31), false, root_crl.clone()),
            ],
        ),
        column(
            "cross",
            "partner-rpc-ca",
            &root,
            &ca_name("partner", "ASPIS RPC CA G1"),
            YEARS_3,
            rpc_ca(
                "partner.test",
                &policy(&pki::partner_policy(), 1),
                "partner-rpc-ca",
            ),
        ),
        column(
            "node",
            "node",
            &rpc,
            &empty,
            WEEK,
            principal(&node_id, "node"),
        ),
        column(
            "workload",
            "workload",
            &rpc,
            &empty,
            b"270101235859Z",
            principal(&workload_id, "workload"),
        ),
        column(
            "server",
            "server",
            &https,
            &empty,
            WEEK,
            vec![
                (ce(19), true, NO_CA.to_vec()),
                (ce(15), true, LEAF_USAGE.to_vec()),
                (
                    ce(17),
                    true,
                    san(&[text(0x82, "realm.test"), text(0x82, "www.realm.test")]),
                ),
                (ce(37), false, server.clone()),
                (ce(32), false, servers.clone()),
                (ce(14), false, ski("server")),
                (ce(35), false, aki("https-ca")),
                (
                    AIA.to_vec(),
                    false,
                    aia(&ISSUERS, "http://pki.realm.test/https-g1.p7c"),
                ),
                (ce(56), false, NULL.to_vec()),
            ],
        ),
        column(
            "tree",
            "tree",
            &root,
            &ca_name("realm", "ASPIS Tree G1"),
            YEARS_3,
            vec![
                (ce(19), true, NO_CA.to_vec()),
                (ce(15), true, LEAF_USAGE.to_vec()),
                (ce(37), true, seq(&[TREE.to_vec()])),
                (ce(14), false, ski("tree")),
                (ce(35), false, aki("root")),
                (ce(31), false, root_crl.clone()),
            ],
        ),
        column(
            "genesis",
            "node",
            &genesis,
            &genesis,
            WEEK,
            vec![
                (ce(19), true, NO_CA.to_vec()),
                (ce(15), true, LEAF_USAGE.to_vec()),
                (
                    ce(17),
                    true,
                    san(&[text(0x86, &format!("spiffe://realm.test/{node_id}"))]),
                ),
                (ce(37), false, both.clone()),
                (ce(14), false, ski("node")),
                (ce(35), false, aki("genesis")),
                (ce(56), false, NULL.to_vec()),
            ],
        ),
    ]
}

/// The column of the golden file `file`.
pub fn column(file: &str) -> Column {
    columns().into_iter().find(|c| c.file == file).unwrap()
}
