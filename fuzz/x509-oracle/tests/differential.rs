// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! aspis-x509's path validator against certval's (ADR 0020, rule 5; ADR
//! 0083, rules 5 to 7), on aspis-x509's own table of paths: the valid ones,
//! and each with one change (`crates/x509/tests/common/paths.rs`), with real
//! signatures.
//!
//! certval validates paths by RFC 5280, section 6. It shares `x509-cert`,
//! `der`, `ml-dsa` and `rsa` with aspis-x509, so this test says nothing
//! about those. What it checks is the rules on top.
//!
//! **The rule:** whatever ASPIS accepts, certval accepts. ASPIS refuses more
//! than RFC 5280 does, since its profile fixes every extension; each change
//! that only ASPIS refuses is in [`ONLY_ASPIS`] with the reason. A
//! disagreement that isn't there, and a row there that no longer is one,
//! fails.
//!
//! It asks nothing of certval that needs a caller's knowledge: which host or
//! kind of principal was meant, and what the authorization tree or the
//! revocation list says. The genesis certificate isn't here: its issuer's
//! key comes from the image, with no certificate, so there is no path.

#[path = "../../../crates/x509/tests/common/mod.rs"]
mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_x509::path::{self, Purpose};
use aspis_x509::{Certificate, EnterpriseNumber, PathError, UnixTime};
use certval::{
    CertificationPath, CertificationPathResults, CertificationPathSettings, ObjectIdentifierSet,
    PDVCertificate, PDVTrustAnchorChoice, PkiEnvironment, TimeOfInterest, validate_path_rfc5280,
};
use common::columns::{CLIENT, Column, SERVER, TREE};
use common::paths::{Path, changes, paths};
use common::pki::{self, NOW, PKI, golden};

/// Every path, as [`ONLY_ASPIS`] names them.
const ALL: &[&str] = &["node", "partner's node", "server", "workload"];
/// The paths under a CA of nodes and workloads.
const RPC: &[&str] = &["node", "partner's node", "workload"];

/// A change, and the paths on which only ASPIS refuses it.
type Row = (&'static str, &'static [&'static str]);

/// The changes that only ASPIS refuses: why, then the changes.
const ONLY_ASPIS: &[(&str, &[Row])] = &[
    (
        "The profile requires the extension; RFC 5280 lets a certificate go without it.",
        &[
            ("leaf without BasicConstraints", ALL),
            ("leaf without KeyUsage", ALL),
            ("leaf without SubjectAltName", ALL),
            ("leaf without ExtendedKeyUsage", ALL),
            ("leaf without SubjectKeyId", ALL),
            ("leaf without AuthorityKeyId", ALL),
            ("leaf without AuthorityInfoAccess", ALL),
            ("leaf without NoRevAvail", ALL),
            ("CA without SubjectAltName", RPC),
            ("CA without NameConstraints", ALL),
            ("CA without ExtendedKeyUsage", ALL),
            ("CA without SubjectKeyId", ALL),
            ("CA without AuthorityKeyId", ALL),
            ("CA without CrlDistributionPoints", ALL),
        ],
    ),
    (
        "The profile fixes whether an extension is critical. certval knows these extensions, so \
         it takes them either way.",
        &[
            ("leaf with BasicConstraints marked the other way", ALL),
            ("leaf with KeyUsage marked the other way", ALL),
            ("leaf with SubjectAltName marked the other way", ALL),
            ("leaf with ExtendedKeyUsage marked the other way", ALL),
            ("leaf with CertificatePolicies marked the other way", ALL),
            ("CA with BasicConstraints marked the other way", ALL),
            ("CA with KeyUsage marked the other way", ALL),
            ("CA with SubjectAltName marked the other way", RPC),
            ("CA with NameConstraints marked the other way", ALL),
            ("CA with ExtendedKeyUsage marked the other way", ALL),
            ("CA with CertificatePolicies marked the other way", ALL),
        ],
    ),
    (
        "The profile gives the extension one value, or leaves it out. RFC 5280 asks no more of \
         a leaf than that a path to it exists, nor of an identifier than that it helps to find \
         one.",
        &[
            ("leaf with a CA's basicConstraints", ALL),
            ("leaf with a CA's keyUsage", ALL),
            ("leaf with nameConstraints", ALL),
            ("leaf with a CRL's URL", ALL),
            // Both are policies of nodes, so certval refuses it of a server.
            ("leaf with two policies", RPC),
            ("leaf with anyPolicy", ALL),
            ("leaf with another key's identifier", ALL),
            ("leaf with another key", ALL),
            ("leaf with an unknown extension", ALL),
            ("CA with no path length", ALL),
            ("CA with a CA's URL", ALL),
            ("CA with noRevAvail", ALL),
            ("CA of another root's key", ALL),
        ],
    ),
    (
        "The profile fixes the names, the lifetime and the key's algorithm; RFC 5280 leaves \
         them to the caller.",
        &[
            ("leaf with a subject", ALL),
            ("leaf named by a mailbox", ALL),
            ("leaf named by a URI and a host", &["node", "workload"]),
            ("leaf for 8 days", ALL),
            ("leaf with a key that is none", ALL),
        ],
    ),
    (
        "The caller's question, which certval isn't asked.",
        &[
            ("a workload", &["node", "partner's node"]),
            ("a node", &["workload"]),
            ("another host", &["server"]),
        ],
    ),
];

/// An OBJECT IDENTIFIER's content octets, as certval takes them.
fn oids(content: &[u8]) -> ObjectIdentifierSet {
    [content.try_into().unwrap()].into()
}

/// What certval says of `leaf` under `intermediates` and the test realm's
/// root, for the purpose `usage`, and under the policy `policy` if there is
/// one.
fn certval(
    leaf: &[u8],
    intermediates: &[&[u8]],
    now: i64,
    usage: &[u8],
    policy: Option<&[u8]>,
) -> Result<(), String> {
    let mut env = PkiEnvironment::default();
    env.populate_5280_pki_environment();
    let decode = |der: &[u8]| PDVCertificate::try_from(der).map_err(|e| format!("DER: {e:?}"));
    let path = CertificationPath::new(
        PDVTrustAnchorChoice::try_from(golden("root.cer")).unwrap(),
        intermediates
            .iter()
            .map(|der| decode(der))
            .collect::<Result<_, _>>()?,
        decode(leaf)?,
    );
    let mut settings = CertificationPathSettings::new();
    let now = u64::try_from(now).unwrap();
    settings.set_time_of_interest(TimeOfInterest::from_unix_secs(now).unwrap());
    // The anchor is the one above, not one of a store.
    settings.set_require_ta_store(false);
    settings.set_extended_key_usage_path(true);
    settings.set_extended_key_usage_from_oid_set(oids(usage));
    if let Some(policy) = policy {
        settings.set_initial_explicit_policy_indicator(true);
        settings.set_initial_policy_set_from_oid_set(oids(policy));
    }
    let mut results = CertificationPathResults::new();
    validate_path_rfc5280(&env, &settings, &path, &mut results).map_err(|e| format!("{e:?}"))
}

/// What certval says of a path: it must be good for each of its purposes.
/// Both ends of an RPC are a client and a server.
fn certval_on(leaf: &[u8], ca: &[u8], path: &Path) -> Result<(), String> {
    let policy = if path.realm == pki::realm() {
        pki::policy()
    } else {
        pki::partner_policy()
    };
    let (policy, usages) = match path.purpose {
        Purpose::HttpsServer { .. } => (policy.servers(), &[SERVER][..]),
        _ => (policy.nodes(), &[SERVER, CLIENT][..]),
    };
    usages.iter().try_for_each(|usage| {
        // Without the tag and the length.
        certval(leaf, &[ca], path.now, &usage[2..], Some(policy.as_bytes()))
    })
}

/// What ASPIS says of it, with the real signature check.
fn aspis_on(leaf: &[u8], ca: &[u8], path: &Path) -> Result<(), PathError> {
    let leaf = Certificate::decode(leaf).unwrap();
    let now = UnixTime::new(path.now).unwrap();
    path::validate(&leaf, &[ca], &PKI.anchor, &path.realm, path.purpose, now).map(drop)
}

/// Signs each certificate once.
#[derive(Default)]
struct Signer(BTreeMap<(Vec<u8>, &'static str), Vec<u8>>);

impl Signer {
    fn sign(&mut self, column: &Column, by: &'static str) -> Vec<u8> {
        self.0
            .entry((column.build(), by))
            .or_insert_with(|| column.signed(by))
            .clone()
    }
}

#[test]
fn certval_accepts_what_aspis_accepts() {
    let mut signer = Signer::default();
    let mut found: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let (mut both_accept, mut both_refuse) = (0, 0);
    for change in changes() {
        let path = &change.changed;
        let what = format!("{}: {}", change.path, change.what);
        let leaf = signer.sign(&path.leaf, path.leaf_by);
        let ca = signer.sign(&path.ca, path.ca_by);
        let ours = aspis_on(&leaf, &ca, path);
        assert_eq!(ours, change.expected, "{what}");
        match (ours, certval_on(&leaf, &ca, path)) {
            (Ok(()), Ok(())) => both_accept += 1,
            (Err(_), Err(_)) => both_refuse += 1,
            (Ok(()), Err(theirs)) => panic!("{what}: ASPIS accepts, certval says {theirs}"),
            (Err(_), Ok(())) => {
                found.entry(change.what).or_default().insert(change.path);
            }
        }
    }
    let rows = ONLY_ASPIS.iter().flat_map(|(_, rows)| *rows);
    let mut listed: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for (what, on) in rows {
        let on = on.iter().copied().collect();
        assert!(listed.insert((*what).to_owned(), on).is_none(), "{what}");
    }
    for what in found.keys().chain(listed.keys()) {
        assert_eq!(
            found.get(what),
            listed.get(what),
            "{what}: the paths on which only ASPIS refuses it, then the listed ones"
        );
    }
    // The four valid paths, each with another serial number of either.
    assert_eq!(both_accept, 3 * paths().len());
    println!(
        "both refuse {both_refuse} changes, and ASPIS alone {}",
        found.len()
    );
    assert!(both_refuse > 100, "{both_refuse}");
}

/// The committed certificates, whose issuers' library is ours.
#[test]
fn certval_accepts_the_committed_certificates() {
    for (name, path) in paths() {
        let files = match name {
            "node" => ["node.cer", "rpc-ca.cer"],
            "workload" => ["workload.cer", "rpc-ca.cer"],
            "server" => ["server.cer", "https-ca.cer"],
            // The partner's node has no file.
            _ => continue,
        };
        let [leaf, ca] = files.map(golden);
        assert_eq!(aspis_on(leaf, ca, &path), Ok(()), "{name}");
        assert_eq!(certval_on(leaf, ca, &path), Ok(()), "{name}");
    }
}

/// The certificate of the tree-signing key, which the root issues itself.
#[test]
fn certval_accepts_the_tree_signers_certificate() {
    let tree = golden("tree.cer");
    let certificate = Certificate::decode(tree).unwrap();
    let number = EnterpriseNumber::example();
    let now = UnixTime::new(NOW).unwrap();
    assert!(path::validate_tree_signer(&certificate, &PKI.anchor, number, now).is_ok());
    let ask = |der: &[u8], usage: &[u8]| certval(der, &[], NOW, &usage[2..], None);
    assert_eq!(ask(tree, &TREE), Ok(()));
    // Nor is it a server's, or good with one bit changed.
    assert!(ask(tree, &SERVER).is_err());
    let mut changed = tree.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    let changed_certificate = Certificate::decode(&changed).unwrap();
    assert!(path::validate_tree_signer(&changed_certificate, &PKI.anchor, number, now).is_err());
    assert!(ask(&changed, &TREE).is_err());
}
