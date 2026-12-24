// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The path validator (ADR 0083, rules 1, 5, 6 and 7): a valid path for
//! each purpose, then one change at a time, each with its exact error and
//! the number of signatures that were checked before it.
//!
//! Most paths have stub signatures, which depend on the key and the octets
//! as real ones do. So each hostile certificate here is one its issuer did
//! sign, and only the rule under test refuses it.

mod common;

use std::slice::from_ref;

use aspis_object_id::ObjectId;
use aspis_x509::issue::{NodeSpec, RootSpec, WorkloadSpec};
use aspis_x509::path::{
    Lookup, MAX_CANDIDATES, NeedsTree, Peer, PeerName, Purpose, TreeStatus, TreeStatuses, Undated,
    validate, validate_tree_signer, validate_undated,
};
use aspis_x509::testing::{validate_tree_signer_with, validate_undated_with, validate_with};
use aspis_x509::time::life;
use aspis_x509::{
    CaCertificate, CaName, Certificate, DecodeError, EnterpriseNumber, PathError,
    ProfileError as E, RealmDomain, Role, TrustAnchor, UnixTime,
};
use common::columns::*;
use common::paths::*;
use common::pki::{self, NOW, PKI, dates, public, serial};
use common::{common_name, id_ce, rfc10073, tlv};

const PURPOSES: [Purpose<'static>; 3] = [Purpose::RpcNode, Purpose::Workload, HTTPS];

type Outcome = Result<NeedsTree, PathError>;

/// Validates with stub signatures, and counts the ones checked.
fn run(leaf: &[u8], candidates: &[Vec<u8>], path: &Path) -> (Outcome, usize) {
    let mut count = 0;
    let candidates: Vec<&[u8]> = candidates.iter().map(Vec::as_slice).collect();
    let result = validate_with(
        |certificate, key| {
            count += 1;
            stub_check(certificate, key)
        },
        &Certificate::decode(leaf).unwrap(),
        &candidates,
        &PKI.anchor,
        &path.realm,
        path.purpose,
        UnixTime::new(path.now).unwrap(),
    );
    assert!(count <= MAX_CANDIDATES + 1, "{count}");
    (result, count)
}

impl Path {
    fn leaf_der(&self) -> Vec<u8> {
        self.leaf.stubbed(self.leaf_by)
    }

    fn ca_der(&self) -> Vec<u8> {
        self.ca.stubbed(self.ca_by)
    }

    fn run(&self) -> (Outcome, usize) {
        run(&self.leaf_der(), &[self.ca_der()], self)
    }

    /// Validates with these candidates in place of the CA's certificate.
    fn run_with(&self, candidates: &[Vec<u8>]) -> (Outcome, usize) {
        run(&self.leaf_der(), candidates, self)
    }

    fn accepted(&self, what: &str) {
        let (result, count) = self.run();
        assert_eq!(result.map(drop), Ok(()), "{what}");
        assert_eq!(count, 2, "{what}");
    }

    /// Checks that the path is refused with `error`, and that no signature
    /// was checked unless one is what is wrong.
    fn refused(&self, error: PathError, what: &str) {
        let (result, count) = self.run();
        assert_eq!(result.map(drop), Err(error), "{what}");
        let expected = match error {
            PathError::Ca(E::Signature) => 1,
            PathError::Certificate(E::Signature) => 2,
            _ => 0,
        };
        assert_eq!(count, expected, "{what}: signatures checked");
    }
}

// Valid paths.

#[test]
fn each_purpose_has_a_valid_path() {
    for (what, path) in paths() {
        path.accepted(what);
    }
}

/// The whole table that the fuzz gate's seeds and the differential share.
#[test]
fn each_change_has_its_error() {
    let table = changes();
    assert!(table.len() > 200, "{}", table.len());
    for change in &table {
        let what = format!("{}: {}", change.path, change.what);
        match change.expected {
            Ok(()) => change.changed.accepted(&what),
            Err(error) => change.changed.refused(error, &what),
        }
        // The same words, once for each path.
        let same = |c: &&Change| c.path == change.path && c.what == change.what;
        assert_eq!(table.iter().filter(same).count(), 1, "{what}");
    }
}

/// A node of the partner's realm, whose CA has a cross-certificate, with
/// real signatures.
fn partner_node_signed() -> Certificate {
    let partner = CaCertificate::from_certificate(&PKI.cross, &PKI.anchor).unwrap();
    let node = NodeSpec {
        ca: &partner,
        node: pki::node(),
        key: public("node"),
        validity: dates(life::NODE),
    };
    let unsigned = node.unsigned(serial("partner node")).unwrap();
    pki::sign(&unsigned, "partner-rpc-ca")
}

/// The peer of a valid path, if the trees say `ca` and `leaf` of its two
/// certificates.
fn resolve(answer: NeedsTree, ca: TreeStatus, leaf: TreeStatus) -> Result<Peer, PathError> {
    answer.resolve(TreeStatuses { ca, leaf })
}

/// With the library's own certificates and real signatures.
#[test]
fn each_purpose_accepts_real_signatures() {
    let partner_node = partner_node_signed();
    let (realm, partner) = (pki::realm(), pki::partner());
    let everything = [
        PKI.cross.as_der(),
        PKI.https_ca.as_der(),
        PKI.rpc_ca.as_der(),
    ];
    for (leaf, ca, realm, purpose, key) in [
        (&PKI.node, &PKI.rpc_ca, &realm, Purpose::RpcNode, "node"),
        (
            &PKI.workload,
            &PKI.rpc_ca,
            &realm,
            Purpose::Workload,
            "workload",
        ),
        (&PKI.server, &PKI.https_ca, &realm, HTTPS, "server"),
        (
            &partner_node,
            &PKI.cross,
            &partner,
            Purpose::RpcNode,
            "node",
        ),
    ] {
        let answer = validate(leaf, &everything, &PKI.anchor, realm, purpose, pki::now()).unwrap();
        let lookup = answer.lookup();
        // Each certificate, in the tree of the realm that issued it.
        for (listing, certificate, issuer, issuer_key, of) in [
            (
                lookup.ca,
                ca,
                PKI.root.subject(),
                PKI.anchor.key_id(),
                &pki::realm(),
            ),
            (lookup.leaf, leaf, ca.subject(), ca.key_id(), realm),
        ] {
            assert_eq!(listing.issuer.to_name(), *issuer);
            assert_eq!(listing.issuer_key, issuer_key);
            assert_eq!(listing.serial, certificate.serial());
            assert_eq!(listing.not_after, certificate.validity().not_after());
            assert_eq!(*listing.tbs_hash, certificate.tbs_hash());
            assert_eq!(listing.realm(), of);
        }
        match purpose {
            Purpose::RpcNode => assert_eq!(lookup.principal.unwrap().to_string(), node_id()),
            Purpose::Workload => assert_eq!(lookup.principal, Some(&pki::workload())),
            Purpose::HttpsServer { .. } => assert_eq!(lookup.principal, None),
        }
        assert_eq!(lookup.hosts.is_empty(), lookup.principal.is_some());

        let peer = resolve(answer, TreeStatus::Listed, TreeStatus::Listed).unwrap();
        assert_eq!(peer.key(), public(key));
        match peer.name() {
            PeerName::Principal(identity) => assert_eq!(identity.realm(), realm),
            PeerName::Server(hosts) => assert_eq!(*hosts, pki::HOSTS),
        }
    }
}

/// A real signature that is another content's, or another key's.
#[test]
fn a_wrong_real_signature_is_refused() {
    let try_with = |leaf: &[u8], ca: &[u8]| {
        let leaf = Certificate::decode(leaf).unwrap();
        let realm = pki::realm();
        validate(
            &leaf,
            &[ca],
            &PKI.anchor,
            &realm,
            Purpose::RpcNode,
            pki::now(),
        )
        .map(drop)
    };
    let Path { leaf, ca, .. } = node();
    let (good_leaf, good_ca) = (leaf.signed("rpc-ca"), ca.signed("root"));
    assert_eq!(try_with(&good_leaf, &good_ca), Ok(()));

    // The columns carry the golden files' signatures.
    let (mut leaf, mut ca) = (leaf, ca);
    leaf.parts.serial = vec![2, 1, 1];
    ca.parts.serial = vec![2, 1, 1];
    let (of_leaf, of_ca) = (
        PathError::Certificate(E::Signature),
        PathError::Ca(E::Signature),
    );
    assert_eq!(try_with(&leaf.build(), &good_ca), Err(of_leaf));
    assert_eq!(try_with(&good_leaf, &ca.build()), Err(of_ca));
    assert_eq!(try_with(&leaf.signed("root"), &good_ca), Err(of_leaf));
    assert_eq!(try_with(&good_leaf, &ca.signed("rpc-ca")), Err(of_ca));
    // A stub is no signature.
    assert_eq!(try_with(&leaf.stubbed("rpc-ca"), &good_ca), Err(of_leaf));
}

/// The key comes only with the trees' word that both certificates are in
/// force. That there is no other way to it is checked in the module's
/// documentation, by examples that must not compile.
#[test]
fn the_tree_decides() {
    use TreeStatus::{Listed, NotListed, Revoked};
    for (what, path) in paths() {
        let answer = || path.run().0.unwrap();
        for (ca, leaf, expected) in [
            (Listed, Listed, Ok(())),
            (Listed, NotListed, Err(PathError::NotListed)),
            (Listed, Revoked, Err(PathError::Revoked)),
            (NotListed, Listed, Err(PathError::CaNotListed)),
            (NotListed, NotListed, Err(PathError::CaNotListed)),
            (NotListed, Revoked, Err(PathError::CaNotListed)),
            (Revoked, Listed, Err(PathError::CaRevoked)),
            (Revoked, NotListed, Err(PathError::CaRevoked)),
            (Revoked, Revoked, Err(PathError::CaRevoked)),
        ] {
            let found = resolve(answer(), ca, leaf).map(drop);
            assert_eq!(found, expected, "{what}: {ca:?}, {leaf:?}");
        }
        // Nor does printing it give the key.
        assert!(!format!("{:?}", answer()).contains("Key(2350"));
    }
}

/// The copy says the same as the path that it is of, and is still there when
/// the path has gone.
#[test]
fn the_listings_say_what_the_path_did() {
    for (what, path) in paths() {
        let answer = path.run().0.unwrap();
        let listings = answer.listings();
        let shown = |lookup: Lookup<'_>| format!("{lookup:?}");
        let before = shown(answer.lookup());
        assert_eq!(shown(listings.lookup()), before, "{what}");
        let lookup = listings.lookup();
        let ends = lookup.ca.not_after.min(lookup.leaf.not_after);
        assert_eq!(listings.not_after(), ends, "{what}");
        assert!(!format!("{listings:?}").contains("Key(2350"), "{what}");
        resolve(answer, TreeStatus::Listed, TreeStatus::Listed).unwrap();
        assert_eq!(shown(listings.clone().lookup()), before, "{what}");
    }
}

/// When a realm stops trusting another, it revokes the cross-certificate
/// (ADR 0020, rule 10). The other realm's tree still lists its node, and
/// that isn't enough.
#[test]
fn a_revoked_cross_certificate_ends_the_trust() {
    let leaf = partner_node_signed();
    let answer = || {
        let candidates = [PKI.cross.as_der()];
        let realm = pki::partner();
        let purpose = Purpose::RpcNode;
        validate(&leaf, &candidates, &PKI.anchor, &realm, purpose, pki::now()).unwrap()
    };
    // What each realm says of what it issued. The root's list, which is
    // generated from its tree, revokes the cross-certificate.
    let own = PKI.crl.clone().verify(&PKI.anchor).unwrap();
    let ask = |answer: &NeedsTree| {
        let ca = answer.lookup().ca;
        assert_eq!(*ca.realm(), pki::realm(), "the realm that trusted");
        assert_eq!(*answer.lookup().leaf.realm(), pki::partner());
        match own.find(ca.serial) {
            Some(_) => TreeStatus::Revoked,
            None => TreeStatus::Listed,
        }
    };
    let found = answer();
    let ca = ask(&found);
    assert_eq!(ca, TreeStatus::Revoked);
    let found = resolve(found, ca, TreeStatus::Listed).map(drop);
    assert_eq!(found, Err(PathError::CaRevoked));
    // Nothing else is wrong with it.
    assert!(resolve(answer(), TreeStatus::Listed, TreeStatus::Listed).is_ok());
}

/// A policy whose last number has zeros in front isn't DER, though it reads
/// as the same numbers. With it, neither certificate of a path decodes.
#[test]
fn a_padded_policy_is_on_no_path() {
    for (what, path) in paths() {
        let padded = path.but(|p| {
            for column in [&mut p.leaf, &mut p.ca] {
                let own = column.extensions.iter().find(|(id, ..)| *id == id_ce(32));
                let (_, critical, value) = own.unwrap().clone();
                // The value ends with the policy, and that with one octet.
                let mut policy = value[6..].to_vec();
                let last = policy.pop().unwrap();
                policy.extend([0x80, last]);
                set(column, &id_ce(32), Some((critical, policies(&[&policy]))));
            }
        });
        let leaf = Certificate::decode(&padded.leaf_der()).map(drop);
        assert_eq!(leaf, Err(DecodeError::ObjectIdentifier), "{what}");
        let (answer, count) = path.run_with(&[padded.ca_der()]);
        assert_eq!(answer.map(drop), Err(PathError::NoIssuer), "{what}");
        assert_eq!(count, 0, "{what}");
    }
}

// The leaf.

#[test]
fn a_leaf_has_exactly_its_profile() {
    for (what, path) in paths() {
        for (oid, critical, value) in path.leaf.extensions.clone() {
            let error = extension_error(&oid);
            path.but(|p| set(&mut p.leaf, &oid, None))
                .refused(PathError::Certificate(error), what);
            path.but(|p| set(&mut p.leaf, &oid, Some((!critical, value))))
                .refused(PathError::Certificate(E::Critical), what);
        }
        // A CA's extensions, one that ASPIS doesn't know, and a CA's usage.
        for (oid, value, error) in [
            (id_ce(30), rpc_constraints("realm.test"), E::NameConstraints),
            (
                id_ce(31),
                crl_at("http://pki.realm.test/root-g1.crl"),
                E::CrlDistributionPoints,
            ),
            (id_ce(36), vec![0x30, 3, 0x80, 1, 0], E::UnknownExtension),
            (id_ce(19), CA_0.to_vec(), E::BasicConstraints),
            (id_ce(15), CA_USAGE.to_vec(), E::KeyUsage),
        ] {
            for critical in [false, true] {
                path.but(|p| set(&mut p.leaf, &oid, Some((critical, value.clone()))))
                    .refused(PathError::Certificate(error), what);
            }
        }
        path.but(|p| p.leaf.parts.subject = common_name("a node"))
            .refused(PathError::Certificate(E::Subject), what);
    }
}

#[test]
fn a_leaf_is_valid_in_its_dates_only() {
    // The CA and the root are valid for longer at both ends.
    let path = node().but(|p| p.leaf.parts.not_before = date(b"270101000000Z"));
    // The end of WEEK.
    let end = NOW + life::NODE - life::BACKDATE - 1;
    for now in [NOW, end] {
        path.but(|p| p.now = now).accepted("inside");
    }
    for now in [NOW - 1, end + 1] {
        path.but(|p| p.now = now)
            .refused(PathError::Dates, "outside");
    }
    // One second more than 7 days, though `now` is inside.
    node()
        .but(|p| p.leaf.parts.not_after = date(b"270107235900Z"))
        .refused(PathError::Certificate(E::Lifetime), "too long");
}

#[test]
fn a_leafs_key_is_its_own_and_is_a_key() {
    for (what, path) in paths() {
        path.but(|p| p.leaf.parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]))
            .refused(PathError::Certificate(E::SubjectKeyId), what);
        // Octets that aren't a key, with the right identifier: found before
        // any signature is checked.
        path.but(|p| {
            p.leaf.parts.key = tlv(3, &[&[0], &[0x11; 2350]]);
            let id = &aspis_crypto::hash::sha3_256(&[0x11; 2350])[..20];
            set(&mut p.leaf, &id_ce(14), Some((false, tlv(4, &[id]))));
        })
        .refused(PathError::Certificate(E::Key), what);
        path.but(|p| p.leaf_by = "spare")
            .refused(PathError::Certificate(E::Signature), what);
        path.but(|p| p.leaf_by = "root")
            .refused(PathError::Certificate(E::Signature), what);
    }
}

/// A certificate for one purpose never passes for another, and nothing but
/// a leaf passes for any.
#[test]
fn a_certificate_has_one_purpose() {
    for (what, path) in paths() {
        for purpose in PURPOSES {
            let changed = path.but(|p| p.purpose = purpose);
            let error = match (path.purpose, purpose) {
                (own, asked) if own == asked => continue,
                (Purpose::HttpsServer { .. }, _) => PathError::Certificate(E::Issuer),
                (_, Purpose::HttpsServer { .. }) if what == "partner's node" => PathError::Realm,
                (_, Purpose::HttpsServer { .. }) => PathError::Certificate(E::Issuer),
                _ => PathError::Principal,
            };
            changed.refused(error, what);
        }
    }
    for file in [
        "root",
        "partner-root",
        "rpc-ca",
        "https-ca",
        "cross",
        "tree",
        "genesis",
    ] {
        for (_, path) in paths() {
            let changed = path.but(|p| p.leaf = column(file));
            changed.refused(PathError::Certificate(E::Issuer), file);
        }
    }
}

/// RFC 10073's own certificate decodes and verifies, and is good for
/// nothing here (ADR 0083, rule 12).
#[test]
fn rfc_10073s_certificate_has_no_purpose() {
    let der = rfc10073("x5c");
    let certificate = Certificate::decode(&der).unwrap();
    let (realm, now) = (pki::realm(), pki::now());
    assert!(certificate.validity().contains(now));
    let error = PathError::Certificate(E::Issuer);
    for purpose in PURPOSES {
        let result = validate(&certificate, &[&der], &PKI.anchor, &realm, purpose, now);
        assert_eq!(result.map(drop), Err(error));
    }
    let number = EnterpriseNumber::example();
    assert_eq!(
        validate_tree_signer(&certificate, &PKI.anchor, number, now).map(drop),
        Err(PathError::Certificate(E::Subject))
    );
    assert_eq!(
        TrustAnchor::from_root(&certificate, &realm).map(drop),
        Err(E::Subject)
    );
    assert_eq!(
        CaCertificate::from_certificate(&certificate, &PKI.anchor).map(drop),
        Err(E::Subject)
    );
    // Beside a good candidate it is skipped.
    let path = node();
    let (result, count) = path.run_with(&[der, path.ca_der()]);
    assert_eq!((result.map(drop), count), (Ok(()), 2));
}

/// The HTTPS CA is stolen, and signs a node's certificate.
#[test]
fn the_https_ca_cannot_certify_a_node() {
    let forged = |change: &dyn Fn(&mut Path)| {
        node().but(|p| {
            p.leaf_by = "https-ca";
            p.ca = column("https-ca");
            change(p);
        })
    };
    // Under its own name.
    let https = ca_name("realm", "ASPIS HTTPS CA G1");
    forged(&|p| {
        p.leaf.parts.issuer = https.clone();
        set(&mut p.leaf, &id_ce(35), Some((false, aki("https-ca"))));
    })
    .refused(PathError::Certificate(E::Issuer), "own name");
    // Under the RPC CA's name, with either key identifier.
    forged(&|p| set(&mut p.leaf, &id_ce(35), Some((false, aki("https-ca")))))
        .refused(PathError::NoIssuer, "own key identifier");
    forged(&|_| {}).refused(PathError::NoIssuer, "own certificate");
    forged(&|p| p.ca = column("rpc-ca"))
        .refused(PathError::Certificate(E::Signature), "the RPC CA's");

    // If the root had certified its key under the RPC CA's name, the rest of
    // the HTTPS CA's profile would still refuse it.
    let mut ca = column("https-ca");
    ca.parts.subject = ca_name("realm", "ASPIS RPC CA G1");
    let own_key = |p: &mut Path| {
        p.ca = ca.clone();
        set(&mut p.leaf, &id_ce(35), Some((false, aki("https-ca"))));
    };
    let mut path = forged(&own_key);
    let good = column("rpc-ca");
    for (id, error) in [
        (32, E::CertificatePolicies),
        (17, E::SubjectAltName),
        (30, E::NameConstraints),
        (37, E::ExtendedKeyUsage),
    ] {
        path.refused(PathError::Ca(error), "renamed");
        let own = good.extensions.iter().find(|e| e.0 == id_ce(id)).unwrap();
        let (oid, critical, value) = own.clone();
        set(&mut path.ca, &oid, Some((critical, value)));
    }
    // With all four, it is the RPC CA.
    path.accepted("an RPC CA with this key");
}

/// Each name that isn't exactly one identity of this realm.
#[test]
fn an_identity_has_one_form() {
    let id = node_id();
    let malformed = PathError::Certificate(E::SubjectAltName);
    let good = format!("spiffe://realm.test/{id}");
    for (uri, error) in [
        (format!("spiffe://partner.test/{id}"), PathError::Realm),
        (format!("spiffe://a.realm.test/{id}"), PathError::Realm),
        (format!("spiffe://xrealm.test/{id}"), PathError::Realm),
        (format!("spiffe://realm.test\0.evil.test/{id}"), malformed),
        (format!("spiffe://realm.test/{id}\0"), malformed),
        (format!("spiffe://REALM.test/{id}"), malformed),
        (format!("SPIFFE://realm.test/{id}"), malformed),
        (format!("https://realm.test/{id}"), malformed),
        (format!("spiffe://realm.test:443/{id}"), malformed),
        (format!("spiffe://user@realm.test/{id}"), malformed),
        (format!("spiffe://realm.test%2f{id}"), malformed),
        (format!("spiffe://realm.test//{id}"), malformed),
        (format!("spiffe://realm.test/{id}/"), malformed),
        (format!("spiffe://realm.test/{id}?a"), malformed),
        (format!("spiffe://realm.test/{id}#a"), malformed),
        (format!("spiffe://realm.test./{id}"), malformed),
        ("spiffe://realm.test".to_owned(), malformed),
        ("spiffe://realm.test/".to_owned(), malformed),
        (String::new(), malformed),
    ] {
        node()
            .but(|p| set_san(&mut p.leaf, &[text(0x86, &uri)]))
            .refused(error, &uri);
    }
    let uri = text(0x86, &good);
    node()
        .but(|p| set_san(&mut p.leaf, from_ref(&uri)))
        .accepted("as it was");
    for names in [
        vec![uri.clone(), uri.clone()],
        vec![uri.clone(), text(0x82, "realm.test")],
        vec![text(0x82, "realm.test"), uri],
        vec![text(0x82, &good)],
        vec![tlv(0x87, &[&[10, 0, 0, 1]])],
    ] {
        node()
            .but(|p| set_san(&mut p.leaf, &names))
            .refused(malformed, "several names");
    }
}

/// Only the ID tells a node from a workload: they share a CA, a policy and
/// usages.
#[test]
fn a_principals_id_says_what_it_is() {
    let node_authority = pki::node().to_string();
    // The same UUID as version 4.
    let mut v4 = node_authority.clone();
    v4.replace_range(14..15, "4");
    for id in [
        format!("{node_authority}-000000000000f000-01-0003-0000000000"),
        format!("{node_authority}-000000000000f001-01-0001-0000000000"),
        format!("{node_authority}-000000000001f000-01-0001-0000000000"),
        format!("{node_authority}-000000000000f000-01-0001-0000000001"),
        format!("{v4}-000000000000f000-01-0001-0000000000"),
        // A principal's class, under a number that no mint gives out.
        format!("{node_authority}-0000000000000007-01-0003-0908070605"),
        format!("{v4}-0000000000010007-01-0003-0908070605"),
        // Another class than either.
        format!("{node_authority}-0000000000010007-01-0002-0908070605"),
    ] {
        assert!(ObjectId::parse_text(id.as_bytes()).is_ok(), "{id}");
        let names = [text(0x86, &format!("spiffe://realm.test/{id}"))];
        for path in [node(), workload()] {
            path.but(|p| set_san(&mut p.leaf, &names))
                .refused(PathError::Principal, &id);
        }
    }
    let id = format!("{node_authority}-000000000000f000-02-0001-0000000000");
    let names = [text(0x86, &format!("spiffe://realm.test/{id}"))];
    let changed = node().but(|p| set_san(&mut p.leaf, &names));
    // An ID of another version may not even parse: either way it is refused.
    let error = match ObjectId::parse_text(id.as_bytes()) {
        Ok(_) => PathError::Principal,
        Err(_) => PathError::Certificate(E::SubjectAltName),
    };
    changed.refused(error, &id);
}

#[test]
fn a_server_has_the_host_that_was_asked_for() {
    let ask = |host| server().but(|p| p.purpose = Purpose::HttpsServer { host });
    ask("realm.test").accepted("its other name");
    for host in [
        "a.realm.test",
        "WWW.realm.test",
        "www.realm.test.",
        "www.realm.test\0",
        "",
        "test",
        "partner.test",
    ] {
        ask(host).refused(PathError::Host, host);
    }
    let with = |names: &[Vec<u8>]| server().but(|p| set_san(&mut p.leaf, names));
    let www = text(0x82, "www.realm.test");
    let malformed = PathError::Certificate(E::SubjectAltName);
    for other in [
        text(0x82, "*.realm.test"),
        text(0x82, "partner.test"),
        text(0x82, "xrealm.test"),
        text(0x82, "a.realm.test\0.evil.test"),
        text(0x82, "A.realm.test"),
        text(0x82, "a.realm.test."),
        text(0x82, ""),
        text(0x86, "spiffe://realm.test"),
        tlv(0x87, &[&[10, 0, 0, 1]]),
        www.clone(),
    ] {
        with(&[www.clone(), other.clone()]).refused(malformed, &format!("{other:02x?}"));
        with(&[other, www.clone()]).refused(malformed, "first");
    }
    let many = |n: usize| -> Vec<Vec<u8>> {
        let others = (1..n).map(|i| text(0x82, &format!("h{i}.realm.test")));
        others.chain([www.clone()]).collect()
    };
    with(&many(16)).accepted("16 names");
    with(&many(17)).refused(malformed, "17 names");
}

// The candidates.

#[test]
fn a_ca_has_exactly_its_profile() {
    for (what, path) in paths() {
        for (oid, critical, value) in path.ca.extensions.clone() {
            // Without the identifier of its key it isn't found at all.
            let error = match extension_error(&oid) {
                E::SubjectKeyId => PathError::NoIssuer,
                error => PathError::Ca(error),
            };
            path.but(|p| set(&mut p.ca, &oid, None))
                .refused(error, what);
            path.but(|p| set(&mut p.ca, &oid, Some((!critical, value))))
                .refused(PathError::Ca(E::Critical), what);
        }
        for (oid, value, error) in [
            (id_ce(19), CA.to_vec(), E::BasicConstraints),
            (id_ce(19), NO_CA.to_vec(), E::BasicConstraints),
            (id_ce(15), LEAF_USAGE.to_vec(), E::KeyUsage),
            (id_ce(36), vec![0x30, 3, 0x80, 1, 0], E::UnknownExtension),
            (id_ce(56), NULL.to_vec(), E::NoRevAvail),
        ] {
            path.but(|p| set(&mut p.ca, &oid, Some((true, value))))
                .refused(PathError::Ca(error), what);
        }
    }
}

/// A CA's name constraints are the expected octets or are refused.
#[test]
fn name_constraints_are_compared() {
    let uri = |host: &str| text(0x86, host);
    let dns = |host: &str| text(0x82, host);
    let [v4, v6] = any_ip();
    let no_dns = vec![0x82, 0];
    let own = uri("realm.test");
    let mut narrower = v4.clone();
    narrower[9] = 1;
    for (what, permitted, excluded) in [
        (
            "another realm",
            vec![uri("partner.test")],
            vec![no_dns.clone(), v4.clone(), v6.clone()],
        ),
        (
            "all under it",
            vec![uri(".realm.test")],
            vec![no_dns.clone(), v4.clone(), v6.clone()],
        ),
        (
            "one more",
            vec![own.clone(), uri("partner.test")],
            vec![no_dns.clone(), v4.clone(), v6.clone()],
        ),
        (
            "DNS too",
            vec![own.clone(), dns("realm.test")],
            vec![no_dns.clone(), v4.clone(), v6.clone()],
        ),
        (
            "DNS not excluded",
            vec![own.clone()],
            vec![v4.clone(), v6.clone()],
        ),
        (
            "IPv4 not excluded",
            vec![own.clone()],
            vec![no_dns.clone(), v6.clone()],
        ),
        (
            "IPv6 not excluded",
            vec![own.clone()],
            vec![no_dns.clone(), v4.clone()],
        ),
        (
            "one bit of a mask",
            vec![own.clone()],
            vec![no_dns.clone(), narrower, v6.clone()],
        ),
        (
            "another order",
            vec![own.clone()],
            vec![v4.clone(), no_dns.clone(), v6.clone()],
        ),
    ] {
        let value = constraints(&permitted, &excluded);
        node()
            .but(|p| set(&mut p.ca, &id_ce(30), Some((true, value))))
            .refused(PathError::Ca(E::NameConstraints), what);
    }
    let value = constraints(&[own], &[no_dns, v4, v6]);
    node()
        .but(|p| set(&mut p.ca, &id_ce(30), Some((true, value))))
        .accepted("as it was");
    // The HTTPS CA with the RPC CA's, and the other way round.
    server()
        .but(|p| {
            set(
                &mut p.ca,
                &id_ce(30),
                Some((true, rpc_constraints("realm.test"))),
            )
        })
        .refused(PathError::Ca(E::NameConstraints), "the RPC CA's");
    node()
        .but(|p| {
            set(
                &mut p.ca,
                &id_ce(30),
                Some((true, https_constraints("realm.test"))),
            )
        })
        .refused(PathError::Ca(E::NameConstraints), "the HTTPS CA's");
    // Without the URI that no host has, the HTTPS CA could name a node.
    let value = constraints(&[text(0x82, "realm.test")], &any_ip());
    server()
        .but(|p| set(&mut p.ca, &id_ce(30), Some((true, value))))
        .refused(PathError::Ca(E::NameConstraints), "URIs not constrained");
}

#[test]
fn the_leafs_policy_is_its_cas() {
    let set_policy = |column: &mut Column, content: &[u8]| {
        set(column, &id_ce(32), Some((false, policies(&[content]))));
    };
    let (own, other) = (pki::policy(), pki::partner_policy());
    // Another realm's policy for the same purpose, on either side.
    let changed = node().but(|p| set_policy(&mut p.leaf, other.nodes().as_bytes()));
    changed.refused(PathError::Policy, "leaf");
    let changed = node().but(|p| set_policy(&mut p.ca, other.nodes().as_bytes()));
    changed.refused(PathError::Policy, "CA");
    // The policy of another purpose, and anyPolicy, even on both.
    for policy in [own.servers().as_bytes(), &[0x55, 0x1d, 0x20, 0]] {
        let changed = node().but(|p| set_policy(&mut p.ca, policy));
        changed.refused(PathError::Ca(E::CertificatePolicies), "CA");
        let changed = changed.but(|p| set_policy(&mut p.leaf, policy));
        changed.refused(PathError::Certificate(E::CertificatePolicies), "both");
    }
    let two = policies(&[own.nodes().as_bytes(), other.nodes().as_bytes()]);
    node()
        .but(|p| set(&mut p.leaf, &id_ce(32), Some((false, two))))
        .refused(PathError::Certificate(E::CertificatePolicies), "two");
}

#[test]
fn a_ca_is_certified_by_the_root() {
    for (what, path) in paths() {
        for by in ["rpc-ca", "partner-root", "next-root", "tree"] {
            path.but(|p| p.ca_by = by)
                .refused(PathError::Ca(E::Signature), what);
        }
        // Issued by the other realm's root, whether or not it says so.
        path.but(|p| {
            p.ca_by = "partner-root";
            p.ca.parts.issuer = ca_name("partner", "ASPIS Root CA G1");
        })
        .refused(PathError::Ca(E::Issuer), what);
        path.but(|p| set(&mut p.ca, &id_ce(35), Some((false, aki("partner-root")))))
            .refused(PathError::Ca(E::AuthorityKeyId), what);
        // Another generation of the root, which has another name.
        path.but(|p| p.ca.parts.issuer = ca_name("realm", "ASPIS Root CA G2"))
            .refused(PathError::Ca(E::Issuer), what);
    }
}

/// The realm is the caller's to say: a certificate of another realm is
/// refused even though the root has cross-certified that realm.
#[test]
fn a_peer_is_in_the_expected_realm() {
    let (own, partner) = (pki::realm(), pki::partner());
    let refused = |path: Path, realm: &RealmDomain, error| {
        path.but(|p| p.realm = realm.clone())
            .refused(error, "realm");
    };
    refused(node(), &partner, PathError::Realm);
    refused(workload(), &partner, PathError::Realm);
    refused(server(), &partner, PathError::Realm);
    refused(partner_node(), &own, PathError::Realm);

    // The partner's CA certifies a node of ours. It can't use its own name,
    // and our CA's name leads to our CA's key.
    let ours = || node().but(|p| p.leaf_by = "partner-rpc-ca");
    ours()
        .but(|p| p.leaf.parts.issuer = ca_name("partner", "ASPIS RPC CA G1"))
        .refused(PathError::Realm, "its own name");
    ours()
        .but(|p| p.ca = column("cross"))
        .refused(PathError::NoIssuer, "its certificate");
    ours()
        .but(|p| {
            p.ca = column("cross");
            set(
                &mut p.leaf,
                &id_ce(35),
                Some((false, aki("partner-rpc-ca"))),
            );
        })
        .refused(PathError::NoIssuer, "its key");
    ours().refused(PathError::Certificate(E::Signature), "our CA");

    // The other realm's HTTPS servers aren't reached this way, whatever the
    // root has signed (ADR 0020, rule 10).
    let server = server().but(|p| {
        p.realm = partner.clone();
        p.purpose = Purpose::HttpsServer {
            host: "partner.test",
        };
    });
    server.refused(PathError::Realm, "the partner's server");
}

#[test]
fn the_ca_and_the_root_are_in_their_dates() {
    let path = node();
    let expired = path.but(|p| p.ca.parts.not_after = date(b"261231235959Z"));
    expired.refused(PathError::CaDates, "expired");
    let early = path.but(|p| p.ca.parts.not_before = date(b"270101000001Z"));
    early.refused(PathError::CaDates, "early");
    early.but(|p| p.now += 1).accepted("a second later");
    let last = path.but(|p| p.ca.parts.not_after = date(b"270101000000Z"));
    last.accepted("its last second");
    last.but(|p| p.now += 1)
        .refused(PathError::CaDates, "a second later");

    // The root's first second is the leaf's too.
    path.but(|p| p.now = NOW - life::BACKDATE)
        .accepted("the first second");
    path.but(|p| p.now = NOW - life::BACKDATE - 1)
        .refused(PathError::RootDates, "before the root");
    path.but(|p| p.now = NOW - life::BACKDATE + life::ROOT)
        .refused(PathError::RootDates, "after the root");
    path.but(|p| p.now = NOW - life::BACKDATE + life::ROOT - 1)
        .refused(PathError::Dates, "the root's last second");
}

/// `count` certificates of the path's CA that differ in the serial number,
/// signed by `by`.
fn variants(path: &Path, by: &'static str, count: u8) -> Vec<Vec<u8>> {
    let one = |n| path.but(|p| p.ca.parts.serial = vec![2, 1, n]);
    (1..=count).map(|n| one(n).ca.stubbed(by)).collect()
}

#[test]
fn at_most_9_signatures_are_checked() {
    let path = node();
    let good = path.ca_der();
    let check = |candidates: &[Vec<u8>], error: Option<PathError>, count| {
        let (result, checked) = path.run_with(candidates);
        assert_eq!(result.map(drop).err(), error);
        assert_eq!(checked, count);
    };
    let bad_signature = Some(PathError::Ca(E::Signature));

    // The worst case: every candidate passes the cheap checks.
    let bad = variants(&path, "spare", 8);
    check(&bad, bad_signature, 8);
    check(&[&bad[..7], from_ref(&good)].concat(), None, 9);
    // The first good one ends the search, and the leaf is checked once even
    // if its signature is wrong.
    check(&[from_ref(&good), &bad[..7]].concat(), None, 2);
    let forged = path.but(|p| p.leaf_by = "spare");
    let (result, count) = forged.run_with(&variants(&path, "root", 8));
    assert_eq!(
        (result.map(drop), count),
        (Err(PathError::Certificate(E::Signature)), 2)
    );

    // Copies are looked at once.
    check(&vec![bad[0].clone(); 8], bad_signature, 1);
    // Candidates that claim the key and don't have it cost no signature.
    let mut claims = path.ca.clone();
    claims.parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]);
    let claims: Vec<_> = (1..=8)
        .map(|n| {
            claims.parts.serial = vec![2, 1, n];
            claims.stubbed("root")
        })
        .collect();
    check(&claims, Some(PathError::Ca(E::SubjectKeyId)), 0);
}

#[test]
fn over_8_candidates_are_refused() {
    let path = node();
    let good = path.ca_der();
    let too_many = |candidates: &[Vec<u8>]| {
        let (result, count) = path.run_with(candidates);
        assert_eq!(result.map(drop), Err(PathError::TooManyCandidates));
        assert_eq!(count, 0);
    };
    let bad = variants(&path, "spare", 8);
    // Not even if the good one is first, and not if they are all the same.
    too_many(&[from_ref(&good), &bad[..]].concat());
    too_many(&[&bad[..], from_ref(&good)].concat());
    too_many(&vec![good.clone(); 9]);
    too_many(&vec![Vec::new(); 9]);
    let (result, _) = path.run_with(&vec![good; 8]);
    assert!(result.is_ok());
}

#[test]
fn a_candidate_that_isnt_the_issuer_is_skipped() {
    let path = node();
    let good = path.ca_der();
    let (none, count) = path.run_with(&[]);
    assert_eq!((none.map(drop), count), (Err(PathError::NoIssuer), 0));
    let mut cut = good.clone();
    cut.pop();
    let mut next = path.ca.clone();
    next.parts.subject = ca_name("realm", "ASPIS RPC CA G2");
    let others = [
        Vec::new(),
        vec![0x30],
        vec![0xff; 20_000],
        cut,
        next.stubbed("root"),
        column("https-ca").stubbed("root"),
        column("cross").stubbed("root"),
    ];
    let (result, count) = path.run_with(&others);
    assert_eq!((result.map(drop), count), (Err(PathError::NoIssuer), 0));
    let (result, count) = path.run_with(&[&others[..], &[good]].concat());
    assert_eq!((result.map(drop), count), (Ok(()), 2));
}

/// Two CA certificates with one name and two keys, both by the root. The
/// leaf's key identifier says which one is meant, and the other is never
/// used: not to accept a leaf that it signed, and not to look at more keys.
#[test]
fn a_ca_of_the_same_name_with_another_key_is_skipped() {
    let path = node();
    let twin = path.but(|p| {
        p.leaf_by = "spare";
        p.ca.parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]);
        set(&mut p.ca, &id_ce(14), Some((false, ski("spare"))));
    });
    // It is a good CA, for a leaf that names its key.
    twin.but(|p| set(&mut p.leaf, &id_ce(35), Some((false, aki("spare")))))
        .accepted("its own leaf");
    twin.refused(PathError::NoIssuer, "a leaf that names the other key");
    let both = [twin.ca_der(), path.ca_der()];
    let (result, count) = twin.run_with(&both);
    assert_eq!(
        (result.map(drop), count),
        (Err(PathError::Certificate(E::Signature)), 2)
    );
    let (result, count) = path.run_with(&both);
    let answer = result.unwrap();
    assert_eq!(
        (answer.lookup().leaf.issuer_key, count),
        (PKI.rpc.key_id(), 2)
    );
}

/// The error is the furthest candidate's, in any order, and a bad
/// candidate never hides a good one.
#[test]
fn the_furthest_error_is_reported() {
    let path = node();
    let other = pki::partner_policy();
    let policy = policies(&[other.nodes().as_bytes()]);
    let der = |change: &dyn Fn(&mut Path)| path.but(change).ca_der();
    // From the least far to the furthest.
    let steps = [
        (column("cross").stubbed("root"), PathError::NoIssuer),
        (
            der(&|p| set(&mut p.ca, &id_ce(30), Some((true, rpc_constraints("test"))))),
            PathError::Ca(E::NameConstraints),
        ),
        (
            der(&|p| p.ca.parts.not_after = date(b"261231235959Z")),
            PathError::CaDates,
        ),
        (
            der(&|p| set(&mut p.ca, &id_ce(32), Some((false, policy.clone())))),
            PathError::Policy,
        ),
        (der(&|p| p.ca_by = "spare"), PathError::Ca(E::Signature)),
    ];
    for (i, (near, _)) in steps.iter().enumerate() {
        for (far, error) in &steps[i..] {
            for candidates in [[near, far], [far, near]] {
                let candidates = candidates.map(Clone::clone);
                let (result, _) = path.run_with(&candidates);
                assert_eq!(result.map(drop), Err(*error), "{i}");
                let [a, b] = candidates;
                assert!(path.run_with(&[a, b, path.ca_der()]).0.is_ok(), "{i}");
            }
        }
    }
}

/// Two certificates of one CA, the older one expired: the answer names the
/// one that was used.
#[test]
fn a_renewed_ca_certificate_is_found() {
    let path = node();
    let old = path.but(|p| {
        p.ca.parts.not_after = date(b"261231235959Z");
        p.ca.parts.serial = vec![2, 1, 7];
    });
    for candidates in [[old.ca_der(), path.ca_der()], [path.ca_der(), old.ca_der()]] {
        let answer = path.run_with(&candidates).0.unwrap();
        assert_eq!(answer.lookup().ca.serial, PKI.rpc_ca.serial());
    }
}

/// A chain of the library's own whose workload ends a day after it starts.
#[test]
fn an_expired_real_chain_is_refused() {
    let spec = WorkloadSpec {
        ca: &PKI.rpc,
        principal: pki::workload(),
        key: public("workload"),
        validity: dates(life::WORKLOAD),
    };
    let leaf = pki::sign(&spec.unsigned(serial("workload")).unwrap(), "rpc-ca");
    let ca = [PKI.rpc_ca.as_der()];
    let later = pki::now().plus(life::DAY).unwrap();
    let realm = pki::realm();
    let result = validate(&leaf, &ca, &PKI.anchor, &realm, Purpose::Workload, later);
    assert_eq!(result.map(drop), Err(PathError::Dates));
}

// Without a date: everything but the dates, and then the dates.

/// [`run`] without a time.
fn run_undated(
    leaf: &[u8],
    candidates: &[Vec<u8>],
    path: &Path,
) -> (Result<Undated, PathError>, usize) {
    let mut count = 0;
    let candidates: Vec<&[u8]> = candidates.iter().map(Vec::as_slice).collect();
    let result = validate_undated_with(
        |certificate, key| {
            count += 1;
            stub_check(certificate, key)
        },
        &Certificate::decode(leaf).unwrap(),
        &candidates,
        &PKI.anchor,
        &path.realm,
        path.purpose,
    );
    assert!(count <= MAX_CANDIDATES + 1, "{count}");
    (result, count)
}

/// All that an answer holds: the lookup, the peer's name and its key.
fn all_of(answer: NeedsTree) -> String {
    let lookup = format!("{:?}", answer.lookup());
    let peer = resolve(answer, TreeStatus::Listed, TreeStatus::Listed).unwrap();
    format!("{lookup} {:?} {:?}", peer.name(), peer.key().to_bytes())
}

impl Path {
    /// What the two halves say of these candidates at the path's time.
    fn halves(&self, candidates: &[Vec<u8>]) -> Outcome {
        let (undated, _) = run_undated(&self.leaf_der(), candidates, self);
        undated?.at(UnixTime::new(self.now).unwrap())
    }

    /// Checks that the validator and its two halves say the same of these
    /// candidates, to the last octet, and gives the serial number of the
    /// CA's certificate that was used.
    fn same(&self, candidates: &[Vec<u8>], what: &str) -> Result<Vec<u8>, PathError> {
        let whole = self.run_with(candidates).0;
        let used = |answer: &NeedsTree| format!("{:?}", answer.lookup().ca.serial).into_bytes();
        let serial = whole.as_ref().map(used).map_err(|error| *error);
        let halves = self.halves(candidates).map(all_of);
        assert_eq!(whole.map(all_of), halves, "{what}");
        serial
    }
}

/// Every path of the table has one fault or none.
#[test]
fn the_dates_can_come_last() {
    for change in changes() {
        let what = format!("{}: {}", change.path, change.what);
        let path = &change.changed;
        let candidates = [path.ca_der()];
        let found = path.same(&candidates, &what).map(drop);
        assert_eq!(found, change.expected, "{what}");
        // Only a wrong date costs more signature checks than it did.
        let (undated, count) = run_undated(&path.leaf_der(), &candidates, path);
        let expected = match change.expected {
            Err(PathError::RootDates | PathError::Dates | PathError::CaDates) => {
                assert!(undated.is_ok(), "{what}");
                2
            }
            _ => path.run().1,
        };
        assert_eq!(count, expected, "{what}: signatures checked");
    }
}

/// With two faults, one of them a date, the validator finds the date first,
/// since that costs nothing. Without a date the other is what there is to
/// find.
#[test]
fn a_wrong_date_and_a_wrong_signature_differ() {
    let expired_ca = |p: &mut Path| p.ca.parts.not_after = date(b"261231235959Z");
    let signature = PathError::Certificate(E::Signature);
    let of_ca = PathError::Ca(E::Signature);
    let late = NOW + 30 * life::DAY;
    for (path, dated, undated) in [
        (
            node().but(|p| {
                p.now = late;
                p.leaf_by = "spare";
            }),
            (PathError::Dates, 0),
            (signature, 2),
        ),
        (
            node().but(|p| {
                p.now = late;
                p.ca_by = "spare";
            }),
            (PathError::Dates, 0),
            (of_ca, 1),
        ),
        (
            node().but(|p| {
                expired_ca(p);
                p.ca_by = "spare";
            }),
            (PathError::CaDates, 0),
            (of_ca, 1),
        ),
    ] {
        let (answer, count) = path.run();
        assert_eq!((answer.map(drop), count), (Err(dated.0), dated.1));
        let (answer, count) = run_undated(&path.leaf_der(), &[path.ca_der()], &path);
        assert_eq!((answer.map(drop), count), (Err(undated.0), undated.1));
    }

    // One candidate has the wrong date and another the wrong signature. The
    // second is gone when the dates are compared.
    let path = node();
    let old = path.but(expired_ca).ca_der();
    let forged = path.but(|p| p.ca_by = "spare").ca_der();
    for candidates in [[old.clone(), forged.clone()], [forged, old]] {
        let whole = path.run_with(&candidates).0.map(drop);
        assert_eq!(whole, Err(of_ca));
        let halves = path.halves(&candidates).map(drop);
        assert_eq!(halves, Err(PathError::CaDates));
    }
}

/// The CA's certificate was renewed, and the peer sends both. The first
/// whose dates fit is taken, wherever it stands.
#[test]
fn a_renewed_ca_certificate_is_found_without_a_date() {
    let with = |serial: u8, from: &[u8], to: &[u8]| {
        let path = node().but(|p| {
            p.ca.parts.serial = vec![2, 1, serial];
            p.ca.parts.not_before = date(from);
            p.ca.parts.not_after = date(to);
        });
        path.ca_der()
    };
    let old = with(7, b"261231000000Z", b"270102000000Z");
    let new = with(8, b"270101120000Z", b"270104000000Z");
    let at = |candidates: &[Vec<u8>; 2], hours: i64| {
        let path = node().but(|p| p.now = NOW + hours * 3_600);
        let what = format!("{hours} h");
        path.same(candidates, &what)
    };
    let alone = |der: &Vec<u8>, hours: i64| {
        let path = node().but(|p| p.now = NOW + hours * 3_600);
        Ok(path.same(std::slice::from_ref(der), "alone").unwrap())
    };
    for candidates in [[old.clone(), new.clone()], [new.clone(), old.clone()]] {
        // Only the old one, both, only the new one, and neither.
        assert_eq!(at(&candidates, 6), alone(&old, 6));
        assert_eq!(at(&candidates, 18), alone(&candidates[0], 18));
        assert_eq!(at(&candidates, 48), alone(&new, 48));
        assert_eq!(at(&candidates, 80), Err(PathError::CaDates));
    }
    assert_ne!(alone(&old, 18), alone(&new, 18));
}

/// The first and the last second of each of the three certificates, and the
/// one before and the one after.
#[test]
fn each_date_counts_to_the_second() {
    // Wider than the period under test at both ends.
    let wide = |p: &mut Path| {
        p.leaf.parts.not_before = date(b"261231000000Z");
        p.leaf.parts.not_after = date(b"270106235959Z");
        p.ca.parts.not_before = date(b"261201000000Z");
    };
    let leaf = |p: &mut Path| {
        p.leaf.parts.not_before = date(b"270102000000Z");
        p.leaf.parts.not_after = date(b"270103000000Z");
    };
    let ca = |p: &mut Path| {
        p.ca.parts.not_before = date(b"270102000000Z");
        p.ca.parts.not_after = date(b"270103000000Z");
    };
    let outlives = |p: &mut Path| {
        p.leaf.parts.not_before = date(b"461230000000Z");
        p.leaf.parts.not_after = date(b"470101000000Z");
        p.ca.parts.not_before = date(b"451231000000Z");
        p.ca.parts.not_after = date(b"481230000000Z");
    };
    let (first, last) = (NOW + life::DAY, NOW + 2 * life::DAY);
    let root = *PKI.anchor.validity();
    let (root_first, root_last) = (root.not_before().seconds(), root.not_after().seconds());
    let valid = node().but(wide);
    for (what, path, inside, outside, error) in [
        ("leaf", valid.but(leaf), first, first - 1, PathError::Dates),
        ("leaf", valid.but(leaf), last, last + 1, PathError::Dates),
        ("CA", valid.but(ca), first, first - 1, PathError::CaDates),
        ("CA", valid.but(ca), last, last + 1, PathError::CaDates),
        (
            "root",
            valid.clone(),
            root_first,
            root_first - 1,
            PathError::RootDates,
        ),
        (
            "root",
            valid.but(outlives),
            root_last,
            root_last + 1,
            PathError::RootDates,
        ),
    ] {
        let at = |now| {
            let path = path.but(|p| p.now = now);
            path.same(&[path.ca_der()], what).map(drop)
        };
        assert_eq!(at(inside), Ok(()), "{what} at {inside}");
        assert_eq!(at(outside), Err(error), "{what} at {outside}");
    }
}

/// One check for each candidate and one for the leaf, as with a date. Only
/// the search doesn't end at the first good candidate.
#[test]
fn at_most_9_signatures_are_checked_without_a_date() {
    let path = node();
    let good = path.ca_der();
    let check = |leaf: &[u8], candidates: &[Vec<u8>], error: Option<PathError>, count| {
        let (result, checked) = run_undated(leaf, candidates, &path);
        assert_eq!(result.map(drop).err(), error);
        assert_eq!(checked, count);
    };
    let leaf = path.leaf_der();
    let bad = variants(&path, "spare", 8);
    let of_ca = Some(PathError::Ca(E::Signature));
    check(&leaf, &bad, of_ca, 8);
    check(&leaf, &[&bad[..7], from_ref(&good)].concat(), None, 9);
    check(&leaf, &[from_ref(&good), &bad[..7]].concat(), None, 9);
    check(&leaf, &variants(&path, "root", 8), None, 9);
    // A leaf with a wrong signature ends the search.
    let forged = path.but(|p| p.leaf_by = "spare").leaf_der();
    let of_leaf = Some(PathError::Certificate(E::Signature));
    check(&forged, &variants(&path, "root", 8), of_leaf, 2);
    check(&leaf, &vec![good.clone(); 8], None, 2);
    check(&leaf, &vec![good; 9], Some(PathError::TooManyCandidates), 0);
    check(&leaf, &[], Some(PathError::NoIssuer), 0);
}

/// With real signatures, and a leaf that ends a day after it starts.
#[test]
fn a_real_chain_waits_for_its_date() {
    let spec = WorkloadSpec {
        ca: &PKI.rpc,
        principal: pki::workload(),
        key: public("workload"),
        validity: dates(life::WORKLOAD),
    };
    let leaf = pki::sign(&spec.unsigned(serial("workload")).unwrap(), "rpc-ca");
    let realm = pki::realm();
    let ask = |leaf: &Certificate| {
        let ca = [PKI.rpc_ca.as_der()];
        validate_undated(leaf, &ca, &PKI.anchor, &realm, Purpose::Workload)
    };
    let answer = ask(&leaf).unwrap();
    // It says nothing before it has a date, not even by printing it.
    assert_eq!(format!("{answer:?}"), "Undated { .. }");
    let answer = answer.at(pki::now()).unwrap();
    let peer = resolve(answer, TreeStatus::Listed, TreeStatus::Listed).unwrap();
    assert_eq!(peer.key(), public("workload"));

    let later = pki::now().plus(life::DAY).unwrap();
    let late = ask(&leaf).unwrap().at(later).map(drop);
    assert_eq!(late, Err(PathError::Dates));
    let forged = Certificate::decode(&column("workload").signed("root")).unwrap();
    let forged = ask(&forged).map(drop);
    assert_eq!(forged, Err(PathError::Certificate(E::Signature)));
}

// The tree-signing key.

/// Validates a tree-signing key's certificate with a stub signature by
/// `by`.
fn tree(column: &Column, by: &str, now: i64) -> Result<(), PathError> {
    let mut count = 0;
    let result = validate_tree_signer_with(
        |certificate, key| {
            count += 1;
            stub_check(certificate, key)
        },
        &Certificate::decode(&column.stubbed(by)).unwrap(),
        &PKI.anchor,
        EnterpriseNumber::example(),
        UnixTime::new(now).unwrap(),
    )
    .map(drop);
    let checked = matches!(result, Ok(()) | Err(PathError::Certificate(E::Signature)));
    assert_eq!(count, usize::from(checked), "{result:?}");
    result
}

#[test]
fn a_tree_signer_is_one_the_root_certified() {
    let bad = |error| Err(PathError::Certificate(error));
    let good = column("tree");
    assert_eq!(tree(&good, "root", NOW), Ok(()));
    for by in ["tree", "rpc-ca", "partner-root"] {
        assert_eq!(tree(&good, by, NOW), bad(E::Signature));
    }
    for (oid, critical, value) in good.extensions.clone() {
        let changed = good.with(&oid, None);
        assert_eq!(tree(&changed, "root", NOW), bad(extension_error(&oid)));
        let changed = good.with(&oid, Some((!critical, value)));
        assert_eq!(tree(&changed, "root", NOW), bad(E::Critical));
    }
    for (id, value, error) in [
        (
            37,
            seq(&[TREE.to_vec(), SERVER.to_vec()]),
            E::ExtendedKeyUsage,
        ),
        (37, seq(&[ANY_PURPOSE.to_vec()]), E::ExtendedKeyUsage),
        (17, san(&[text(0x82, "realm.test")]), E::SubjectAltName),
        (19, CA_0.to_vec(), E::BasicConstraints),
        (15, CA_USAGE.to_vec(), E::KeyUsage),
        (54, vec![2, 1, 0], E::UnknownExtension),
    ] {
        let changed = good.with(&id_ce(id), Some((true, value)));
        assert_eq!(tree(&changed, "root", NOW), bad(error), "{id}");
    }

    let mut changed = good.clone();
    changed.parts.subject = ca_name("partner", "ASPIS Tree G1");
    assert_eq!(tree(&changed, "root", NOW), Err(PathError::Realm));
    changed.parts.subject = ca_name("realm", "ASPIS Tree G2");
    assert_eq!(tree(&changed, "root", NOW), Ok(()));
    let mut changed = good.clone();
    changed.parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]);
    assert_eq!(tree(&changed, "root", NOW), bad(E::SubjectKeyId));
    let mut changed = good.clone();
    changed.parts.not_before = date(b"270101000000Z");
    changed.parts.not_after = date(b"270101000001Z");
    for (now, expected) in [
        (NOW - 1, Err(PathError::Dates)),
        (NOW, Ok(())),
        (NOW + 1, Ok(())),
        (NOW + 2, Err(PathError::Dates)),
        (NOW - life::DAY, Err(PathError::RootDates)),
    ] {
        assert_eq!(tree(&changed, "root", now), expected, "{now}");
    }
}

/// Neither a leaf nor a CA signs the tree.
#[test]
fn nothing_else_is_a_tree_signer() {
    for column in columns() {
        let expected = match column.file {
            "tree" => Ok(()),
            _ => Err(PathError::Certificate(E::Subject)),
        };
        assert_eq!(tree(&column, "root", NOW), expected, "{}", column.file);
    }
    // Another enterprise number's purpose.
    let number = EnterpriseNumber::new(1).unwrap();
    let result = validate_tree_signer(&PKI.tree, &PKI.anchor, number, pki::now());
    assert_eq!(
        result.map(drop),
        Err(PathError::Certificate(E::ExtendedKeyUsage))
    );
}

#[test]
fn the_roots_crl_decides_on_the_tree_signer() {
    use aspis_x509::Validity;
    use aspis_x509::crl::{CrlSpec, Revocation};

    let answer = || {
        let number = EnterpriseNumber::example();
        validate_tree_signer(&PKI.tree, &PKI.anchor, number, pki::now()).unwrap()
    };
    let list = |anchor: &TrustAnchor, by, revoked: &[&Certificate]| {
        let revocations: Vec<_> = revoked
            .iter()
            .map(|c| Revocation {
                serial: *c.serial(),
                at: pki::now(),
                reason: None,
            })
            .collect();
        let spec = CrlSpec {
            anchor,
            number: 1,
            updates: Validity::new(pki::now(), pki::now().plus(life::DAY).unwrap()).unwrap(),
            revocations: &revocations,
        };
        let crl = pki::sign(&spec.unsigned().unwrap(), by);
        crl.verify(anchor).unwrap()
    };
    let signer = answer().resolve(&list(&PKI.anchor, "root", &[])).unwrap();
    assert_eq!(signer.key(), public("tree"));
    assert_eq!(signer.generation(), 1);
    let others = [&PKI.rpc_ca, &PKI.cross];
    assert!(
        answer()
            .resolve(&list(&PKI.anchor, "root", &others))
            .is_ok()
    );
    let revoked = list(&PKI.anchor, "root", &[&PKI.rpc_ca, &PKI.tree]);
    assert_eq!(
        answer().resolve(&revoked).map(drop),
        Err(PathError::Revoked)
    );

    // Another realm's root, one of the same name with another key, and one
    // of another name with the same key.
    let partner = TrustAnchor::from_root(&PKI.partner_root, &pki::partner()).unwrap();
    let root = |generation, by| {
        let name = CaName::new(pki::realm(), Role::Root, generation).unwrap();
        let spec = RootSpec {
            name: &name,
            key: public(by),
            validity: dates(life::ROOT),
        };
        let certificate = pki::sign(&spec.unsigned(serial("another root")).unwrap(), by);
        TrustAnchor::from_root(&certificate, &pki::realm()).unwrap()
    };
    let (twin, renamed) = (root(1, "next-root"), root(2, "root"));
    for (anchor, by) in [
        (&partner, "partner-root"),
        (&twin, "next-root"),
        (&renamed, "root"),
    ] {
        let crl = list(anchor, by, &[]);
        assert_eq!(answer().resolve(&crl).map(drop), Err(PathError::Crl));
    }
}
