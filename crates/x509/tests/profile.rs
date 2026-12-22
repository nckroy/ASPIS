// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The profile (ADR 0083, rules 3 and 5 to 8). Each column is written here
//! a second time, by hand, and compared with what the library writes. Then
//! each certificate is changed in one place at a time, and must be refused
//! with that place's own error.

mod common;

use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_x509::issue::{
    CaSpec, CrossSpec, GenesisSpec, NodeSpec, RootSpec, ServerSpec, TreeSpec, WorkloadSpec,
};
use aspis_x509::time::life;
use aspis_x509::{
    CaCertificate, Certificate, EnterpriseNumber, ProfileError, Role, TrustAnchor, UnixTime,
    Validity, WriteError,
};
use common::columns::*;
use common::pki::{self, PKI, dates, name, public, serial};
use common::{common_name, id_ce, tlv};

type E = ProfileError;

/// The two statements of the profile agree, octet for octet. The committed
/// files carry each signature, so this is the whole certificate.
#[test]
fn each_column_is_what_the_library_writes() {
    let columns = columns();
    assert_eq!(columns.len(), PKI.profiles.len());
    for column in columns {
        let golden = std::fs::read(pki::data(&format!("{}.cer", column.file))).unwrap();
        assert!(column.build() == golden, "{}", column.file);
        assert_eq!(column.check(), Ok(()), "{}", column.file);
    }
}

/// For each extension the profile knows: its error, and values that decode.
/// Among them is every value that some column has.
fn values() -> Vec<(Vec<u8>, E, Vec<Vec<u8>>)> {
    let nodes = pki::policy().nodes().as_bytes().to_vec();
    let servers = pki::policy().servers().as_bytes().to_vec();
    let [v4, v6] = any_ip();
    let realm_uri = || text(0x86, "realm.test");
    let any_dns = || vec![0x82, 0];
    let node_uri = || {
        text(
            0x86,
            &format!(
                "spiffe://realm.test/{}-000000000000f000-01-0001-0000000000",
                pki::node()
            ),
        )
    };
    let qualified = {
        // The policy with a qualifier: 1.3.6.1.5.5.7.2.1, a URL.
        let cps = [
            &[6, 8, 0x2b, 6, 1, 5, 5, 7, 2, 1][..],
            &text(0x16, "http://a"),
        ]
        .concat();
        let qualifiers = seq(&[tlv(0x30, &[&cps])]);
        seq(&[tlv(0x30, &[&tlv(6, &[&nodes]), &qualifiers])])
    };
    let mut lists = vec![
        (
            id_ce(19),
            E::BasicConstraints,
            vec![
                CA.to_vec(),
                CA_0.to_vec(),
                NO_CA.to_vec(),
                vec![0x30, 6, 1, 1, 0xff, 2, 1, 1],
                vec![0x30, 3, 2, 1, 0],
            ],
        ),
        (
            id_ce(15),
            E::KeyUsage,
            vec![
                CA_USAGE.to_vec(),
                LEAF_USAGE.to_vec(),
                // keyCertSign alone, all three, and nonRepudiation too.
                vec![3, 2, 2, 4],
                vec![3, 2, 1, 0x86],
                vec![3, 2, 6, 0xc0],
            ],
        ),
        (
            id_ce(17),
            E::SubjectAltName,
            vec![
                san(&[text(0x86, "spiffe://realm.test")]),
                san(&[text(0x86, "spiffe://partner.test")]),
                san(&[text(0x86, "spiffe://realm.test/")]),
                san(&[node_uri()]),
                san(&[node_uri(), text(0x82, "realm.test")]),
                san(&[text(0x82, "realm.test")]),
                san(&[text(0x82, "www.realm.test"), text(0x82, "realm.test")]),
                san(&[text(0x82, "*.realm.test")]),
                san(&[tlv(0x87, &[&[192, 0, 2, 1]])]),
                san(&[text(0x81, "root@realm.test")]),
            ],
        ),
        (
            id_ce(30),
            E::NameConstraints,
            vec![
                rpc_constraints("realm.test"),
                rpc_constraints("partner.test"),
                rpc_constraints("test"),
                https_constraints("realm.test"),
                https_constraints("partner.test"),
                // Without one exclusion, with two in another order, and
                // with one list only.
                constraints(&[realm_uri()], &[v4.clone(), v6.clone()]),
                constraints(&[realm_uri()], &[any_dns(), v4.clone()]),
                constraints(&[realm_uri()], &[any_dns(), v6.clone(), v4.clone()]),
                constraints(&[text(0x82, "realm.test")], &[v4.clone(), v6.clone()]),
                constraints(
                    &[realm_uri(), text(0x82, "realm.test")],
                    &[any_dns(), v4, v6],
                ),
                seq(&[tlv(0xa0, &[&tlv(0x30, &[&realm_uri()])])]),
            ],
        ),
        (
            id_ce(37),
            E::ExtendedKeyUsage,
            vec![
                seq(&[SERVER.to_vec(), CLIENT.to_vec()]),
                seq(&[CLIENT.to_vec(), SERVER.to_vec()]),
                seq(&[SERVER.to_vec()]),
                seq(&[CLIENT.to_vec()]),
                seq(&[TREE.to_vec()]),
                seq(&[TREE.to_vec(), SERVER.to_vec()]),
                seq(&[ANY_PURPOSE.to_vec()]),
                seq(&[SERVER.to_vec(), CLIENT.to_vec(), ANY_PURPOSE.to_vec()]),
            ],
        ),
        (
            id_ce(32),
            E::CertificatePolicies,
            vec![
                policies(&[&nodes]),
                policies(&[&servers]),
                policies(&[pki::partner_policy().nodes().as_bytes()]),
                policies(&[&nodes, &servers]),
                policies(&[&[0x55, 0x1d, 0x20, 0]]),
                qualified,
            ],
        ),
        (id_ce(14), E::SubjectKeyId, vec![tlv(4, &[&[7; 19]])]),
        (
            id_ce(35),
            E::AuthorityKeyId,
            vec![
                // Empty, and with the issuer's name and serial number.
                tlv(0x30, &[]),
                tlv(
                    0x30,
                    &[
                        &tlv(0x80, &[&key_id("root")]),
                        &tlv(0xa1, &[&tlv(0xa4, &[&common_name("a")])]),
                        &[0x82, 1, 1],
                    ],
                ),
            ],
        ),
        (
            AIA.to_vec(),
            E::AuthorityInfoAccess,
            vec![
                aia(&ISSUERS, "http://pki.realm.test/rpc-g1.p7c"),
                aia(&ISSUERS, "http://pki.realm.test/rpc-g2.p7c"),
                aia(&ISSUERS, "http://pki.realm.test/https-g1.p7c"),
                aia(&OCSP, "http://pki.realm.test/rpc-g1.p7c"),
            ],
        ),
        (
            id_ce(31),
            E::CrlDistributionPoints,
            vec![
                crl_at("http://pki.realm.test/root-g1.crl"),
                crl_at("http://pki.realm.test/root-g2.crl"),
                crl_at("http://pki.partner.test/root-g1.crl"),
            ],
        ),
        (id_ce(56), E::NoRevAvail, vec![NULL.to_vec()]),
    ];
    for key in pki::KEYS {
        lists[6].2.push(ski(key));
        lists[7].2.push(aki(key));
    }
    for (oid, _, value) in columns().into_iter().flat_map(|c| c.extensions) {
        let list = lists.iter_mut().find(|l| l.0 == oid).unwrap();
        if !list.2.contains(&value) {
            list.2.push(value);
        }
    }
    lists
}

/// Every certificate with every extension missing, critical when it
/// shouldn't be or the other way round, with each other value, or added
/// where the column has none.
#[test]
fn a_changed_extension_has_its_own_error() {
    let mut changes = 0;
    for column in columns() {
        for (oid, error, values) in values() {
            let own = column.extensions.iter().find(|e| e.0 == oid);
            let context = format!("{}, {error}", column.file);
            if let Some((_, critical, value)) = own {
                assert_eq!(column.with(&oid, None).check(), Err(error), "{context}");
                let flipped = column.with(&oid, Some((!critical, value.clone())));
                assert_eq!(flipped.check(), Err(E::Critical), "{context}");
                changes += 2;
            }
            for value in values {
                if own.is_some_and(|e| e.2 == value) {
                    continue;
                }
                for critical in [false, true] {
                    let changed = column.with(&oid, Some((critical, value.clone())));
                    assert_eq!(changed.check(), Err(error), "{context}: {value:02x?}");
                    changes += 1;
                }
            }
        }
    }
    // So a list that went empty would be noticed.
    assert!(changes > 1_000, "{changes}");
}

#[test]
fn other_changes_have_their_own_errors() {
    for column in columns() {
        let file = column.file;
        // policyConstraints, inhibitAnyPolicy and issuerAltName.
        for (oid, value) in [
            (id_ce(36), vec![0x30, 3, 0x80, 1, 0]),
            (id_ce(54), vec![2, 1, 0]),
            (id_ce(18), san(&[text(0x82, "a.test")])),
        ] {
            for critical in [false, true] {
                let changed = column.with(&oid, Some((critical, value.clone())));
                assert_eq!(changed.check(), Err(E::UnknownExtension), "{file}");
            }
        }
        for other in [
            tlv(0x30, &[]),
            common_name("ASPIS RPC CA G1"),
            ca_name("realm", "ASPIS RPC CA G2"),
            ca_name("partner", "ASPIS HTTPS CA G1"),
        ] {
            let mut changed = column.clone();
            if other != column.parts.subject {
                changed.parts.subject = other.clone();
                assert_eq!(changed.check(), Err(E::Subject), "{file}");
            }
            changed = column.clone();
            changed.parts.issuer = other;
            assert_eq!(changed.check(), Err(E::Issuer), "{file}");
        }
        // Another key makes the key identifier wrong.
        let mut changed = column.clone();
        changed.parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]);
        assert_eq!(changed.check(), Err(E::SubjectKeyId), "{file}");

        // A second over 7 days, and a second under.
        let mut changed = column.clone();
        changed.parts.not_after = tlv(0x17, &[b"270107235900Z"]);
        let expected = if column.leaf {
            Err(E::Lifetime)
        } else {
            Ok(())
        };
        assert_eq!(changed.check(), expected, "{file}");
        changed.parts.not_after = tlv(0x17, &[b"270107235859Z"]);
        assert_eq!(changed.check(), Ok(()), "{file}");

        // The order of the extensions is free.
        let mut changed = column.clone();
        changed.extensions.reverse();
        assert_eq!(changed.check(), Ok(()), "{file}");
    }
}

/// No certificate passes for one of another kind.
#[test]
fn every_profile_accepts_its_own_certificate_only() {
    let columns = columns();
    for (file, profile) in &PKI.profiles {
        for column in &columns {
            assert_eq!(
                profile.check(&column.certificate()).is_ok(),
                *file == column.file,
                "{} for a {file}",
                column.file
            );
        }
    }
}

fn anchor(certificate: &Certificate) -> Result<TrustAnchor, ProfileError> {
    TrustAnchor::from_root(certificate, &pki::realm())
}

#[test]
fn only_the_realms_own_root_is_its_anchor() {
    let found = anchor(&PKI.root).unwrap();
    assert_eq!(*found.name(), name(pki::realm(), Role::Root));
    assert_eq!(found.key(), public("root"));
    assert_eq!(found.key_id(), PKI.root.key_id());
    assert_eq!(found.validity(), PKI.root.validity());

    // Another realm's, and what isn't a root.
    for other in [&PKI.partner_root, &PKI.rpc_ca, &PKI.tree, &PKI.node] {
        assert_eq!(anchor(other).map(drop), Err(E::Subject));
    }
    let root = column("root");
    let changed = root.with(&id_ce(19), Some((true, CA_0.to_vec())));
    assert_eq!(
        anchor(&changed.certificate()).map(drop),
        Err(E::BasicConstraints)
    );
    // Anything the profile leaves open is under the signature.
    let mut changed = root.clone();
    changed.parts.serial = vec![2, 1, 1];
    assert_eq!(anchor(&changed.certificate()).map(drop), Err(E::Signature));
    // Octets that aren't a key, with the right identifier.
    let mut changed = root.with(
        &id_ce(14),
        Some((
            false,
            tlv(4, &[&aspis_crypto::hash::sha3_256(&[0x11; 2350])[..20]]),
        )),
    );
    changed.parts.key = tlv(3, &[&[0], &[0x11; 2350]]);
    assert_eq!(anchor(&changed.certificate()).map(drop), Err(E::Key));
}

#[test]
fn a_ca_is_one_its_root_certified() {
    let read = |c: &Certificate| CaCertificate::from_certificate(c, &PKI.anchor);
    let found = read(&PKI.cross).unwrap();
    assert_eq!(*found.name(), name(pki::partner(), Role::RpcCa));
    assert_eq!(found.policy(), pki::partner_policy().nodes());
    assert_eq!(found.key(), public("partner-rpc-ca"));
    assert_eq!(found.key_id(), PKI.cross.key_id());
    assert_eq!(found.validity(), PKI.cross.validity());
    assert_eq!(
        read(&PKI.https_ca).unwrap().policy(),
        pki::policy().servers()
    );

    for other in [&PKI.root, &PKI.tree, &PKI.node, &PKI.genesis] {
        assert_eq!(read(other).map(drop), Err(E::Subject));
    }
    let rpc = column("rpc-ca");
    let nodes = pki::policy().nodes().as_bytes().to_vec();
    let servers = pki::policy().servers().as_bytes().to_vec();
    for wrong in [
        policies(&[&servers]),
        policies(&[&nodes, &nodes]),
        policies(&[&[0x55, 0x1d, 0x20, 0]]),
    ] {
        let changed = rpc.with(&id_ce(32), Some((false, wrong)));
        assert_eq!(
            read(&changed.certificate()).map(drop),
            Err(E::CertificatePolicies)
        );
    }
    let changed = rpc.with(&id_ce(32), None);
    assert_eq!(
        read(&changed.certificate()).map(drop),
        Err(E::CertificatePolicies)
    );
    // Name constraints that aren't those of the name it has.
    let changed = rpc.with(&id_ce(30), Some((true, rpc_constraints("test"))));
    assert_eq!(
        read(&changed.certificate()).map(drop),
        Err(E::NameConstraints)
    );
    let mut changed = rpc.clone();
    changed.parts.serial = vec![2, 1, 1];
    assert_eq!(read(&changed.certificate()).map(drop), Err(E::Signature));

    // Under another realm's root, and under one with the same name and
    // another key.
    let other = TrustAnchor::from_root(&PKI.partner_root, &pki::partner()).unwrap();
    assert_eq!(
        CaCertificate::from_certificate(&PKI.rpc_ca, &other).map(drop),
        Err(E::Issuer)
    );
    let root = name(pki::realm(), Role::Root);
    let twin = RootSpec {
        name: &root,
        key: public("next-root"),
        validity: dates(life::ROOT),
    };
    let twin = pki::sign(&twin.unsigned(serial("next-root")).unwrap(), "next-root");
    assert_eq!(
        CaCertificate::from_certificate(&PKI.rpc_ca, &anchor(&twin).unwrap()).map(drop),
        Err(E::AuthorityKeyId)
    );
}

fn node_spec() -> NodeSpec<'static> {
    NodeSpec {
        ca: &PKI.rpc,
        node: pki::node(),
        key: public("node"),
        validity: dates(life::NODE),
    }
}

#[test]
fn signing_takes_two_steps() {
    let unsigned = node_spec().unsigned(serial("node")).unwrap();
    assert_eq!(unsigned.message(), PKI.node.tbs());
    assert_eq!(
        unsigned.prehash(),
        aspis_crypto::composite::prehash(PKI.node.tbs())
    );
    assert_eq!(unsigned.signer(), public("rpc-ca"));

    // Another key's signature, another message's, and another context's.
    let random = pki::octets("signing");
    let sign = |key: &str, message: &[u8], context: &[u8]| {
        pki::key(key).sign(message, context, &random).unwrap()
    };
    let refused = Err(WriteError::Profile(E::Signature));
    let message = unsigned.message();
    for signature in [
        sign("https-ca", message, b""),
        sign("node", message, b""),
        sign("rpc-ca", &message[1..], b""),
        sign("rpc-ca", message, b"x"),
    ] {
        assert_eq!(unsigned.finish(&signature).map(drop), refused);
    }
    // A failure spoils nothing.
    let made = unsigned.finish(&sign("rpc-ca", message, b"")).unwrap();
    assert_eq!(made.tbs(), PKI.node.tbs());
    assert_eq!(made.verify(public("rpc-ca")), Ok(()));
}

/// The dates from `start` to `end`, seconds after the PKI's own time.
fn between(start: i64, end: i64) -> Validity {
    let at = |s| UnixTime::new(pki::NOW + s).unwrap();
    Validity::new(at(start), at(end)).unwrap()
}

#[track_caller]
fn refused<T>(result: Result<T, WriteError>, error: WriteError) {
    assert_eq!(result.map(drop), Err(error));
}

#[test]
fn the_writer_refuses_a_wrong_name() {
    let realm = pki::realm();
    let s = serial("refused");
    // A role that isn't the specification's.
    for role in [Role::RpcCa, Role::HttpsCa, Role::Tree] {
        let spec = RootSpec {
            name: &name(realm.clone(), role),
            key: public("root"),
            validity: dates(life::ROOT),
        };
        refused(spec.unsigned(s), WriteError::Role);
    }
    let tree = |name: &aspis_x509::CaName, key: &str| {
        TreeSpec {
            anchor: &PKI.anchor,
            name,
            key: public(key),
            number: EnterpriseNumber::example(),
            validity: dates(life::CA),
        }
        .unsigned(s)
        .map(drop)
    };
    refused(
        tree(&name(realm.clone(), Role::Root), "tree"),
        WriteError::Role,
    );
    refused(
        tree(&name(pki::partner(), Role::Tree), "tree"),
        WriteError::Realm,
    );
    refused(
        tree(&name(realm.clone(), Role::Tree), "root"),
        WriteError::KeyReuse,
    );
    // Each kind of CA certifies its own kind of leaf.
    refused(
        NodeSpec {
            ca: &PKI.https,
            ..node_spec()
        }
        .unsigned(s),
        WriteError::Role,
    );
    // A CA of another realm is cross-certified, and the realm's own isn't.
    let own = |request| CaSpec {
        anchor: &PKI.anchor,
        request,
        validity: dates(life::CA),
    };
    let cross = |request| CrossSpec {
        anchor: &PKI.anchor,
        request,
        validity: dates(life::CA),
    };
    refused(own(&PKI.partner_request).unsigned(s), WriteError::Realm);
    refused(cross(&PKI.rpc_ca_request).unsigned(s), WriteError::Realm);
    // Only an RPC CA is cross-certified.
    refused(cross(&PKI.https_ca_request).unsigned(s), WriteError::Role);
}

#[test]
fn the_writer_refuses_a_wrong_principal() {
    let s = serial("refused");
    // Not a version 8 UUID, so no node's authority.
    let node = Uuid::from_octets([0x11; 16]);
    refused(
        NodeSpec {
            node,
            ..node_spec()
        }
        .unsigned(s),
        WriteError::ObjectId,
    );

    let workload = |principal| {
        WorkloadSpec {
            ca: &PKI.rpc,
            principal,
            key: public("workload"),
            validity: dates(life::WORKLOAD),
        }
        .unsigned(s)
        .map(drop)
    };
    assert_eq!(workload(pki::workload()), Ok(()));
    let id = |authority, sequence, version, class| {
        ObjectId::from_parts(
            authority,
            sequence,
            version,
            class,
            Random::from_octets([1; 5]),
        )
    };
    let (minted, one) = (ObjectId::FIRST_MINTED, ObjectId::VERSION_1);
    for wrong in [
        aspis_object_id::well_known::node_object(pki::node()).unwrap(),
        id(pki::node(), minted, one, Class::NODE),
        id(pki::node(), minted, one, Class::REALM),
        id(pki::node(), minted - 1, one, Class::PRINCIPAL),
        id(pki::node(), minted, one + 1, Class::PRINCIPAL),
        id(node, minted, one, Class::PRINCIPAL),
    ] {
        refused(workload(wrong), WriteError::ObjectId);
    }
}

#[test]
fn the_writer_refuses_a_key_with_another_use() {
    let s = serial("refused");
    for key in ["genesis", "rpc-ca"] {
        let spec = NodeSpec {
            key: public(key),
            ..node_spec()
        };
        refused(spec.unsigned(s), WriteError::KeyReuse);
    }
    let genesis = GenesisSpec {
        realm: &pki::realm(),
        genesis_key: public("genesis"),
        key: public("genesis"),
        validity: dates(life::NODE),
    };
    refused(genesis.unsigned(s), WriteError::KeyReuse);
    let request = pki::ca_request(&name(pki::realm(), Role::RpcCa), &pki::policy(), "root");
    let spec = CaSpec {
        anchor: &PKI.anchor,
        request: &request
            .as_ca_request(&pki::realm(), &pki::policy())
            .unwrap(),
        validity: dates(life::CA),
    };
    refused(spec.unsigned(s), WriteError::KeyReuse);
}

#[test]
fn the_writer_refuses_dates_that_dont_fit() {
    let s = serial("refused");
    let node = |validity| {
        NodeSpec {
            validity,
            ..node_spec()
        }
        .unsigned(s)
        .map(drop)
    };
    // 7 days are the most, both ends counted.
    assert_eq!(node(between(0, life::NODE - 1)), Ok(()));
    refused(
        node(between(0, life::NODE)),
        WriteError::Profile(E::Lifetime),
    );
    // The CA's certificate ends 61 seconds before 3 years from now.
    let end = life::CA - 61;
    assert_eq!(node(between(end - 60, end)), Ok(()));
    refused(node(between(end - 60, end + 1)), WriteError::Outlives);

    // The same for a CA under its root.
    let ca = |validity| {
        CaSpec {
            anchor: &PKI.anchor,
            request: &PKI.rpc_ca_request,
            validity,
        }
        .unsigned(s)
        .map(drop)
    };
    let end = life::ROOT - 61;
    assert_eq!(ca(between(0, end)), Ok(()));
    refused(ca(between(0, end + 1)), WriteError::Outlives);

    // The default dates start a minute early, inside the life.
    let default = dates(life::NODE);
    assert_eq!(default, between(-60, life::NODE - 61));
    assert_eq!(default.seconds(), life::NODE);
    let now = pki::now();
    assert!(Validity::issued(now, 1).is_ok());
    assert!(Validity::issued(now, 0).is_err());
    assert!(Validity::issued(now, i64::MIN).is_err());
    assert!(Validity::issued(now, i64::MAX).is_err());
    assert!(Validity::issued(UnixTime::new(59).unwrap(), 100).is_err());
}

#[test]
fn a_server_has_names_in_its_realm() {
    let spec = |hosts: &[&str]| {
        ServerSpec {
            ca: &PKI.https,
            hosts,
            key: public("server"),
            validity: dates(life::NODE),
        }
        .unsigned(serial("refused"))
        .map(drop)
    };
    // The most names, each as long as a name may be.
    let longest: Vec<String> = (0..16u8)
        .map(|i| {
            let label = String::from_utf8(vec![b'a' + i; 63]).unwrap();
            let rest = 253 - 3 * 64 - "realm.test".len() - 1;
            format!("{label}.{label}.{label}.{}.realm.test", &label[..rest])
        })
        .collect();
    let mut longest: Vec<&str> = longest.iter().map(String::as_str).collect();
    assert!(longest.iter().all(|host| host.len() == 253));
    assert_eq!(spec(&longest), Ok(()));
    longest.push("realm.test");
    refused(spec(&longest), WriteError::Host);
    refused(spec(&[]), WriteError::Host);
    refused(spec(&["realm.test", "realm.test"]), WriteError::Host);

    // One octet over, in labels that are short enough.
    let too_long = longest[0].replace(".realm.test", "a.realm.test");
    assert_eq!(too_long.len(), 254);
    for host in [
        "",
        "test",
        "partner.test",
        "evilrealm.test",
        "realm.test.",
        ".realm.test",
        "a..realm.test",
        "*.realm.test",
        "WWW.realm.test",
        "a_b.realm.test",
        "-a.realm.test",
        "a-.realm.test",
        "realm.test\0",
        "evil.org\0.realm.test",
        "192.0.2.1",
        &too_long,
    ] {
        refused(spec(&[host]), WriteError::Host);
        refused(spec(&["realm.test", host]), WriteError::Host);
    }
}
