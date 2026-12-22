// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The founding node's first certificate (ADR 0029; ADR 0083, rule 3).

mod common;

use aspis_object_id::authority;
use aspis_x509::genesis::verify_genesis;
use aspis_x509::issue::GenesisSpec;
use aspis_x509::path::{Purpose, validate};
use aspis_x509::time::life;
use aspis_x509::{Certificate, PathError, ProfileError as E, UnixTime};
use common::columns::*;
use common::pki::{self, NOW, PKI, dates, public, serial};
use common::{common_name, id_ce, tlv};

/// Verifies `der` as the certificate of the node with the genesis key
/// `genesis`, at `now`.
fn verify(der: &[u8], genesis: &str, now: i64) -> Result<(), PathError> {
    let certificate = Certificate::decode(der).unwrap();
    let now = UnixTime::new(now).unwrap();
    verify_genesis(&certificate, public(genesis), &pki::realm(), now).map(drop)
}

/// Verifies `column`, which the genesis key has signed.
fn signed(column: &Column) -> Result<(), PathError> {
    verify(&column.signed("genesis"), "genesis", NOW)
}

fn bad(error: E) -> Result<(), PathError> {
    Err(PathError::Certificate(error))
}

#[test]
fn the_genesis_key_vouches_for_the_operational_key() {
    let genesis = public("genesis");
    let found = verify_genesis(&PKI.genesis, genesis, &pki::realm(), pki::now()).unwrap();
    assert_eq!(found.key(), public("node"));
    assert_eq!(found.node(), authority::node(&genesis.to_bytes()));
    assert!(found.identity().is_node());
    assert_eq!(found.identity().id().authority(), found.node());
    assert_eq!(*found.identity().realm(), pki::realm());
}

/// The node's name is its genesis key's, wherever it stands.
#[test]
fn the_name_follows_from_the_key() {
    let column = column("genesis");
    // Another node's genesis key, though it signs for this one's name, or
    // for its own.
    assert_eq!(
        verify(&column.signed("spare"), "spare", NOW),
        bad(E::Subject)
    );
    let node = authority::node(&public("spare").to_bytes()).to_string();
    let uri = format!("spiffe://realm.test/{node}-000000000000f000-01-0001-0000000000");
    let other = Some((true, san(&[text(0x86, &uri)])));

    let mut changed = column.clone();
    changed.parts.subject = common_name(&node);
    assert_eq!(signed(&changed), bad(E::Subject));
    let mut changed = column.clone();
    changed.parts.issuer = common_name(&node);
    assert_eq!(signed(&changed), bad(E::Issuer));
    assert_eq!(
        signed(&column.with(&id_ce(17), other.clone())),
        bad(E::SubjectAltName)
    );

    let mut spare = column.with(&id_ce(17), other);
    spare.parts.subject = common_name(&node);
    spare.parts.issuer = common_name(&node);
    let spare = spare.with(&id_ce(35), Some((false, aki("spare"))));
    assert_eq!(verify(&spare.signed("spare"), "spare", NOW), Ok(()));
    assert_eq!(
        verify(&spare.signed("spare"), "genesis", NOW),
        bad(E::Subject)
    );

    // Another realm.
    let uri = uri.replace("realm.test", "partner.test");
    let changed = column.with(&id_ce(17), Some((true, san(&[text(0x86, &uri)]))));
    assert_eq!(signed(&changed), bad(E::SubjectAltName));
    let result = verify_genesis(&PKI.genesis, public("genesis"), &pki::partner(), pki::now());
    assert_eq!(result.map(drop), bad(E::SubjectAltName));
}

#[test]
fn the_genesis_key_never_certifies_itself() {
    let mut changed = column("genesis").with(&id_ce(14), Some((false, ski("genesis"))));
    changed.parts.key = tlv(3, &[&[0], &public("genesis").to_bytes()]);
    assert_eq!(signed(&changed), Err(PathError::KeyReuse));
}

#[test]
fn only_the_genesis_key_signs_it() {
    let column = column("genesis");
    assert_eq!(signed(&column), Ok(()));
    // The certified key's own signature, a CA's, and another content's.
    for by in ["node", "rpc-ca", "root"] {
        assert_eq!(
            verify(&column.signed(by), "genesis", NOW),
            bad(E::Signature)
        );
    }
    let mut changed = column.clone();
    changed.parts.serial = vec![2, 1, 1];
    assert_eq!(verify(&changed.build(), "genesis", NOW), bad(E::Signature));
    // Octets that aren't a key, with the right identifier.
    let id = &aspis_crypto::hash::sha3_256(&[0x11; 2350])[..20];
    let mut changed = column.with(&id_ce(14), Some((false, tlv(4, &[id]))));
    changed.parts.key = tlv(3, &[&[0], &[0x11; 2350]]);
    assert_eq!(signed(&changed), bad(E::Key));
}

#[test]
fn it_has_exactly_its_profile() {
    let column = column("genesis");
    for (oid, critical, value) in column.extensions.clone() {
        assert!(signed(&column.with(&oid, None)).is_err(), "{oid:02x?}");
        let flipped = column.with(&oid, Some((!critical, value)));
        assert_eq!(signed(&flipped), bad(E::Critical));
    }
    // What only a CA's leaf has.
    let policy = policies(&[pki::policy().nodes().as_bytes()]);
    let changed = column.with(&id_ce(32), Some((false, policy)));
    assert_eq!(signed(&changed), bad(E::CertificatePolicies));
    let changed = column.with(&id_ce(19), Some((true, CA.to_vec())));
    assert_eq!(signed(&changed), bad(E::BasicConstraints));
}

#[test]
fn it_is_valid_for_a_week() {
    let der = PKI.genesis.as_der();
    let start = NOW - life::BACKDATE;
    for (now, expected) in [
        (start - 1, Err(PathError::Dates)),
        (start, Ok(())),
        (start + life::NODE - 1, Ok(())),
        (start + life::NODE, Err(PathError::Dates)),
    ] {
        assert_eq!(verify(der, "genesis", now), expected, "{now}");
    }
    let mut changed = column("genesis");
    changed.parts.not_after = tlv(0x17, &[b"270107235900Z"]);
    assert_eq!(signed(&changed), bad(E::Lifetime));
}

/// It is on no path, and nothing on a path is one.
#[test]
fn it_is_no_other_certificate() {
    let (realm, now) = (pki::realm(), pki::now());
    let host = "realm.test";
    for purpose in [
        Purpose::RpcNode,
        Purpose::Workload,
        Purpose::HttpsServer { host },
    ] {
        for candidates in [&[][..], &[PKI.genesis.as_der()], &[PKI.rpc_ca.as_der()]] {
            let result = validate(&PKI.genesis, candidates, &PKI.anchor, &realm, purpose, now);
            assert_eq!(result.map(drop), bad(E::Issuer));
        }
    }
    for column in columns().iter().filter(|c| c.file != "genesis") {
        assert_eq!(signed(column), bad(E::Subject), "{}", column.file);
    }
}

/// What the writer makes for another key passes too, so the test isn't of
/// one file alone.
#[test]
fn the_writer_and_the_check_agree() {
    let spec = GenesisSpec {
        realm: &pki::realm(),
        genesis_key: public("spare"),
        key: public("server"),
        validity: dates(life::DAY),
    };
    let certificate = pki::sign(&spec.unsigned(serial("spare")).unwrap(), "spare");
    let found = verify_genesis(&certificate, public("spare"), &pki::realm(), pki::now()).unwrap();
    assert_eq!(found.key(), public("server"));
}
