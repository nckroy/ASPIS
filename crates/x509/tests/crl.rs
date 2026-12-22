// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root's CRL (ADR 0083, rule 10): the form that decodes, with each
//! check that `x509-cert` doesn't make, and what a verified one answers.

mod common;

use aspis_x509::crl::{CrlSpec, MAX_REVOCATIONS, Reason, Revocation};
use aspis_x509::time::life;
use aspis_x509::{
    Crl, DecodeError, ProfileError, Serial, SerialNumber, TrustAnchor, UnixTime, Validity,
    WriteError,
};
use common::pki::{self, PKI, public, serial};
use common::{ALGORITHM, common_name, extension, id_ce, tlv};

type D = DecodeError;
type E = ProfileError;

/// A CRL's parts, each in DER.
#[derive(Clone)]
struct Parts {
    version: Vec<u8>,
    inner_algorithm: Vec<u8>,
    issuer: Vec<u8>,
    this_update: Vec<u8>,
    next_update: Vec<u8>,
    /// `None` leaves the list out.
    revoked: Option<Vec<Vec<u8>>>,
    extensions: Vec<Vec<u8>>,
    algorithm: Vec<u8>,
    signature: Vec<u8>,
}

const ISSUED: &[u8] = b"270101000000Z";

fn utc(text: &[u8]) -> Vec<u8> {
    tlv(0x17, &[text])
}

fn generalized(text: &[u8]) -> Vec<u8> {
    tlv(0x18, &[text])
}

/// One revoked certificate, with these extensions.
fn entry(serial: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
    let extensions = match extensions {
        [] => Vec::new(),
        list => tlv(0x30, &[&list.concat()]),
    };
    tlv(0x30, &[&tlv(2, &[serial]), &utc(ISSUED), &extensions])
}

fn reason(code: u8) -> Vec<u8> {
    extension(&id_ce(21), false, &[0x0a, 1, code])
}

fn number(content: &[u8]) -> Vec<u8> {
    extension(&id_ce(20), false, &tlv(2, &[content]))
}

fn issuer_key(critical: bool) -> Vec<u8> {
    let id = &aspis_crypto::hash::sha3_256(&public("root").to_bytes())[..20];
    let value = tlv(0x30, &[&tlv(0x80, &[id])]);
    extension(&id_ce(35), critical, &value)
}

impl Default for Parts {
    /// The committed `root.crl`, written by hand.
    fn default() -> Self {
        let der = PKI.crl.as_der();
        let revoked = |label: &str, extensions: &[Vec<u8>]| {
            let serial = serial(label).octets();
            (serial, entry(&serial, extensions))
        };
        let mut list = [
            revoked("cross", &[reason(9)]),
            revoked("an old tree key", &[reason(1)]),
            revoked("an old CA", &[]),
        ];
        list.sort();
        Self {
            version: vec![2, 1, 1],
            inner_algorithm: ALGORITHM.to_vec(),
            issuer: PKI.root.subject().as_der().to_vec(),
            this_update: utc(ISSUED),
            next_update: utc(b"280101000000Z"),
            revoked: Some(list.into_iter().map(|(_, entry)| entry).collect()),
            extensions: vec![issuer_key(false), number(&[1, 0x2c])],
            algorithm: ALGORITHM.to_vec(),
            signature: tlv(3, &[&[0], &der[der.len() - 3693..]]),
        }
    }
}

impl Parts {
    fn build(&self) -> Vec<u8> {
        let list = tlv(0x30, &[&self.extensions.concat()]);
        self.build_with(&tlv(0xa0, &[&list]))
    }

    /// The CRL with `extensions` as the whole last field.
    fn build_with(&self, extensions: &[u8]) -> Vec<u8> {
        let revoked = match &self.revoked {
            None => Vec::new(),
            Some(list) => tlv(0x30, &[&list.concat()]),
        };
        let list = tlv(
            0x30,
            &[
                &self.version,
                &self.inner_algorithm,
                &self.issuer,
                &self.this_update,
                &self.next_update,
                &revoked,
                extensions,
            ],
        );
        tlv(0x30, &[&list, &self.algorithm, &self.signature])
    }
}

/// The parts a test then changes.
fn base() -> Parts {
    Parts::default()
}

fn decode(parts: &Parts) -> Result<Crl, DecodeError> {
    Crl::decode(&parts.build())
}

#[track_caller]
fn refused(what: &str, error: DecodeError, change: impl FnOnce(&mut Parts)) {
    let mut parts = base();
    change(&mut parts);
    assert_eq!(decode(&parts).map(drop), Err(error), "{what}");
}

/// The default CRL with only this list of revoked certificates.
#[track_caller]
fn refused_list(what: &str, error: DecodeError, list: &[Vec<u8>]) {
    refused(what, error, |p| p.revoked = Some(list.to_vec()));
}

#[test]
fn the_library_writes_the_crl_written_by_hand() {
    assert!(Parts::default().build() == PKI.crl.as_der());
    let empty = Parts {
        revoked: None,
        extensions: vec![issuer_key(false), number(&[1])],
        signature: {
            let der = PKI.empty_crl.as_der();
            tlv(3, &[&[0], &der[der.len() - 3693..]])
        },
        ..Parts::default()
    };
    assert!(empty.build() == PKI.empty_crl.as_der());
}

#[test]
fn a_verified_crl_answers() {
    let crl = PKI.crl.clone().verify(&PKI.anchor).unwrap();
    assert_eq!(crl.number(), 300);
    assert_eq!(crl.this_update(), pki::now());
    let next = pki::now().plus(365 * life::DAY).unwrap();
    assert_eq!(crl.next_update(), next);
    assert!(!crl.is_expired(pki::now()));
    assert!(!crl.is_expired(next));
    assert!(crl.is_expired(next.plus(1).unwrap()));
    assert_eq!(crl.issuer_key(), PKI.anchor.key_id());
    assert_eq!(crl.crl().as_der(), PKI.crl.as_der());

    let revocations = crl.revocations();
    assert_eq!(revocations.len(), 3);
    assert!(revocations.is_sorted_by(|a, b| a.serial < b.serial));
    let cross = crl.find(PKI.cross.serial()).unwrap();
    assert_eq!(cross.reason, Some(Reason::PrivilegeWithdrawn));
    assert_eq!(cross.at, pki::now());
    let old = SerialNumber::from(serial("an old CA"));
    assert_eq!(crl.find(&old).unwrap().reason, None);
    for other in [&PKI.rpc_ca, &PKI.tree, &PKI.root] {
        assert_eq!(crl.find(other.serial()), None);
    }

    let empty = PKI.empty_crl.clone().verify(&PKI.anchor).unwrap();
    assert_eq!(empty.number(), 1);
    assert!(empty.revocations().is_empty());
    assert_eq!(empty.find(PKI.cross.serial()), None);
}

#[test]
fn only_its_own_root_issues_a_crl() {
    let verify = |crl: &Parts, anchor| decode(crl).unwrap().verify(anchor).map(drop);
    let base = base();
    assert_eq!(verify(&base, &PKI.anchor), Ok(()));
    let other = TrustAnchor::from_root(&PKI.partner_root, &pki::partner()).unwrap();
    assert_eq!(verify(&base, &other), Err(E::Issuer));

    let mut changed = base.clone();
    changed.issuer = PKI.rpc_ca.subject().as_der().to_vec();
    assert_eq!(verify(&changed, &PKI.anchor), Err(E::Issuer));
    changed = base.clone();
    changed.extensions[0] = extension(&id_ce(35), false, &tlv(0x30, &[&tlv(0x80, &[&[7; 20]])]));
    assert_eq!(verify(&changed, &PKI.anchor), Err(E::AuthorityKeyId));
    // A revocation taken out, a later number, and a later next update.
    changed = base.clone();
    drop(changed.revoked.as_mut().unwrap().pop());
    assert_eq!(verify(&changed, &PKI.anchor), Err(E::Signature));
    changed = base.clone();
    changed.extensions[1] = number(&[1, 0x2d]);
    assert_eq!(verify(&changed, &PKI.anchor), Err(E::Signature));
    changed = base;
    changed.next_update = utc(b"290101000000Z");
    assert_eq!(verify(&changed, &PKI.anchor), Err(E::Signature));
}

#[test]
fn a_crl_has_one_form() {
    refused("version 1", D::Version, |p| p.version = vec![2, 1, 0]);
    refused("no version", D::Syntax, |p| p.version = Vec::new());
    let ed25519 = || tlv(0x30, &[&[6, 3, 0x2b, 0x65, 0x70]]);
    refused("another inner algorithm", D::Algorithm, |p| {
        p.inner_algorithm = ed25519();
    });
    refused("another outer algorithm", D::Algorithm, |p| {
        p.algorithm = ed25519();
    });
    refused("a short signature", D::Signature, |p| {
        p.signature = tlv(3, &[&[0], &[1; 3692]]);
    });
    refused("a long issuer", D::Name, |p| {
        p.issuer = common_name(&"a".repeat(65));
    });

    // A list that is there and empty: `x509-cert` takes it.
    refused_list("no revocations", D::Empty, &[]);
    let der = Parts::default().build();
    for len in 0..der.len() {
        assert!(Crl::decode(&der[..len]).is_err(), "{len} octets");
    }
    let longer = [&der[..], &[0]].concat();
    assert_eq!(Crl::decode(&longer).map(drop), Err(D::Trailing));
}

/// A date before 2050 as GeneralizedTime is what `x509-cert` misses in a
/// CRL.
#[test]
fn each_date_has_one_form() {
    refused("no next update", D::NextUpdate, |p| {
        p.next_update = Vec::new();
    });
    refused("this update", D::Time, |p| {
        p.this_update = generalized(b"20270101000000Z");
    });
    refused("the next update", D::Time, |p| {
        p.next_update = generalized(b"20491231235959Z");
    });
    let at = |date: Vec<u8>| tlv(0x30, &[&[2, 1, 5], &date]);
    refused_list(
        "a revocation",
        D::Time,
        &[at(generalized(b"20270101000000Z"))],
    );
    refused("dates out of order", D::Validity, |p| {
        p.next_update = utc(b"261231235959Z");
    });
    refused("a date without seconds", D::Syntax, |p| {
        p.this_update = utc(b"2701010000Z");
    });

    let mut parts = base();
    parts.next_update = generalized(b"20500101000000Z");
    parts.revoked = Some(vec![at(generalized(b"20500101000000Z"))]);
    assert!(decode(&parts).is_ok());
}

#[test]
fn serial_numbers_ascend() {
    let e = |serial: &[u8]| entry(serial, &[]);
    refused_list("descending", D::Order, &[e(&[5]), e(&[4])]);
    refused_list("repeated", D::Order, &[e(&[5]), e(&[5])]);
    refused_list(
        "repeated, with another reason",
        D::Order,
        &[entry(&[5], &[reason(1)]), e(&[5])],
    );
    refused_list(
        "by the number, not the octets",
        D::Order,
        &[e(&[1, 0]), e(&[0x7f])],
    );
    refused_list(
        "the last one",
        D::Order,
        &[e(&[1]), e(&[2]), e(&[4]), e(&[3])],
    );
    refused_list("zero", D::Serial, &[e(&[0])]);
    refused_list("negative", D::Serial, &[e(&[0x80])]);
    refused_list("21 octets", D::Serial, &[e(&[1; 21])]);

    let list = [
        e(&[1]),
        e(&[0x7f]),
        e(&[0, 0x80]),
        e(&[1, 0]),
        e(&[0x7f; 20]),
    ];
    let mut parts = base();
    parts.revoked = Some(list.to_vec());
    assert!(decode(&parts).is_ok());
}

#[test]
fn a_revocation_has_a_reason_or_nothing() {
    let refused = |what: &str, error, extensions: &[Vec<u8>]| {
        refused_list(what, error, &[entry(&[5], extensions)]);
    };
    // unspecified, certificateHold, 7 which isn't used, removeFromCRL,
    // aACompromise, and one that doesn't exist.
    for code in [0, 6, 7, 8, 10, 11, 0xff] {
        refused("reason", D::Revocation, &[reason(code)]);
    }
    refused(
        "a critical reason",
        D::Revocation,
        &[extension(&id_ce(21), true, &[0x0a, 1, 1])],
    );
    refused(
        "a reason that is an INTEGER",
        D::Revocation,
        &[extension(&id_ce(21), false, &[2, 1, 1])],
    );
    // invalidityDate and certificateIssuer, the other two of RFC 5280.
    let date = generalized(b"20270101000000Z");
    refused(
        "an invalidity date",
        D::Revocation,
        &[extension(&id_ce(24), false, &date)],
    );
    refused(
        "a certificate issuer",
        D::Revocation,
        &[extension(&id_ce(29), true, &[0x30, 0])],
    );
    refused("two reasons", D::Revocation, &[reason(1), reason(1)]);
    let empty = tlv(0x30, &[&[2, 1, 5], &utc(ISSUED), &[0x30, 0]]);
    refused_list("an empty list", D::Revocation, &[empty]);

    for r in Reason::ALL {
        let mut parts = base();
        parts.revoked = Some(vec![entry(&[5], &[reason(r.code())])]);
        assert!(decode(&parts).is_ok(), "{r:?}");
    }
}

#[test]
fn a_crl_has_two_extensions() {
    let with = |what: &str, error, list: &[Vec<u8>]| {
        refused(what, error, |p| p.extensions = list.to_vec());
    };
    let (key, seven) = (issuer_key(false), number(&[7]));
    with("no number", D::CrlExtension, std::slice::from_ref(&key));
    with("no key", D::CrlExtension, std::slice::from_ref(&seven));
    with("none", D::CrlExtension, &[]);
    assert_eq!(
        Crl::decode(&Parts::default().build_with(&[])).map(drop),
        Err(D::CrlExtension)
    );
    with(
        "two numbers",
        D::CrlExtension,
        &[key.clone(), seven.clone(), number(&[8])],
    );
    with(
        "two keys",
        D::CrlExtension,
        &[key.clone(), key.clone(), seven.clone()],
    );
    with(
        "a critical key",
        D::CrlExtension,
        &[issuer_key(true), seven.clone()],
    );
    with(
        "a critical number",
        D::CrlExtension,
        &[key.clone(), extension(&id_ce(20), true, &[2, 1, 7])],
    );
    // A delta CRL, one of limited scope, and one that points to deltas.
    for (oid, critical, value) in [
        (27, true, vec![2, 1, 6]),
        (28, true, vec![0x30, 3, 0x82, 1, 0xff]),
        (46, false, vec![0x30, 0]),
        (99, false, vec![5, 0]),
    ] {
        let more = extension(&id_ce(oid), critical, &value);
        with(
            "another",
            D::CrlExtension,
            &[key.clone(), seven.clone(), more],
        );
    }
    // A key identifier of another length, and one with the issuer's name.
    let named = tlv(
        0x30,
        &[
            &tlv(0x80, &[&[7; 20]]),
            &tlv(0xa1, &[&tlv(0xa4, &[&common_name("a")])]),
            &[0x82, 1, 1],
        ],
    );
    for value in [tlv(0x30, &[&tlv(0x80, &[&[7; 19]])]), tlv(0x30, &[]), named] {
        let key = extension(&id_ce(35), false, &value);
        with("the key", D::CrlExtension, &[key, seven.clone()]);
    }

    with(
        "65 bits",
        D::CrlNumber,
        &[key.clone(), number(&[1, 0, 0, 0, 0, 0, 0, 0, 0])],
    );
    with(
        "a negative number",
        D::Syntax,
        &[key.clone(), number(&[0x80])],
    );
    for (content, expected) in [
        (&[0][..], 0),
        (&[0x7f], 0x7f),
        (&[0, 0x80], 0x80),
        (
            &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            u64::MAX,
        ),
    ] {
        // In either order.
        let mut parts = base();
        parts.extensions = vec![number(content), key.clone()];
        let found = decode(&parts).unwrap();
        assert!(format!("{found:?}").contains(&format!("number: {expected},")));
    }
}

fn unsigned(revocations: &[Revocation], number: u64) -> Result<Crl, WriteError> {
    let spec = CrlSpec {
        anchor: &PKI.anchor,
        number,
        updates: Validity::new(pki::now(), UnixTime::MAX).unwrap(),
        revocations,
    };
    let unsigned = spec.unsigned()?;
    Ok(pki::sign(&unsigned, "root"))
}

/// The longest CRL fits the limits, and one more revocation doesn't.
#[test]
fn a_crl_revokes_at_most_1024_certificates() {
    let mut list: Vec<_> = (0..=MAX_REVOCATIONS)
        .map(|i| Revocation {
            serial: Serial::from_random(&pki::octets(&format!("revoked {i}")))
                .unwrap()
                .into(),
            at: UnixTime::MAX,
            reason: Some(Reason::ALL[i % Reason::ALL.len()]),
        })
        .collect();
    assert_eq!(
        unsigned(&list, 7).map(drop),
        Err(WriteError::Decode(D::TooMany))
    );
    let extra = list.pop().unwrap();
    let crl = unsigned(&list, u64::MAX).unwrap();
    assert_eq!(Crl::decode(crl.as_der()).unwrap().as_der(), crl.as_der());
    let crl = crl.verify(&PKI.anchor).unwrap();
    assert_eq!(crl.number(), u64::MAX);
    assert_eq!(crl.revocations().len(), MAX_REVOCATIONS);
    for revocation in &list {
        assert_eq!(crl.find(&revocation.serial), Some(revocation));
    }
    assert_eq!(crl.find(&extra.serial), None);

    // With serial numbers of the greatest length, it still fits.
    let longest: Vec<_> = (0..MAX_REVOCATIONS as u16)
        .map(|i| {
            let mut serial = [0x7f; 20];
            serial[18..].copy_from_slice(&i.to_be_bytes());
            let date = generalized(b"99991231235959Z");
            let reason = tlv(0x30, &[&reason(9)]);
            tlv(0x30, &[&tlv(2, &[&serial]), &date, &reason])
        })
        .collect();
    let mut parts = base();
    parts.revoked = Some(longest);
    let der = parts.build();
    assert!(der.len() > 60_000);
    assert!(Crl::decode(&der).is_ok());

    parts
        .revoked
        .as_mut()
        .unwrap()
        .extend((0..200u8).map(|i| entry(&[[0x7f; 19].as_slice(), &[i]].concat(), &[])));
    assert_eq!(decode(&parts).map(drop), Err(D::TooLong));
}

#[test]
fn the_writer_refuses_a_certificate_twice() {
    let revocation = |reason| Revocation {
        serial: serial("cross").into(),
        at: pki::now(),
        reason,
    };
    let twice = [revocation(None), revocation(Some(Reason::Superseded))];
    assert_eq!(
        unsigned(&twice, 7).map(drop),
        Err(WriteError::Decode(D::Order))
    );
}
