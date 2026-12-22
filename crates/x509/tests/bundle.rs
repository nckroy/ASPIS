// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The certs-only CMS bundle (ADR 0083, rule 10).

mod common;

use aspis_x509::bundle::{MAX_CERTIFICATES, MAX_OCTETS};
use aspis_x509::{Bundle, Certificate, DecodeError};
use common::pki::PKI;
use common::tlv;

type D = DecodeError;

/// 1.2.840.113549.1.7.1 and .2: `id-data` and `id-signedData`.
const DATA: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1];
const SIGNED_DATA: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];

/// A bundle's parts, each in DER.
#[derive(Clone)]
struct Parts {
    content_type: Vec<u8>,
    version: Vec<u8>,
    digests: Vec<u8>,
    content: Vec<u8>,
    certificates: Vec<u8>,
    signers: Vec<u8>,
}

impl Parts {
    fn of(certificates: &[&[u8]]) -> Self {
        Self {
            content_type: SIGNED_DATA.to_vec(),
            version: vec![2, 1, 1],
            digests: vec![0x31, 0],
            content: tlv(0x30, &[&DATA]),
            certificates: tlv(0xa0, certificates),
            signers: vec![0x31, 0],
        }
    }

    fn build(&self) -> Vec<u8> {
        let data = tlv(
            0x30,
            &[
                &self.version,
                &self.digests,
                &self.content,
                &self.certificates,
                &self.signers,
            ],
        );
        tlv(0x30, &[&self.content_type, &tlv(0xa0, &[&data])])
    }
}

/// An element that isn't a certificate, which a bundle doesn't mind.
fn opaque(number: u8) -> Vec<u8> {
    tlv(0x30, &[&[2, 1, number]])
}

#[track_caller]
fn refused(what: &str, error: DecodeError, change: impl FnOnce(&mut Parts)) {
    let mut parts = Parts::of(&[&opaque(1)]);
    change(&mut parts);
    assert_eq!(
        Bundle::decode(&parts.build()).map(drop),
        Err(error),
        "{what}"
    );
}

#[test]
fn the_cas_bundle_holds_every_certificate_of_its_key() {
    let mut certificates = [PKI.rpc_ca.as_der(), PKI.cross.as_der()];
    certificates.sort();
    let der = Parts::of(&certificates).build();
    assert!(der == PKI.bundle.as_der());
    let bundle = Bundle::decode(&der).unwrap();
    assert_eq!(bundle.as_der(), der);
    let found: Vec<_> = bundle.certificates().collect();
    assert_eq!(found, certificates);
    for der in found {
        assert!(Certificate::decode(der).is_ok());
    }
    // The order they are given in doesn't matter.
    certificates.reverse();
    assert_eq!(Bundle::new(&certificates).unwrap().as_der(), der);
}

/// A partner's certificate may have an algorithm that ASPIS doesn't.
#[test]
fn a_bundles_certificates_stay_opaque() {
    let classical = common::Parts {
        algorithm: tlv(0x30, &[&[6, 3, 0x2b, 0x65, 0x70]]),
        ..common::Parts::default()
    }
    .build();
    assert!(Certificate::decode(&classical).is_err());
    let bundle = Bundle::new(&[&classical, PKI.rpc_ca.as_der()]).unwrap();
    assert!(bundle.certificates().any(|der| der == classical));
}

#[test]
fn a_bundle_has_one_form() {
    assert!(Bundle::decode(&Parts::of(&[&opaque(1)]).build()).is_ok());
    refused("another content type", D::Syntax, |p| {
        p.content_type = DATA.to_vec();
    });
    refused("version 3", D::Syntax, |p| p.version = vec![2, 1, 3]);
    refused("a digest algorithm", D::Syntax, |p| {
        p.digests = tlv(0x31, &[&common::ALGORITHM]);
    });
    refused("content", D::Syntax, |p| {
        p.content = tlv(0x30, &[&DATA, &tlv(0xa0, &[&[4, 0]])]);
    });
    refused("no certificates field", D::Syntax, |p| {
        p.certificates = Vec::new();
    });
    refused("no certificates", D::Empty, |p| {
        p.certificates = tlv(0xa0, &[]);
    });
    refused("CRLs", D::Syntax, |p| {
        p.certificates.extend(tlv(0xa1, &[&opaque(1)]));
    });
    refused("a signer", D::Syntax, |p| {
        p.signers = tlv(0x31, &[&opaque(1)]);
    });
    refused("no signers field", D::Truncated, |p| p.signers = Vec::new());
    refused("something after the signers", D::Trailing, |p| {
        p.signers.extend([5, 0]);
    });
    // An attribute certificate, [2], among the certificates.
    refused("another choice", D::Syntax, |p| {
        p.certificates = tlv(0xa0, &[&tlv(0xa2, &[&[2, 1, 1]])]);
    });

    let der = Parts::of(&[&opaque(1), &opaque(2)]).build();
    for len in 0..der.len() {
        assert!(Bundle::decode(&der[..len]).is_err(), "{len} octets");
    }
    let longer = [&der[..], &[0]].concat();
    assert_eq!(Bundle::decode(&longer).map(drop), Err(D::Trailing));
    // Any one octet changed: refused, or another bundle that is written the
    // same way again.
    for at in 0..der.len() {
        for bit in 0..8 {
            let mut changed = der.clone();
            changed[at] ^= 1 << bit;
            if let Ok(bundle) = Bundle::decode(&changed) {
                let certificates: Vec<_> = bundle.certificates().collect();
                assert_eq!(Bundle::new(&certificates).unwrap().as_der(), changed);
            }
        }
    }
}

#[test]
fn a_bundles_certificates_are_in_ders_order() {
    let (one, two) = (opaque(1), opaque(2));
    // A longer element comes after a shorter one, whatever is in it.
    let long = tlv(0x30, &[&[2, 2, 0, 0x80]]);
    let refused = |what: &str, list: &[&[u8]]| {
        let der = Parts::of(list).build();
        assert_eq!(Bundle::decode(&der).map(drop), Err(D::Order), "{what}");
    };
    refused("out of order", &[&two, &one]);
    refused("by length", &[&long, &two]);
    refused("repeated", &[&one, &one]);
    refused("repeated later", &[&one, &two, &two]);
    assert!(Bundle::decode(&Parts::of(&[&one, &two, &long]).build()).is_ok());
    assert_eq!(Bundle::new(&[&one, &two, &one]).map(drop), Err(D::Order));
}

#[test]
fn each_certificate_passes_the_scan() {
    let refused = |what: &str, error, certificate: &[u8]| {
        let der = Parts::of(&[certificate]).build();
        assert_eq!(Bundle::decode(&der).map(drop), Err(error), "{what}");
        assert_eq!(Bundle::new(&[certificate]).map(drop), Err(error), "{what}");
    };
    refused("a long form", D::Length, &[0x30, 0x81, 3, 2, 1, 1]);
    refused("a primitive SEQUENCE", D::Tag, &tlv(0x10, &[&[2, 1, 1]]));
    refused("tag 0 inside", D::Tag, &tlv(0x30, &[&[0, 0]]));
    refused("an indefinite length", D::Length, &[0x30, 0x80, 0, 0]);
    refused(
        "an element past its parent",
        D::Truncated,
        &[0x30, 3, 2, 2, 1],
    );
    let many = tlv(0x30, &[&[5, 0].repeat(512)]);
    refused("too many elements", D::TooMany, &many);
    let long = tlv(0x30, &[&tlv(4, &[&vec![0; 16 * 1024]])]);
    refused("too long", D::TooLong, &long);
    let deep = (0..16).fold(vec![5, 0], |inner, _| tlv(0x30, &[&inner]));
    refused("too deep", D::TooDeep, &deep);
}

#[test]
fn a_bundle_holds_at_most_16_certificates() {
    let list: Vec<_> = (0..=MAX_CERTIFICATES as u8).map(opaque).collect();
    let list: Vec<_> = list.iter().map(Vec::as_slice).collect();
    assert_eq!(Bundle::new(&list).map(drop), Err(D::TooMany));
    let bundle = Bundle::new(&list[1..]).unwrap();
    assert_eq!(bundle.certificates().count(), MAX_CERTIFICATES);
    assert_eq!(Bundle::new(&[]).map(drop), Err(D::Empty));

    // 16 certificates of 16 KiB are more than a bundle may have.
    let long: Vec<_> = (0..MAX_CERTIFICATES as u8)
        .map(|i| tlv(0x30, &[&tlv(4, &[&vec![i; 16 * 1024 - 8]])]))
        .collect();
    let long: Vec<_> = long.iter().map(Vec::as_slice).collect();
    assert_eq!(long[0].len(), 16 * 1024);
    assert_eq!(Bundle::new(&long).map(drop), Err(D::TooLong));
    let most = Bundle::new(&long[1..]).unwrap();
    assert!(most.as_der().len() < MAX_OCTETS);
}
