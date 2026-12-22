// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Certificate signing requests (ADR 0083, rule 10): the form that decodes,
//! and what makes one a CA's.

mod common;

use aspis_x509::request::{CaRequestSpec, KeyRequestSpec};
use aspis_x509::{DecodeError, ProfileError, Request, Role, WriteError};
use common::pki::{self, PKI, name, public};
use common::{ALGORITHM, common_name, extension, id_ce, rdn, tlv};

type D = DecodeError;
type E = ProfileError;

/// 1.2.840.113549.1.9.14: `extensionRequest`.
const EXTENSION_REQUEST: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14];
/// 1.2.840.113549.1.9.7: `challengePassword`.
const CHALLENGE: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 7];

/// A request's parts, each in DER.
#[derive(Clone)]
struct Parts {
    version: Vec<u8>,
    subject: Vec<u8>,
    key_algorithm: Vec<u8>,
    key: Vec<u8>,
    /// The whole last field.
    attributes: Vec<u8>,
    algorithm: Vec<u8>,
    signature: Vec<u8>,
}

impl Parts {
    /// The parts of a request the library wrote, with these attributes.
    fn of(request: &Request, key: &str, attributes: &[Vec<u8>]) -> Self {
        let der = request.as_der();
        Self {
            version: vec![2, 1, 0],
            subject: request.subject().as_der().to_vec(),
            key_algorithm: ALGORITHM.to_vec(),
            key: tlv(3, &[&[0], &public(key).to_bytes()]),
            attributes: tlv(0xa0, &[&attributes.concat()]),
            algorithm: ALGORITHM.to_vec(),
            signature: tlv(3, &[&[0], &der[der.len() - 3693..]]),
        }
    }

    fn build(&self) -> Vec<u8> {
        let key_info = tlv(0x30, &[&self.key_algorithm, &self.key]);
        let info = tlv(
            0x30,
            &[&self.version, &self.subject, &key_info, &self.attributes],
        );
        tlv(0x30, &[&info, &self.algorithm, &self.signature])
    }
}

/// The request of the realm's RPC CA, with the extensions `list`.
fn rpc(list: &[Vec<u8>]) -> Parts {
    Parts::of(&PKI.rpc_request, "rpc-ca", &[asking(list)])
}

/// The attribute that asks for these extensions.
fn asking(list: &[Vec<u8>]) -> Vec<u8> {
    let list = tlv(0x30, &[&list.concat()]);
    tlv(0x30, &[&EXTENSION_REQUEST, &tlv(0x31, &[&list])])
}

/// What an RPC CA asks for: its certificate's extensions, less the two that
/// name the root. `tests/profile.rs` compares those with ones written by
/// hand.
fn rpc_extensions() -> Vec<Vec<u8>> {
    let known = PKI.rpc_ca.extensions();
    let ce = |last, critical, value: &[u8]| extension(&id_ce(last), critical, value);
    vec![
        ce(19, true, known.basic_constraints.as_ref().unwrap().as_der()),
        ce(15, true, known.key_usage.as_ref().unwrap().as_der()),
        ce(17, false, known.subject_alt_name.as_ref().unwrap().as_der()),
        ce(30, true, known.name_constraints.as_ref().unwrap().as_der()),
        ce(
            37,
            false,
            known.extended_key_usage.as_ref().unwrap().as_der(),
        ),
        ce(
            32,
            false,
            known.certificate_policies.as_ref().unwrap().as_der(),
        ),
        ce(14, false, known.subject_key_id.as_ref().unwrap().as_der()),
    ]
}

/// Reads a CA's request of the test realm.
fn read(der: &[u8]) -> Result<(), ProfileError> {
    Request::decode(der)
        .unwrap()
        .as_ca_request(&pki::realm(), &pki::policy())
        .map(drop)
}

#[test]
fn a_ca_asks_for_its_certificates_extensions() {
    let der = rpc(&rpc_extensions()).build();
    assert!(der == PKI.rpc_request.as_der());

    let request = Request::decode(&der).unwrap();
    assert_eq!(request.as_der(), der);
    assert_eq!(request.verify().as_ref(), Ok(public("rpc-ca")));
    assert_eq!(request.key_id(), PKI.rpc_ca.key_id());
    let found = request
        .as_ca_request(&pki::realm(), &pki::policy())
        .unwrap();
    assert_eq!(*found.name(), name(pki::realm(), Role::RpcCa));
    assert_eq!(found.policy(), pki::policy().nodes());
    assert_eq!(found.key(), public("rpc-ca"));

    let https = &PKI.https_ca_request;
    assert_eq!(*https.name(), name(pki::realm(), Role::HttpsCa));
    assert_eq!(https.policy(), pki::policy().servers());
}

#[test]
fn a_leaf_asks_for_nothing() {
    let parts = Parts::of(&PKI.node_request, "node", &[]);
    assert!(parts.build() == PKI.node_request.as_der());
    let request = &PKI.node_request;
    assert!(request.subject().is_empty());
    assert!(request.extensions().is_none());
    assert_eq!(request.verify().as_ref(), Ok(public("node")));
    assert_eq!(read(request.as_der()), Err(E::Subject));
}

#[test]
fn a_request_has_one_form() {
    let base = rpc(&rpc_extensions());
    let refused = |what: &str, error: DecodeError, change: &dyn Fn(&mut Parts)| {
        let mut parts = base.clone();
        change(&mut parts);
        let found = Request::decode(&parts.build()).map(drop);
        assert_eq!(found, Err(error), "{what}");
    };
    refused("version 2", D::Syntax, &|p| p.version = vec![2, 1, 1]);
    refused("another algorithm", D::Algorithm, &|p| {
        p.algorithm = tlv(0x30, &[&[6, 3, 0x2b, 0x65, 0x70]]);
    });
    refused("parameters", D::Algorithm, &|p| {
        p.key_algorithm = tlv(0x30, &[&ALGORITHM[2..], &[5, 0]]);
    });
    refused("a short key", D::Key, &|p| {
        p.key = tlv(3, &[&[0], &[1; 2349]]);
    });
    refused("a long signature", D::Signature, &|p| {
        p.signature = tlv(3, &[&[0], &[1; 3694]]);
    });
    refused("two attributes in a part of the name", D::Name, &|p| {
        let pair = tlv(0x30, &[&common::CN, &tlv(0x0c, &[b"a"])]);
        let other = tlv(0x30, &[&common::CN, &tlv(0x0c, &[b"b"])]);
        p.subject = tlv(0x30, &[&tlv(0x31, &[&pair, &other])]);
    });
    refused("a long name", D::Name, &|p| {
        p.subject = tlv(0x30, &[&rdn(&common::CN, 0x0c, &[b'a'; 65])]);
    });
    refused("no attributes field", D::Syntax, &|p| {
        p.attributes = Vec::new();
    });

    let attributes = |p: &mut Parts, list: &[Vec<u8>]| p.attributes = tlv(0xa0, &[&list.concat()]);
    let password = tlv(0x30, &[&CHALLENGE, &tlv(0x31, &[&tlv(0x0c, &[b"a"])])]);
    let asked = asking(&rpc_extensions());
    refused("another attribute", D::Attribute, &|p| {
        attributes(p, std::slice::from_ref(&password));
    });
    // In DER's order for a SET OF, which is by length here.
    refused("two attributes", D::Attribute, &|p| {
        attributes(p, &[password.clone(), asked.clone()]);
    });
    refused("two attributes out of order", D::NotCanonical, &|p| {
        attributes(p, &[asked.clone(), password.clone()]);
    });
    let one = tlv(0x30, &[&extension(&id_ce(15), true, &[3, 2, 1, 6])]);
    let two = tlv(0x30, &[&extension(&id_ce(19), true, &[0x30, 0])]);
    let values = |list: &[&[u8]]| tlv(0x30, &[&EXTENSION_REQUEST, &tlv(0x31, list)]);
    refused("no value", D::Attribute, &|p| {
        attributes(p, &[values(&[])]);
    });
    refused("two values", D::Attribute, &|p| {
        attributes(p, &[values(&[&two, &one])]);
    });
    refused("a value that isn't a list", D::Syntax, &|p| {
        attributes(p, &[values(&[&[5, 0]])]);
    });
    refused("no extensions", D::Extensions, &|p| {
        attributes(p, &[asking(&[])]);
    });
    refused("an extension twice", D::DuplicateExtension, &|p| {
        let usage = extension(&id_ce(15), true, &[3, 2, 1, 6]);
        attributes(p, &[asking(&[usage.clone(), usage])]);
    });
    // The first decoding keeps the value as octets, so the comparison of
    // its octets is the second one's.
    refused("a criticality written as false", D::NotCanonical, &|p| {
        let usage = tlv(0x30, &[&id_ce(15), &[1, 1, 0], &tlv(4, &[&[3, 2, 1, 6]])]);
        attributes(p, &[asking(&[usage])]);
    });
    refused("an empty key usage", D::Empty, &|p| {
        attributes(p, &[asking(&[extension(&id_ce(15), true, &[3, 1, 0])])]);
    });

    let der = base.build();
    for len in 0..der.len() {
        assert!(Request::decode(&der[..len]).is_err(), "{len} octets");
    }
    let longer = [&der[..], &[0]].concat();
    assert_eq!(Request::decode(&longer).map(drop), Err(D::Trailing));
    assert_eq!(
        Request::decode(&tlv(0x30, &[&[0; 16 * 1024]])).map(drop),
        Err(D::TooLong)
    );
}

#[test]
fn a_cas_request_is_exact() {
    let base = rpc_extensions();
    let changed = |change: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let mut list = base.clone();
        change(&mut list);
        read(&rpc(&list).build())
    };
    assert_eq!(changed(&|_| {}), Ok(()));
    let errors = [
        E::BasicConstraints,
        E::KeyUsage,
        E::SubjectAltName,
        E::NameConstraints,
        E::ExtendedKeyUsage,
        E::CertificatePolicies,
        E::SubjectKeyId,
    ];
    for (i, error) in errors.into_iter().enumerate() {
        assert_eq!(changed(&|l| drop(l.remove(i))), Err(error));
    }
    // More than a CA may ask for: what the root adds, and anything else.
    let aki = tlv(0x30, &[&tlv(0x80, &[&[7; 20]])]);
    for (more, error) in [
        (extension(&id_ce(35), false, &aki), E::AuthorityKeyId),
        (extension(&id_ce(56), false, &[5, 0]), E::NoRevAvail),
        (
            extension(&id_ce(54), false, &[2, 1, 0]),
            E::UnknownExtension,
        ),
    ] {
        assert_eq!(changed(&|l| l.push(more.clone())), Err(error));
    }
    // A CA without a path length.
    let ca = extension(&id_ce(19), true, &[0x30, 3, 1, 1, 0xff]);
    assert_eq!(changed(&|l| l[0] = ca.clone()), Err(E::BasicConstraints));
    let usage = extension(&id_ce(15), false, &[3, 2, 1, 6]);
    assert_eq!(changed(&|l| l[1] = usage.clone()), Err(E::Critical));

    // None at all, and another name.
    let mut parts = Parts::of(&PKI.rpc_request, "rpc-ca", &[]);
    assert_eq!(read(&parts.build()), Err(E::BasicConstraints));
    parts = rpc(&base);
    parts.subject = common_name("ASPIS RPC CA G1");
    assert_eq!(read(&parts.build()), Err(E::Subject));
    // The HTTPS CA's name asks for other extensions.
    parts.subject = name(pki::realm(), Role::HttpsCa)
        .to_name()
        .as_der()
        .to_vec();
    assert_eq!(read(&parts.build()), Err(E::SubjectAltName));
    for role in [Role::Root, Role::Tree] {
        parts.subject = name(pki::realm(), role).to_name().as_der().to_vec();
        assert_eq!(read(&parts.build()), Err(E::Subject));
    }
    // Another key has another identifier.
    parts = rpc(&base);
    parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]);
    assert_eq!(read(&parts.build()), Err(E::SubjectKeyId));
    // The next generation of the name, which only the signature covers.
    parts = rpc(&base);
    let at = parts.subject.len() - 1;
    parts.subject[at] = b'2';
    assert_eq!(read(&parts.build()), Err(E::Signature));
}

#[test]
fn the_caller_says_whose_request_it_expects() {
    let request = &PKI.rpc_request;
    let read = |realm, policy| request.as_ca_request(&realm, &policy).map(drop);
    assert_eq!(read(pki::realm(), pki::policy()), Ok(()));
    assert_eq!(read(pki::partner(), pki::policy()), Err(E::Subject));
    assert_eq!(
        read(pki::realm(), pki::partner_policy()),
        Err(E::CertificatePolicies)
    );
}

#[test]
fn a_request_proves_its_own_key() {
    // Octets that aren't a key, and another key's signature.
    let mut parts = Parts::of(&PKI.node_request, "node", &[]);
    parts.key = tlv(3, &[&[0], &[0x11; 2350]]);
    let request = Request::decode(&parts.build()).unwrap();
    assert_eq!(request.verify(), Err(E::Key));
    parts.key = tlv(3, &[&[0], &public("spare").to_bytes()]);
    let request = Request::decode(&parts.build()).unwrap();
    assert_eq!(request.verify(), Err(E::Signature));

    let spec = KeyRequestSpec {
        key: public("node"),
    };
    let unsigned = spec.unsigned().unwrap();
    let signature = pki::key("spare")
        .sign(unsigned.message(), b"", &pki::octets("wrong"))
        .unwrap();
    assert_eq!(
        unsigned.finish(&signature).map(drop),
        Err(WriteError::Profile(E::Signature))
    );
    // Only an RPC or HTTPS CA makes a CA's request.
    for role in [Role::Root, Role::Tree] {
        let spec = CaRequestSpec {
            name: &name(pki::realm(), role),
            policy: &pki::policy(),
            key: public("root"),
        };
        assert_eq!(spec.unsigned().map(drop), Err(WriteError::Role));
    }
}
