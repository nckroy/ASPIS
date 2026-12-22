// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The strict decoder (ADR 0083, rule 2): one encoding for each value, and
//! each kind of malformed input with its own error.

mod common;

use aspis_x509::ext::{BasicConstraints, GeneralName, KeyUsage};
use aspis_x509::shape::{Limits, MAX_DEPTH, scan};
use aspis_x509::{Certificate, DecodeError};
use common::{ALGORITHM, CN, Parts, common_name, extension, id_ce, rdn, rfc10073, tlv};

fn decode(der: &[u8]) -> Result<Certificate, DecodeError> {
    Certificate::decode(der)
}

/// The error of the certificate `change` makes of the default one.
#[track_caller]
fn refused(what: &str, error: DecodeError, change: impl FnOnce(&mut Parts)) {
    let mut parts = Parts::default();
    change(&mut parts);
    assert_eq!(decode(&parts.build()).map(drop), Err(error), "{what}");
}

/// The error of the default certificate with this extension.
#[track_caller]
fn refused_value(what: &str, error: DecodeError, oid: &[u8], value: &[u8]) {
    for critical in [false, true] {
        let der = Parts::with_extension(oid, critical, value).build();
        assert_eq!(decode(&der).map(drop), Err(error), "{what}, {critical}");
    }
}

/// `authorityInfoAccess`'s OBJECT IDENTIFIER, 1.3.6.1.5.5.7.1.1.
const AIA: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 1, 1];
/// 1.3.6.1.5.5.7.3.1 and .2: `serverAuth` and `clientAuth`.
const SERVER: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1];
const CLIENT: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 2];
/// 1.3.6.1.5.5.7.48.2: `caIssuers`.
const ISSUERS: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 0x30, 2];

/// A certificate with every extension the profile knows, and one it
/// doesn't.
fn full() -> Parts {
    let uri = |tag: u8, text: &str| tlv(tag, &[text.as_bytes()]);
    let subtree = |base: &[u8]| tlv(0x30, &[base]);
    let point = tlv(
        0xa0,
        &[&tlv(0xa0, &[&uri(0x86, "http://pki.a.test/r.crl")])],
    );
    let values: [(Vec<u8>, Vec<u8>); 12] = [
        (id_ce(19), vec![0x30, 6, 1, 1, 0xff, 2, 1, 0]),
        (id_ce(15), vec![3, 2, 1, 6]),
        (
            id_ce(17),
            tlv(
                0x30,
                &[
                    &uri(0x86, "spiffe://a.test"),
                    &uri(0x82, "a.test\0b"),
                    &[0x87, 4, 192, 0, 2, 1],
                ],
            ),
        ),
        (
            id_ce(30),
            tlv(
                0x30,
                &[
                    &tlv(0xa0, &[&subtree(&uri(0x86, "a.test"))]),
                    &tlv(0xa1, &[&subtree(&[0x82, 0])]),
                ],
            ),
        ),
        (id_ce(37), tlv(0x30, &[&SERVER, &CLIENT])),
        (id_ce(32), tlv(0x30, &[&tlv(0x30, &[&[6, 3, 0x2a, 3, 4]])])),
        (id_ce(14), tlv(4, &[&[7; 20]])),
        (id_ce(35), tlv(0x30, &[&tlv(0x80, &[&[8; 20]])])),
        (
            AIA.to_vec(),
            tlv(
                0x30,
                &[&tlv(
                    0x30,
                    &[&ISSUERS, &uri(0x86, "http://pki.a.test/r.p7c")],
                )],
            ),
        ),
        (id_ce(31), tlv(0x30, &[&tlv(0x30, &[&point])])),
        (id_ce(56), vec![5, 0]),
        // policyConstraints, which the profile doesn't know.
        (id_ce(36), vec![0x30, 3, 0x80, 1, 0]),
    ];
    Parts {
        extensions: values
            .iter()
            .enumerate()
            .map(|(i, (oid, value))| extension(oid, i % 2 == 0, value))
            .collect(),
        ..Parts::default()
    }
}

#[test]
fn the_test_certificates_decode() {
    let der = Parts::default().build();
    assert_eq!(decode(&der).unwrap().as_der(), der);

    let der = full().build();
    let certificate = decode(&der).unwrap();
    assert_eq!(certificate.as_der(), der);
    let e = certificate.extensions();
    let constraints = e.basic_constraints.as_ref().unwrap();
    assert!(constraints.is_critical());
    let expected = BasicConstraints {
        ca: true,
        path_length: Some(0),
    };
    assert_eq!(*constraints.value(), expected);
    let usage = e.key_usage.as_ref().unwrap();
    assert!(!usage.is_critical());
    assert_eq!(*usage.value(), KeyUsage::CA);
    assert_eq!(
        *e.subject_alt_name.as_ref().unwrap().value(),
        [
            GeneralName::Uri("spiffe://a.test".into()),
            GeneralName::Dns("a.test\0b".into()),
            GeneralName::Other,
        ]
    );
    assert_eq!(
        e.name_constraints.as_ref().unwrap().as_der()[..2],
        [0x30, 18]
    );
    let purposes = e.extended_key_usage.as_ref().unwrap().value();
    assert_eq!(
        *purposes,
        [aspis_x509::oid::SERVER_AUTH, aspis_x509::oid::CLIENT_AUTH]
    );
    let policies = e.certificate_policies.as_ref().unwrap().value();
    assert_eq!(policies[0].to_string(), "1.2.3.4");
    assert_eq!(*e.subject_key_id.as_ref().unwrap().value(), [7; 20]);
    let authority = e.authority_key_id.as_ref().unwrap().value();
    assert_eq!(authority.key_id.as_deref(), Some(&[8; 20][..]));
    assert!(!authority.names_certificate);
    assert!(e.authority_info_access.is_some());
    assert!(e.crl_distribution_points.is_some());
    assert!(e.no_rev_avail.is_some());
    let [(unknown, critical)] = &e.unknown[..] else {
        panic!("{:?}", e.unknown)
    };
    assert_eq!(
        (unknown.to_string().as_str(), *critical),
        ("2.5.29.36", false)
    );
}

#[test]
fn an_unknown_extension_is_kept_whether_critical_or_not() {
    // Its value isn't looked at: it needn't even be DER.
    for critical in [false, true] {
        let der = Parts::with_extension(&[6, 2, 0x2a, 3], critical, b"\x30\x80").build();
        let certificate = decode(&der).unwrap();
        let [(oid, kept)] = &certificate.extensions().unknown[..] else {
            panic!()
        };
        assert_eq!((oid.to_string().as_str(), *kept), ("1.2.3", critical));
    }
}

#[test]
fn the_scan_refuses_what_der_does_not_write() {
    let limits = Limits {
        octets: 300,
        items: 8,
    };
    let scan = |bytes: &[u8]| scan(bytes, &limits);
    let long = tlv(4, &[&[0; 200]]);
    let ok: &[&[u8]] = &[
        &[5, 0],
        &[0x30, 0],
        &[0x30, 4, 0x31, 0, 5, 0],
        // Tags of the other classes, in either form.
        &[0xa0, 2, 5, 0],
        &[0x80, 1, 9],
        &[0x9e, 0],
        &long,
        // OBJECT IDENTIFIERs: one octet, a number of two, and one of three
        // with zeros inside it.
        &[6, 1, 0x2a],
        &[6, 3, 0x2a, 0x81, 0],
        &[6, 4, 0x2a, 0x81, 0x80, 0],
        &[6, 5, 0x2a, 0, 0xff, 0x80, 0x7f],
        &[0x88, 3, 0x2a, 0x81, 0],
    ];
    for bytes in ok {
        assert_eq!(scan(bytes), Ok(()), "{bytes:02x?}");
    }
    let cases: &[(&[u8], DecodeError)] = &[
        (&[], DecodeError::Truncated),
        (&[0x30], DecodeError::Truncated),
        (&[4, 1], DecodeError::Truncated),
        (&[4, 0x82, 1], DecodeError::Truncated),
        (&[4, 0x84, 0xff, 0xff, 0xff, 0xff], DecodeError::Truncated),
        // An element that runs past the one that holds it.
        (&[0x30, 2, 4, 1, 0], DecodeError::Truncated),
        (&[0x30, 1, 5, 0], DecodeError::Truncated),
        // Indefinite, then not the shortest form.
        (&[0x30, 0x80, 0, 0], DecodeError::Length),
        (&[4, 0x81, 1, 0], DecodeError::Length),
        (&[4, 0x82, 0, 0x80], DecodeError::Length),
        (&[4, 0x85, 1, 0, 0, 0, 0], DecodeError::Length),
        (&[4, 0xff, 0], DecodeError::Length),
        (&[5, 0, 0], DecodeError::Trailing),
        (&[0x30, 0, 5, 0], DecodeError::Trailing),
        // Tag 0, numbers over 30, a string, INTEGER, BOOLEAN, OID and BIT
        // STRING in parts, and a SEQUENCE and a SET in one piece.
        (&[0, 0], DecodeError::Tag),
        (&[0x20, 0], DecodeError::Tag),
        (&[0x1f, 0x1f, 0], DecodeError::Tag),
        (&[0xbf, 0x1f, 0], DecodeError::Tag),
        (&[0x24, 2, 4, 0], DecodeError::Tag),
        (&[0x2c, 2, 0x0c, 0], DecodeError::Tag),
        (&[0x22, 0], DecodeError::Tag),
        (&[0x21, 0], DecodeError::Tag),
        (&[0x26, 0], DecodeError::Tag),
        (&[0x23, 0], DecodeError::Tag),
        (&[0x10, 0], DecodeError::Tag),
        (&[0x11, 0], DecodeError::Tag),
        // Inside another element too.
        (&[0x30, 2, 0x10, 0], DecodeError::Tag),
        // OBJECT IDENTIFIERs: none, one that ends inside a number, and
        // zeros in front of the first, a middle and the last number.
        (&[6, 0], DecodeError::ObjectIdentifier),
        (&[6, 1, 0x80], DecodeError::ObjectIdentifier),
        (&[6, 2, 0x2a, 0x81], DecodeError::ObjectIdentifier),
        (&[6, 2, 0x80, 0x2a], DecodeError::ObjectIdentifier),
        (&[6, 4, 0x2a, 0x80, 1, 2], DecodeError::ObjectIdentifier),
        (&[6, 4, 0x2a, 3, 0x80, 1], DecodeError::ObjectIdentifier),
        (
            &[6, 5, 0x2a, 0x81, 0, 0x80, 1],
            DecodeError::ObjectIdentifier,
        ),
        (
            &[0x30, 5, 6, 3, 0x2a, 0x80, 1],
            DecodeError::ObjectIdentifier,
        ),
        // A registeredID, which is one with another tag.
        (&[0x88, 0], DecodeError::ObjectIdentifier),
        (&[0x88, 3, 0x2a, 0x80, 1], DecodeError::ObjectIdentifier),
    ];
    for (bytes, error) in cases {
        assert_eq!(scan(bytes), Err(*error), "{bytes:02x?}");
    }

    // The limits, at their edges.
    let mut octets = tlv(4, &[&[0; 297]]);
    assert_eq!(octets.len(), 301);
    assert_eq!(scan(&octets), Err(DecodeError::TooLong));
    octets = tlv(4, &[&[0; 296]]);
    assert_eq!(scan(&octets), Ok(()));
    assert_eq!(scan(&tlv(0x30, &[&[5, 0].repeat(7)])), Ok(()));
    assert_eq!(
        scan(&tlv(0x30, &[&[5, 0].repeat(8)])),
        Err(DecodeError::TooMany)
    );
}

#[test]
fn the_scan_bounds_the_depth() {
    let limits = Limits {
        octets: 1 << 20,
        items: 1 << 20,
    };
    for innermost in [&[5u8, 0][..], &[0x30, 0]] {
        let mut nested = innermost.to_vec();
        for _ in 1..MAX_DEPTH {
            nested = tlv(0x30, &[&nested]);
        }
        assert_eq!(scan(&nested, &limits), Ok(()));
        nested = tlv(0x30, &[&nested]);
        assert_eq!(scan(&nested, &limits), Err(DecodeError::TooDeep));
    }
    // Siblings don't add up to depth.
    let wide = tlv(0x30, &[&[0x30, 2, 0x31, 0].repeat(10_000)]);
    assert_eq!(scan(&wide, &limits), Ok(()));
}

#[test]
fn a_certificate_has_limits() {
    let value = |n: usize| Parts::with_extension(&[6, 2, 0x2a, 3], false, &vec![0; n]).build();
    let spare = 16 * 1024 - value(8_000).len();
    assert!(decode(&value(8_000 + spare)).is_ok());
    assert_eq!(
        decode(&value(8_001 + spare)).map(drop),
        Err(DecodeError::TooLong)
    );
    // Elements in the certificate, and in one extension, where the scan
    // stops before the decoder allocates for them.
    refused("many elements", DecodeError::TooMany, |p| {
        p.subject = tlv(0x30, &[&[0x31, 0].repeat(600)]);
    });
    let purposes = |n: usize| tlv(0x30, &[&[6, 1, 0x2a].repeat(n)]);
    assert!(decode(&Parts::with_extension(&id_ce(37), false, &purposes(255)).build()).is_ok());
    refused_value(
        "many purposes",
        DecodeError::TooMany,
        &id_ce(37),
        &purposes(256),
    );
}

#[test]
fn other_encodings_of_the_same_value_are_refused() {
    use DecodeError::NotCanonical;
    // Defaults written out.
    refused("critical FALSE", NotCanonical, |p| {
        let value = tlv(4, &[&[3, 2, 7, 0x80]]);
        p.extensions = vec![tlv(0x30, &[&id_ce(15), &[1, 1, 0], &value])];
    });
    refused("version 1", NotCanonical, |p| {
        p.version = vec![0xa0, 3, 2, 1, 0];
    });
    refused_value("cA FALSE", NotCanonical, &id_ce(19), &[0x30, 3, 1, 1, 0]);
    let minimum = [0x30, 9, 0xa0, 7, 0x30, 5, 0x82, 0, 0x80, 1, 0];
    refused_value("minimum 0", NotCanonical, &id_ce(30), &minimum);
    // A key usage with other unused bits, or zeros at the end.
    for usage in [
        &[3, 2, 0, 0x80][..],
        &[3, 3, 7, 0x80, 0],
        &[3, 3, 6, 6, 0x40],
    ] {
        refused_value("key usage", NotCanonical, &id_ce(15), usage);
    }
    // A set that isn't sorted.
    let pair = |c: u8| tlv(0x30, &[&CN, &[0x0c, 1, c]]);
    refused("unsorted set", NotCanonical, |p| {
        p.subject = tlv(0x30, &[&tlv(0x31, &[&pair(b'b'), &pair(b'a')])]);
    });
    // A date before 2050 as GeneralizedTime.
    refused("notAfter in 2049", NotCanonical, |p| {
        p.not_after = tlv(0x18, &[b"20491231235959Z"]);
    });
}

/// `const-oid` reads these as the numbers they stand for and writes the same
/// octets back, so the comparison doesn't see them.
#[test]
fn an_object_identifier_has_one_encoding() {
    use DecodeError::ObjectIdentifier;
    // keyUsage's identifier with zeros in front of the 15, beside the real
    // one: not another extension, nor the same one twice.
    let padded = [6, 4, 0x55, 0x1d, 0x80, 15];
    refused("a second keyUsage", ObjectIdentifier, |p| {
        p.extensions = vec![
            extension(&id_ce(15), true, &[3, 2, 7, 0x80]),
            extension(&padded, true, &[3, 2, 7, 0x80]),
        ];
    });
    refused("a name's attribute", ObjectIdentifier, |p| {
        let commonname = [6, 4, 0x55, 4, 0x80, 3];
        p.subject = tlv(0x30, &[&rdn(&commonname, 0x0c, b"a")]);
    });
    refused("the algorithm", ObjectIdentifier, |p| {
        p.algorithm = tlv(0x30, &[&tlv(6, &[&[0x80], &ALGORITHM[4..]])]);
    });
    let policy = |oid: &[u8]| tlv(0x30, &[&tlv(0x30, &[&tlv(6, &[oid])])]);
    let good = Parts::with_extension(&id_ce(32), false, &policy(&[0x2a, 3, 1])).build();
    assert!(decode(&good).is_ok());
    for (what, id, value) in [
        ("a policy", 32, policy(&[0x2a, 3, 0x80, 1])),
        ("a purpose", 37, tlv(0x30, &[&[6, 3, 0x2a, 0x80, 1]])),
        (
            "a registeredID",
            17,
            tlv(0x30, &[&[0x88, 3, 0x2a, 0x80, 1]]),
        ),
    ] {
        refused_value(what, ObjectIdentifier, &id_ce(id), &value);
    }
}

#[test]
fn what_is_not_the_structure_is_refused() {
    use DecodeError::Syntax;
    refused_value("a BOOLEAN of 1", Syntax, &id_ce(19), &[0x30, 3, 1, 1, 1]);
    refused("critical 1", Syntax, |p| {
        let value = tlv(4, &[&[3, 2, 7, 0x80]]);
        p.extensions = vec![tlv(0x30, &[&id_ce(15), &[1, 1, 1], &value])];
    });
    for date in ["600101000000Z", "260230000000Z", "260101000060Z"] {
        refused(date, Syntax, |p| {
            p.not_before = tlv(0x17, &[date.as_bytes()]);
        });
    }
    refused("a fraction of a second", Syntax, |p| {
        p.not_after = tlv(0x18, &[b"20500101000000.5Z"]);
    });
    refused("a time zone", Syntax, |p| {
        p.not_after = tlv(0x17, &[b"260108000000+0100"]);
    });
    refused("a serial with a zero in front", Syntax, |p| {
        p.serial = vec![2, 2, 0, 1];
    });
    refused("an element too many", Syntax, |p| {
        p.extensions[0].splice(..1, [0x30]);
        p.unique_ids = vec![5, 0];
    });
    assert_eq!(decode(&[0x30, 0]).map(drop), Err(Syntax));
    assert_eq!(decode(&[5, 0]).map(drop), Err(Syntax));

    refused_value("noRevAvail", Syntax, &id_ce(56), &[0x30, 0]);
    refused_value("noRevAvail", Syntax, &id_ce(56), &[5, 1, 0]);
    let wide = [0x30, 7, 1, 1, 0xff, 2, 2, 1, 0];
    refused_value("path length 256", Syntax, &id_ce(19), &wide);
    refused_value(
        "a URI in UTF-8",
        Syntax,
        &id_ce(17),
        &[0x30, 4, 0x86, 2, 0xc3, 0xa9],
    );
    // The value has an element of its own, and nothing after it.
    let twice = [5, 0, 5, 0];
    refused_value(
        "noRevAvail twice",
        DecodeError::Trailing,
        &id_ce(56),
        &twice,
    );
    refused_value("nothing", DecodeError::Truncated, &id_ce(15), &[]);
}

#[test]
fn versions_and_unique_ids() {
    refused("no version, so 1", DecodeError::Version, |p| {
        p.version = Vec::new();
    });
    refused("version 2", DecodeError::Version, |p| {
        p.version = vec![0xa0, 3, 2, 1, 1];
    });
    refused("version 4", DecodeError::Syntax, |p| {
        p.version = vec![0xa0, 3, 2, 1, 3];
    });
    for tag in [0x81, 0x82] {
        refused("a unique ID", DecodeError::UniqueId, |p| {
            p.unique_ids = vec![tag, 2, 0, 1];
        });
    }
}

#[test]
fn serial_numbers() {
    let with = |content: &[u8]| {
        let parts = Parts {
            serial: tlv(2, &[content]),
            ..Parts::default()
        };
        decode(&parts.build())
    };
    let twenty = [&[0x7f][..], &[0xff; 19]].concat();
    let high = [&[0, 0x80][..], &[0; 18]].concat();
    for content in [&[1][..], &[0x7f], &[0, 0x80], &[1, 0], &twenty, &high] {
        let certificate = with(content).unwrap();
        assert_eq!(certificate.serial().as_octets(), content);
    }
    let twenty_one = [&[0, 0x80][..], &[0; 19]].concat();
    for content in [&[0][..], &[0x80], &[0xff], &[0xff, 0x7f], &twenty_one] {
        assert_eq!(
            with(content).map(drop),
            Err(DecodeError::Serial),
            "{content:02x?}"
        );
    }
    // The decoder has its own, wider limit.
    assert_eq!(with(&[1; 22]).map(drop), Err(DecodeError::Syntax));
    assert_eq!(with(&[]).map(drop), Err(DecodeError::Syntax));
}

#[test]
fn only_the_realms_algorithm() {
    let with_null = tlv(0x30, &[&ALGORITHM[2..], &[5, 0]]);
    // 1.3.6.1.5.5.7.6.42, the composite next to ours.
    let mut other = ALGORITHM;
    other[11] = 0x2a;
    for bad in [&with_null[..], &other] {
        refused("inside", DecodeError::Algorithm, |p| {
            p.inner_algorithm = bad.to_vec();
        });
        refused("outside", DecodeError::Algorithm, |p| {
            p.algorithm = bad.to_vec();
        });
        refused("the key's", DecodeError::Algorithm, |p| {
            p.key_algorithm = bad.to_vec();
        });
        refused("all three", DecodeError::Algorithm, |p| {
            p.inner_algorithm = bad.to_vec();
            p.algorithm = bad.to_vec();
            p.key_algorithm = bad.to_vec();
        });
    }
}

#[test]
fn the_key_and_the_signature_have_one_length() {
    for (len, unused) in [(2349, 0), (2351, 0), (2350, 1), (0, 0)] {
        refused("key", DecodeError::Key, |p| {
            p.key = tlv(3, &[&[unused], &vec![0x10; len]]);
        });
    }
    for (len, unused) in [(3692, 0), (3694, 0), (3693, 4), (0, 0)] {
        refused("signature", DecodeError::Signature, |p| {
            p.signature = tlv(3, &[&[unused], &vec![0x10; len]]);
        });
    }
}

#[test]
fn distinguished_names() {
    let part = |tag: u8, value: &[u8]| tlv(0x30, &[&rdn(&CN, tag, value)]);
    let with = |name: Vec<u8>, issuer: bool| {
        let mut parts = Parts::default();
        *(if issuer {
            &mut parts.issuer
        } else {
            &mut parts.subject
        }) = name;
        decode(&parts.build())
    };
    let one = rdn(&CN, 0x0c, b"a");
    let good = [
        tlv(0x30, &[]),
        part(0x0c, "réalm".as_bytes()),
        part(0x13, b"Realm (1), a+b/c:d=e?"),
        part(0x16, b"realm@test"),
        part(0x0c, &[b'a'; 64]),
        tlv(0x30, &[&one.repeat(16)]),
    ];
    let pair = |c: u8| tlv(0x30, &[&CN, &[0x0c, 1, c]]);
    let bad = [
        ("an empty part", tlv(0x30, &[&[0x31, 0]])),
        (
            "two attributes",
            tlv(0x30, &[&tlv(0x31, &[&pair(b'a'), &pair(b'b')])]),
        ),
        (
            "one attribute twice",
            tlv(0x30, &[&tlv(0x31, &[&pair(b'a'), &pair(b'a')])]),
        ),
        ("17 parts", tlv(0x30, &[&one.repeat(17)])),
        ("no text", part(0x0c, b"")),
        ("65 octets", part(0x0c, &[b'a'; 65])),
        ("a zero octet", part(0x0c, b"a\0b")),
        ("a line feed", part(0x16, b"a\nb")),
        ("a C1 control", part(0x0c, "a\u{85}b".as_bytes())),
        ("not UTF-8", part(0x0c, &[0xff])),
        ("not ASCII", part(0x16, "é".as_bytes())),
        ("not printable", part(0x13, b"a@b")),
        ("a TeletexString", part(0x14, b"a")),
        ("a BMPString", part(0x1e, b"\0a")),
        ("an INTEGER", part(0x02, b"\x01")),
        ("a SEQUENCE", part(0x30, b"")),
    ];
    for issuer in [true, false] {
        for name in &good {
            let certificate = with(name.clone(), issuer).unwrap();
            let read = if issuer {
                certificate.issuer()
            } else {
                certificate.subject()
            };
            assert_eq!(read.as_der(), name);
            assert_eq!(read.is_empty(), name.len() == 2);
        }
        for (what, name) in &bad {
            assert_eq!(
                with(name.clone(), issuer).map(drop),
                Err(DecodeError::Name),
                "{what}"
            );
        }
    }
}

#[test]
fn dates() {
    let with = |before: Vec<u8>, after: Vec<u8>| {
        let parts = Parts {
            not_before: before,
            not_after: after,
            ..Parts::default()
        };
        decode(&parts.build())
    };
    let utc = |t: &str| tlv(0x17, &[t.as_bytes()]);
    let general = |t: &str| tlv(0x18, &[t.as_bytes()]);
    // The first and the last date DER can hold, and one second either side
    // of the change of form.
    let c = with(utc("700101000000Z"), general("99991231235959Z")).unwrap();
    assert_eq!(c.validity().not_before().seconds(), 0);
    assert_eq!(c.validity().not_after(), aspis_x509::UnixTime::MAX);
    let c = with(utc("491231235959Z"), general("20500101000000Z")).unwrap();
    assert_eq!(c.validity().not_after().seconds(), 2_524_608_000);
    assert_eq!(c.validity().seconds(), 2);
    let c = with(utc("260101000000Z"), utc("260101000000Z")).unwrap();
    assert_eq!(c.validity().seconds(), 1);
    assert_eq!(
        with(utc("260101000001Z"), utc("260101000000Z")).map(drop),
        Err(DecodeError::Validity)
    );
}

#[test]
fn lists_of_extensions() {
    use DecodeError::{DuplicateExtension, Extensions};
    let none = Parts::default().build_with(&[]);
    assert_eq!(decode(&none).map(drop), Err(Extensions));
    refused("an empty list", Extensions, |p| p.extensions.clear());
    let unknown = |i: u8| extension(&[6, 2, 0x2a, i], false, b"");
    refused("17", Extensions, |p| {
        p.extensions = (0..17).map(unknown).collect();
    });
    let sixteen = Parts {
        extensions: (0..16).map(unknown).collect(),
        ..Parts::default()
    };
    let certificate = decode(&sixteen.build()).unwrap();
    assert_eq!(certificate.extensions().unknown.len(), 16);

    refused("a known one twice", DuplicateExtension, |p| {
        let again = p.extensions[0].clone();
        p.extensions.push(again);
    });
    refused("twice, with another value", DuplicateExtension, |p| {
        p.extensions.push(unknown(1));
        p.extensions
            .push(extension(&id_ce(15), false, &[3, 2, 1, 6]));
    });
    refused("an unknown one twice", DuplicateExtension, |p| {
        p.extensions = vec![unknown(1), unknown(2), unknown(1)];
    });
}

#[test]
fn empty_values() {
    use DecodeError::Empty;
    refused_value("key usage", Empty, &id_ce(15), &[3, 1, 0]);
    for last in [17, 30, 31, 32, 37] {
        refused_value("a list", Empty, &id_ce(last), &[0x30, 0]);
    }
    refused_value("access", Empty, &AIA, &[0x30, 0]);
    refused_value("permitted", Empty, &id_ce(30), &[0x30, 2, 0xa0, 0]);
    refused_value("excluded", Empty, &id_ce(30), &[0x30, 2, 0xa1, 0]);
    let qualifiers = tlv(0x30, &[&tlv(0x30, &[&[6, 3, 0x2a, 3, 4], &[0x30, 0]])]);
    refused_value("policy qualifiers", Empty, &id_ce(32), &qualifiers);
    // A distribution point with nothing, with reasons alone, and with empty
    // lists of names.
    for point in [
        &[0x30, 0][..],
        &[0x30, 4, 0x81, 2, 6, 0x40],
        &[0x30, 4, 0xa0, 2, 0xa0, 0],
        &[0x30, 2, 0xa2, 0],
    ] {
        refused_value("point", Empty, &id_ce(31), &tlv(0x30, &[point]));
    }
}

#[test]
fn name_constraints_have_no_minimum_or_maximum() {
    for (field, value) in [(0x80, 1), (0x81, 0), (0x81, 5)] {
        for list in [0xa0, 0xa1] {
            let subtree = tlv(0x30, &[&[0x82, 0], &[field, 1, value]]);
            let constraints = tlv(0x30, &[&tlv(list, &[&subtree])]);
            refused_value("subtree", DecodeError::Subtree, &id_ce(30), &constraints);
        }
    }
}

#[test]
fn cut_short_at_every_length() {
    for der in [Parts::default().build(), full().build(), rfc10073("x5c")] {
        for len in 0..der.len() {
            assert_eq!(
                decode(&der[..len]).map(drop),
                Err(DecodeError::Truncated),
                "{len} octets"
            );
        }
        let longer = [&der[..], &[0]].concat();
        assert_eq!(decode(&longer).map(drop), Err(DecodeError::Trailing));
    }
}

/// Every single changed bit, and every octet set to a few values, in all
/// but the insides of the key and the signature. Nothing panics, and what
/// still decodes is still the one encoding of what was read.
#[test]
fn changed_bits_never_panic() {
    let mut accepted = 0;
    for der in [full().build(), rfc10073("x5c")] {
        let key = der.windows(3).position(|w| w == [3, 0x82, 9]).unwrap();
        let signature = der.len() - 3693;
        let places = (0..key + 8)
            .chain(key + 5 + 2345..signature + 4)
            .chain([der.len() - 1]);
        for at in places {
            let bits = (0..8).map(|b| der[at] ^ (1 << b));
            for octet in bits.chain([0, 0x30, 0x7f, 0x80, 0x84, 0xff]) {
                let mut changed = der.clone();
                changed[at] = octet;
                if let Ok(certificate) = decode(&changed) {
                    accepted += 1;
                    assert_eq!(certificate.as_der(), changed);
                    assert!(
                        changed
                            .windows(certificate.tbs().len())
                            .any(|w| w == certificate.tbs())
                    );
                    let _ = format!("{certificate:?}");
                }
            }
        }
    }
    // A changed letter in a name still decodes.
    assert!(accepted > 100, "{accepted}");
}

#[test]
fn a_name_decodes_the_same_in_both_places() {
    let der = Parts {
        subject: common_name("issuer"),
        ..Parts::default()
    };
    let certificate = decode(&der.build()).unwrap();
    assert_eq!(certificate.issuer(), certificate.subject());
}
