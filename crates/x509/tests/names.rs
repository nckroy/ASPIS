// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Domains, CAs' names and identities (ADR 0083, rule 3), and the identity
//! grammar (ADR 0013, rule 6).

mod common;

use std::fs;

use abnf::{Grammar, LoadOptions, vectors};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_x509::{CaName, Certificate, DecodeError, Identity, Name, NameError, RealmDomain, Role};
use common::{CN, Parts, grammars, rdn, tlv};

fn domain(text: &str) -> RealmDomain {
    RealmDomain::parse(text).unwrap()
}

/// The name with these DER octets, by way of a certificate's issuer.
fn name(der: Vec<u8>) -> Result<Name, DecodeError> {
    let parts = Parts {
        issuer: der,
        ..Parts::default()
    };
    Certificate::decode(&parts.build()).map(|c| c.issuer().clone())
}

/// The OBJECT IDENTIFIER of `domainComponent`.
const DC: [u8; 12] = [
    0x06, 0x0a, 0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19,
];

#[test]
fn domains() {
    let a63 = "a".repeat(63);
    let a64 = "a".repeat(64);
    let longest = format!("{a63}.{a63}.{a63}.{}.test", "b".repeat(52));
    assert_eq!(longest.len(), RealmDomain::MAX_LEN);
    for ok in ["realm.test", "a.b", "7.a-b.example.org", &longest] {
        assert_eq!(domain(ok).as_str(), ok);
        assert_eq!(domain(ok).to_string(), ok);
    }
    for (text, error) in [
        (format!("{longest}s"), NameError::TooLong),
        ("Realm.test".into(), NameError::Character),
        ("realm.tést".into(), NameError::Character),
        ("realm.test\0".into(), NameError::Character),
        ("*.realm.test".into(), NameError::Character),
        ("realm_1.test".into(), NameError::Character),
        ("".into(), NameError::LabelCount),
        ("realm".into(), NameError::LabelCount),
        ("a.b.c.d.e.f.g.h.i".into(), NameError::LabelCount),
        ("realm.test.".into(), NameError::Label),
        (".realm.test".into(), NameError::Label),
        ("realm..test".into(), NameError::Label),
        ("-a.test".into(), NameError::Label),
        ("a-.test".into(), NameError::Label),
        (format!("{a64}.test"), NameError::Label),
        ("192.0.2.1".into(), NameError::Label),
        ("realm.1test".into(), NameError::Label),
        ("none.invalid".into(), NameError::Reserved),
    ] {
        assert_eq!(RealmDomain::parse(&text), Err(error), "{text:?}");
    }
    // Only the domain that stands for "no host" is reserved.
    domain("x.none.invalid");
}

#[test]
fn a_ca_name_has_these_octets() {
    let ca = CaName::new(domain("example.org"), Role::RpcCa, 1).unwrap();
    assert_eq!(ca.common_name(), "ASPIS RPC CA G1");
    // The last label first, each an IA5String, then the common name.
    let expected = tlv(
        0x30,
        &[
            &rdn(&DC, 0x16, b"org"),
            &rdn(&DC, 0x16, b"example"),
            &rdn(&CN, 0x0c, b"ASPIS RPC CA G1"),
        ],
    );
    assert_eq!(ca.to_name().as_der(), expected);
}

#[test]
fn ca_names_go_both_ways() {
    let a63 = "a".repeat(63);
    let longest = format!("{a63}.{a63}.{a63}.{}.test", "b".repeat(52));
    for realm in ["example.org", "a.b.c.d.e.f.g.h", "1-2.test", &longest] {
        for role in Role::ALL {
            for generation in [1, 9, 10, u32::MAX] {
                let ca = CaName::new(domain(realm), role, generation).unwrap();
                // Through a certificate, so the decoder accepts it too.
                let read = name(ca.to_name().as_der().to_vec()).unwrap();
                assert_eq!(read, ca.to_name());
                let again = CaName::parse(&read).unwrap();
                assert_eq!(again, ca);
                assert_eq!(again.realm().as_str(), realm);
                assert_eq!(again.role(), role);
                assert_eq!(again.generation(), generation);
            }
        }
    }
    assert_eq!(
        CaName::new(domain("example.org"), Role::Root, 0),
        Err(NameError::Generation)
    );
}

#[test]
fn other_names_are_no_ca_name() {
    let org = rdn(&DC, 0x16, b"org");
    let example = rdn(&DC, 0x16, b"example");
    let cn = |text: &str| rdn(&CN, 0x0c, text.as_bytes());
    let good = cn("ASPIS Root CA G1");
    // The pieces are right: together they are a name.
    let whole = tlv(0x30, &[&org, &example, &good]);
    assert!(CaName::parse(&name(whole).unwrap()).is_ok());

    let organization = [0x06, 0x03, 0x55, 0x04, 0x0a];
    let cases: &[(&str, &[&[u8]])] = &[
        ("empty", &[]),
        ("no common name", &[&org, &example]),
        ("no domain", &[&good]),
        ("one label", &[&org, &good]),
        ("a label after the common name", &[&org, &good, &example]),
        ("two common names", &[&org, &example, &good, &good]),
        (
            "a domain in capitals",
            &[&org, &rdn(&DC, 0x16, b"Example"), &good],
        ),
        (
            "a label with a dot",
            &[&rdn(&DC, 0x16, b"example.org"), &good],
        ),
        (
            "a label in another string type",
            &[&org, &rdn(&DC, 0x0c, b"example"), &good],
        ),
        (
            "a common name in another string type",
            &[&org, &example, &rdn(&CN, 0x13, b"ASPIS Root CA G1")],
        ),
        (
            "another attribute",
            &[
                &org,
                &example,
                &rdn(&organization, 0x0c, b"ASPIS Root CA G1"),
            ],
        ),
        ("generation 0", &[&org, &example, &cn("ASPIS Root CA G0")]),
        (
            "a leading zero",
            &[&org, &example, &cn("ASPIS Root CA G01")],
        ),
        ("a plus sign", &[&org, &example, &cn("ASPIS Root CA G+1")]),
        ("no number", &[&org, &example, &cn("ASPIS Root CA G")]),
        ("no generation", &[&org, &example, &cn("ASPIS Root CA")]),
        (
            "over 32 bits",
            &[&org, &example, &cn("ASPIS Root CA G4294967296")],
        ),
        ("another role", &[&org, &example, &cn("ASPIS Mail CA G1")]),
        ("lowercase", &[&org, &example, &cn("aspis root ca G1")]),
        ("space before", &[&org, &example, &cn(" ASPIS Root CA G1")]),
        ("space after", &[&org, &example, &cn("ASPIS Root CA G1 ")]),
    ];
    for (what, parts) in cases {
        let name = name(tlv(0x30, parts)).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(CaName::parse(&name), Err(NameError::CaName), "{what}");
    }
}

const NODE: &str = "5c146b14-3c52-8afd-938a-375d0df1fbf6-000000000000f000-01-0001-0000000000";

#[test]
fn identities() {
    let text = format!("spiffe://realm.test/{NODE}");
    let identity = Identity::parse(&text).unwrap();
    assert_eq!(identity.to_string(), text);
    assert_eq!(identity.realm().as_str(), "realm.test");
    let id = ObjectId::parse_text(NODE.as_bytes()).unwrap();
    assert_eq!(*identity.id(), id);
    assert_eq!(Identity::new(domain("realm.test"), id), identity);

    for (text, error) in [
        (format!("SPIFFE://realm.test/{NODE}"), NameError::Scheme),
        (format!("https://realm.test/{NODE}"), NameError::Scheme),
        (format!(" spiffe://realm.test/{NODE}"), NameError::Scheme),
        ("spiffe://realm.test".into(), NameError::ObjectId),
        ("spiffe://realm.test/".into(), NameError::ObjectId),
        (format!("spiffe://realm.test//{NODE}"), NameError::ObjectId),
        (format!("spiffe://realm.test/{NODE}/"), NameError::ObjectId),
        (format!("spiffe://realm.test/{NODE}?q"), NameError::ObjectId),
        (format!("spiffe://realm.test/{NODE}#f"), NameError::ObjectId),
        (
            format!("spiffe://realm.test/{}", NODE.to_uppercase()),
            NameError::ObjectId,
        ),
        (format!("spiffe:///{NODE}"), NameError::LabelCount),
        (
            format!("spiffe://realm.test:443/{NODE}"),
            NameError::Character,
        ),
        (
            format!("spiffe://user@realm.test/{NODE}"),
            NameError::Character,
        ),
        (
            format!("spiffe://realm%2etest/{NODE}"),
            NameError::Character,
        ),
        (
            format!("spiffe://realm.test\0.evil.test/{NODE}"),
            NameError::Character,
        ),
        (format!("spiffe://192.0.2.1/{NODE}"), NameError::Label),
        (format!("spiffe://none.invalid/{NODE}"), NameError::Reserved),
    ] {
        assert_eq!(Identity::parse(&text), Err(error), "{text:?}");
    }
}

fn load() -> Grammar {
    let dir = grammars();
    let text = fs::read(dir.join("identity-uri.abnf")).unwrap();
    let mut resolve = |n: &str| fs::read(dir.join(format!("{n}.abnf"))).ok();
    Grammar::load("identity-uri", &text, &mut resolve, &LoadOptions::default()).unwrap()
}

/// What the parsers say of a rule's input, for the two rules they cover.
fn ours(rule: &str, input: &[u8]) -> bool {
    let Ok(text) = str::from_utf8(input) else {
        return false;
    };
    match rule {
        "identity-uri" => Identity::parse(text).is_ok_and(|i| i.to_string() == text),
        "realm-domain" => RealmDomain::parse(text).is_ok_and(|d| d.as_str() == text),
        _ => panic!("no parser for {rule}"),
    }
}

#[test]
fn the_parsers_agree_with_the_vectors() {
    let grammar = load();
    let file = fs::read(grammars().join("identity-uri.vectors")).unwrap();
    let file = vectors::parse(&file).unwrap();
    let report = vectors::check(&grammar, &file);
    assert_eq!(report.disagree, 0, "the grammar disagrees with its vectors");
    for v in &file.vectors {
        assert_eq!(
            ours(&v.rule, &v.octets),
            v.tag == vectors::Tag::Ok,
            "line {}: {:?}",
            v.line,
            String::from_utf8_lossy(&v.octets)
        );
    }
    assert!(file.vectors.len() >= 70, "only {}", file.vectors.len());
}

#[test]
fn the_grammar_agrees_on_near_misses() {
    // Texts with one octet changed, put in or taken out, against the
    // grammar's own verdict.
    let grammar = load();
    for (rule, text) in [
        ("identity-uri", format!("spiffe://a-b.test/{NODE}")),
        ("realm-domain", "a-b.c1.none.invalid".into()),
        ("realm-domain", "a.b.c.d.e.f.g.h".into()),
    ] {
        let id = grammar.rule(rule).unwrap();
        for at in 0..text.len() {
            for &octet in b"a0-./:@%A \0" {
                for (cut, put) in [(1, true), (0, true), (1, false)] {
                    let mut t = text.clone().into_bytes();
                    t.splice(at..at + cut, put.then_some(octet));
                    assert_eq!(
                        ours(rule, &t),
                        grammar.matches(id, &t).unwrap(),
                        "{:?}",
                        String::from_utf8_lossy(&t)
                    );
                }
            }
        }
    }
}

#[test]
fn an_object_id_says_whether_it_is_a_node_or_a_workload() {
    let v8 = Uuid::v8_from_hash(&[0x33; Uuid::LEN]);
    let v4 = Uuid::from_octets([0x44; Uuid::LEN]);
    let (minted, one) = (ObjectId::FIRST_MINTED, ObjectId::VERSION_1);
    let is = |authority, sequence, version, class, random| {
        let random = Random::from_octets([random; Random::LEN]);
        let id = ObjectId::from_parts(authority, sequence, version, class, random);
        let identity = Identity::new(RealmDomain::parse("realm.test").unwrap(), id);
        (identity.is_node(), identity.is_workload())
    };
    let (node, workload, neither) = ((true, false), (false, true), (false, false));
    assert_eq!(is(v8, 0xf000, one, Class::NODE, 0), node);
    assert_eq!(is(v8, minted, one, Class::PRINCIPAL, 0), workload);
    assert_eq!(is(v8, u64::MAX, one, Class::PRINCIPAL, 9), workload);
    // One field at a time.
    assert_eq!(is(v4, 0xf000, one, Class::NODE, 0), neither);
    assert_eq!(is(v8, 0xf001, one, Class::NODE, 0), neither);
    assert_eq!(is(v8, minted, one, Class::NODE, 0), neither);
    assert_eq!(is(v8, 0xf000, one + 1, Class::NODE, 0), neither);
    assert_eq!(is(v8, 0xf000, one, Class::PRINCIPAL, 0), neither);
    assert_eq!(is(v8, 0xf000, one, Class::NODE, 1), neither);
    assert_eq!(is(v4, minted, one, Class::PRINCIPAL, 0), neither);
    assert_eq!(is(v8, minted - 1, one, Class::PRINCIPAL, 0), neither);
    assert_eq!(is(v8, minted, one + 1, Class::PRINCIPAL, 0), neither);
    assert_eq!(is(v8, minted, one, Class::GENERAL, 0), neither);
}
