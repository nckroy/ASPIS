// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The library reads what `grammars/token.abnf` allows, and nothing else
//! (ADR 0099, rule 2).

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use abnf::{Context, Grammar, LoadOptions, vectors};
use aspis_crypto::algorithm::{Algorithm, JoseName};
use aspis_token::{Thumbprint, testing};
use common::*;

/// `grammars/<name>`.
fn committed(name: &str) -> Option<Vec<u8>> {
    let grammars = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../grammars");
    std::fs::read(grammars.join(name)).ok()
}

fn grammar() -> Grammar {
    let text = committed("token.abnf").unwrap();
    let mut used = |name: &str| committed(&format!("{name}.abnf"));
    Grammar::load("token", &text, &mut used, &LoadOptions::default()).unwrap()
}

#[test]
fn the_reader_and_the_grammar_agree_on_every_vector() {
    let grammar = grammar();
    let file = committed("token.vectors").unwrap();
    let file = vectors::parse(&file).unwrap();
    let report = vectors::check(&grammar, &file);
    assert_eq!((report.disagree, report.unjudged), (0, 0));
    let mut rules = BTreeMap::new();
    for vector in &file.vectors {
        let good = vector.tag == vectors::Tag::Ok;
        let read = testing::reads(&vector.rule, &vector.octets);
        assert_eq!(read, Some(good), "token.vectors:{}", vector.line);
        *rules.entry((vector.rule.clone(), good)).or_insert(0) += 1;
    }
    // Every rule that the library has a parser of has good and bad ones.
    assert_eq!(rules.len(), 24, "{rules:?}");
}

/// What the library writes matches the grammar, each part by its rule.
#[test]
fn what_is_written_matches_the_grammar() {
    let grammar = grammar();
    let tokens = Story::default().tokens();
    for (token, name) in [
        (&tokens.access, "access"),
        (&tokens.workload, "wit"),
        (&tokens.proof, "proof"),
    ] {
        let (header, claims) = opened(token.as_str());
        for (rule, text) in [
            ("token".to_string(), token.as_str()),
            (format!("{name}-header"), &header),
            (format!("{name}-claims"), &claims),
        ] {
            let rule = grammar.rule(&rule).unwrap();
            let context = Context::default();
            let matched = grammar.matches_constrained(rule, text.as_bytes(), &context);
            assert!(matched.unwrap(), "{text}");
        }
    }
}

/// Every header, all claims and a key end with their last brace. And each
/// brace, quotation mark, colon and comma stands there once: none may go, and
/// none may come twice.
#[test]
fn every_mark_stands_once() {
    let story = Story::default();
    let tokens = story.tokens();
    let alone = testing::sign(story.proof(&tokens.workload, None)).unwrap();
    let mut texts = Vec::new();
    for (token, name) in [
        (&tokens.access, "access"),
        (&tokens.workload, "wit"),
        (&tokens.proof, "proof"),
        (&alone, "proof"),
    ] {
        let (header, claims) = opened(token.as_str());
        texts.push((format!("{name}-header"), header));
        texts.push((format!("{name}-claims"), claims));
    }
    let (_, claims) = opened(tokens.workload.as_str());
    let key = claims.strip_prefix(r#"{"cnf":{"jwk":"#).unwrap();
    let key = &key[..=key.find('}').unwrap()];
    texts.push(("token-jwk".into(), key.into()));
    for (rule, text) in texts {
        let reads = |text: &str| testing::reads(&rule, text.as_bytes()).unwrap();
        assert!(reads(&text), "{rule}");
        for (at, mark) in text.match_indices(['{', '}', '"', ':', ',']) {
            let (before, after) = text.split_at(at);
            let without = format!("{before}{}", &after[1..]);
            assert!(!reads(&without), "{rule} without the {mark} at {at}");
            let twice = format!("{before}{mark}{after}");
            assert!(!reads(&twice), "{rule} with the {mark} at {at} twice");
        }
        for more in ["}", " ", "\n", "\0", ",", &text] {
            assert!(!reads(&format!("{text}{more}")), "{rule}, then {more:?}");
        }
    }
}

/// What a proof is for has two IDs and a version, with these marks between
/// them and no others.
#[test]
fn an_audience_has_its_own_marks() {
    let story = Story::default();
    let (_, claims) = opened(story.tokens().proof.as_str());
    let good = claims.strip_prefix(r#"{"aud":""#).unwrap();
    let good = &good[..good.find('"').unwrap()];
    let reads = |text: &str| testing::reads("proof-audience", text.as_bytes()).unwrap();
    assert!(reads(good));
    let marks: Vec<_> = good.match_indices(['/', '.', '-']).collect();
    // Two slashes, a dot, and the hyphens of two IDs.
    assert_eq!(marks.len(), 3 + 2 * 8);
    for (at, mark) in marks {
        for other in ["/", ".", "-", ":", "0", "a", " "] {
            let text = format!("{}{other}{}", &good[..at], &good[at + 1..]);
            assert_eq!(reads(&text), other == mark, "{text}");
        }
    }
}

/// `acr` is a word of the table, and nothing near it.
#[test]
fn a_login_is_one_of_the_table() {
    let (_, claims) = opened(Story::default().tokens().access.as_str());
    let acr = |word: &str| {
        let text = claims.replacen("passphrase", word, 1);
        testing::reads("access-claims", text.as_bytes()).unwrap()
    };
    assert!(acr("passphrase"));
    for word in ["", "Passphrase", "passphrasf", "passphras", "passphrases"] {
        assert!(!acr(word), "{word}");
    }
}

/// The header's `alg` is what aspis-crypto calls the composite in JOSE.
#[test]
fn the_algorithm_is_the_composite() {
    let (header, _) = opened(Story::default().tokens().access.as_str());
    let name = Algorithm::MlDsa65Rsa3072PssSha512.jose();
    let Some(JoseName::Alg(name)) = name else {
        panic!("{name:?}");
    };
    assert!(header.starts_with(&format!(r#"{{"alg":"{name}","kid":""#)));
}

/// RFC 7638's rule, done by hand: SHA-256 of the key's three members in
/// their order.
#[test]
fn a_thumbprint_is_that_of_rfc_7638() {
    let key = public(PROGRAM_KEY);
    let jwk = format!(
        r#"{{"alg":"urn:oid:1.3.6.1.5.5.7.6.41","kty":"AKP","pub":"{}"}}"#,
        base64url(&key.to_bytes())
    );
    let hash = aspis_crypto::hash::sha256(jwk.as_bytes());
    assert_eq!(Thumbprint::of(key).octets(), &hash);
    let tokens = Story::default().tokens();
    let (_, access) = opened(tokens.access.as_str());
    assert!(access.contains(&format!(r#""cnf":{{"jkt":"{}"}}"#, base64url(&hash))));
    let (_, workload) = opened(tokens.workload.as_str());
    assert!(workload.starts_with(&format!(r#"{{"cnf":{{"jwk":{jwk}}},"#)));
}

/// Octets have one text in base64url: of all texts of 22 characters that
/// differ in the last one, 4 are some octets' own, and the others have
/// unused bits set or a character that isn't in the alphabet.
#[test]
fn octets_have_one_text() {
    let accepted = |text: &[u8]| testing::reads("token-id", text).unwrap();
    let mut good = Vec::new();
    for last in 0..=255u8 {
        let mut text = [b'x'; 22];
        text[21] = last;
        if accepted(&text) {
            good.push(last);
        }
    }
    assert_eq!(good, b"AQgw");
    let accepted = |text: &[u8]| testing::reads("token-hash", text).unwrap();
    let mut good = Vec::new();
    for last in 0..=255u8 {
        let mut text = [b'x'; 43];
        text[42] = last;
        if accepted(&text) {
            good.push(last);
        }
    }
    assert_eq!(good, b"048AEIMQUYcgkosw");
    // Inside, just the 64 characters of the alphabet.
    for at in 0..42 {
        let good = (0..=255u8).filter(|&octet| {
            let mut text = [b'A'; 43];
            text[at] = octet;
            accepted(&text)
        });
        let alphabet = |octet: u8| octet.is_ascii_alphanumeric() || b"-_".contains(&octet);
        assert!(
            good.eq((0..=255u8).filter(|&octet| alphabet(octet))),
            "{at}"
        );
    }
    for text in ["", "=", "AA==", "AAA=", "A A", "A\nAA"] {
        let token = format!("{text}.e30.{}", "A".repeat(4_924));
        assert!(
            !testing::reads("token", token.as_bytes()).unwrap(),
            "{text:?}"
        );
    }
}
