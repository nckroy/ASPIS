// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Tokens that this library didn't write, and its own ones that another
//! program checks. `tests/data/README.md` says who made what.
//!
//! `tests/data/make-tokens.py` made `others.json` with Python's JSON and
//! OpenSSL, and wrote for each token whether it is good. Here stands why each
//! bad one is refused.

mod common;

use aspis_token::Reason::{self, *};
use aspis_token::testing::nothing_forgotten;
use common::vectors::vectors;
use common::*;

/// Every bad token, in the file's order.
const BAD: &[(&str, Reason)] = &[
    // The header.
    ("typ of a WIT", Type),
    ("typ JWT", Type),
    ("typ with application/", Type),
    ("no typ", Form),
    ("alg of ML-DSA-65 alone", Algorithm),
    ("alg of the ECDSA composite", Algorithm),
    ("no kid", Form),
    ("crit", Form),
    ("a key in the header", Form),
    ("a key's address", Form),
    ("header in another order", Form),
    // The first one is read, and it is another algorithm.
    ("alg twice", Algorithm),
    // Neither has a signature of a composite's length.
    ("alg none", Form),
    ("alg HS256", Form),
    // The claims.
    ("sub twice", Form),
    ("exp twice", Form),
    ("claims in another order", Form),
    ("whitespace", Form),
    ("whitespace behind", Form),
    ("a byte order mark", Form),
    ("an escape", Form),
    ("an unknown claim", Form),
    ("another acr", Form),
    ("no scope", Form),
    ("no exp", Form),
    ("no cnf", Form),
    ("an audience list", Form),
    ("another audience", Audience),
    ("another issuer", Issuer),
    ("another realm", UnknownKey),
    ("dates past 2^32", NotYet),
    ("exp past 2^32", Dates),
    ("exp at 2^63", Form),
    ("exp past 2^64", Form),
    ("exp with a fraction", Form),
    ("exp with an exponent", Form),
    ("exp as text", Form),
    ("exp with a leading zero", Form),
    ("exp below zero", Form),
    ("ended", Expired),
    ("a life too long", Dates),
    // The text.
    ("a line end behind", Form),
    ("no signature", Form),
    ("five parts", Form),
    ("JSON serialization", Form),
    ("a signature octet too few", Form),
    ("a signature octet too many", Form),
    ("padding", Form),
    ("unused bits", Form),
    ("the usual alphabet", Form),
    // The signature.
    ("another context", Signature),
    ("another key", Signature),
    ("the next key, under the first one's name", Signature),
    ("only the ML-DSA half", Signature),
    ("only the RSA half", Signature),
    ("halves the wrong way around", Signature),
    ("halves over the text itself", Signature),
    ("ML-DSA without its context", Signature),
    ("all zeros", Signature),
    // WITs.
    ("a WIT with a secret key", Form),
    ("a WIT with a private key", Form),
    ("a WIT with the realm's own key", KeyReuse),
    ("a WIT of another realm's program", Subject),
    ("a WIT of a group", Subject),
    ("a WIT that its own key signed", Signature),
    // Proofs. One with a name more is longer than any proof can be.
    ("a proof by another key", Signature),
    ("a proof with a kid", TooLong),
    ("a proof typed as DPoP", Type),
    ("a proof for another object", Audience),
    ("a proof for another minor", Audience),
    ("a proof with the IDs swapped", Audience),
    ("a proof for a URI", Form),
    ("a proof beside another WIT", OtherWorkloadToken),
    ("a proof beside another access token", OtherAccessToken),
    ("a proof with ath too", TooLong),
    ("a proof that holds too long", Dates),
    ("a proof that ended", Expired),
    ("a proof without oth", OtherAccessToken),
    ("a proof with an oth too much", OtherAccessToken),
];

#[test]
fn tokens_of_another_program_are_judged_right() {
    let file = vectors(include_str!("data/others.json"));
    let tokens = file.get("tokens").as_array();
    let named = |name: &str| {
        let mut found = tokens.iter().filter(|t| t.get("name").as_str() == name);
        let token = found.next().unwrap().get("token").as_str().as_bytes();
        assert!(found.next().is_none(), "{name}");
        token
    };
    // The realm has two keys, as while one takes over from the other.
    let keys = [TOKEN_KEY, NEXT_TOKEN_KEY].map(|name| public(name).clone());
    let story = Story::default();
    let checker = aspis_token::Checker::new(story.realm.clone(), &keys).unwrap();
    let person = checker.access_token(named("access"), at(NOW)).unwrap();
    let program = checker.workload_token(named("workload"), at(NOW)).unwrap();
    assert_eq!(*person.person(), story.person);
    assert_eq!(*program.program().id(), story.program);
    let mut bad = BAD.iter();
    let mut good = 0;
    for token in tokens {
        let name = token.get("name").as_str();
        let text = named(name);
        let found = match token.get("kind").as_str() {
            "access" => checker.access_token(text, at(NOW)).map(|_| ()),
            "workload" => checker.workload_token(text, at(NOW)).map(|_| ()),
            kind => {
                assert!(["proof", "alone"].contains(&kind));
                let person = (kind == "proof").then_some(&person);
                checker
                    .proof(
                        text,
                        &program,
                        person,
                        &story.bind,
                        &nothing_forgotten(),
                        at(NOW),
                    )
                    .map(|_| ())
            }
        };
        let found = found.map_err(|refused| refused.reason);
        if token.get("good").as_bool() {
            assert_eq!(found, Ok(()), "{name}");
            good += 1;
        } else {
            let (expected, reason) = bad.next().unwrap();
            assert_eq!((name, found), (*expected, Err(*reason)));
        }
    }
    assert_eq!((good, bad.next()), (7, None));
}

/// `ours.json`: the story's three tokens, and a proof of the program alone.
fn ours() -> String {
    let story = Story::default();
    let tokens = story.signed_tokens();
    let alone = sign_with(
        story.proof(&tokens.workload, None),
        &private(PROGRAM_KEY),
        4,
    );
    let mut text = String::from("{");
    for (name, token) in [
        ("access", &tokens.access),
        ("workload", &tokens.workload),
        ("proof", &tokens.proof),
        ("alone", &alone),
    ] {
        let comma = if name == "access" { "" } else { "," };
        text += &format!("{comma}\n \"{name}\": \"{}\"", token.as_str());
    }
    text + "\n}\n"
}

/// The committed tokens, which `make-tokens.py verify` checked, are those
/// that the library writes now.
#[test]
fn ours_are_written_octet_for_octet() {
    assert!(ours() == include_str!("data/ours.json"));
}

#[test]
#[ignore = "writes tests/data/ours.json"]
fn rewrite_our_tokens() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ours.json");
    std::fs::write(path, ours()).unwrap();
}
