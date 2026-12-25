// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the checker takes and refuses (ADR 0099, rules 5 to 9 and 11). Most
//! tests sign with the stand-in, which anybody can make, so that a refusal
//! has the reason that the test names and never a wrong signature.

mod common;

use aspis_object_id::class::REGISTRY;
use aspis_object_id::{Class, ObjectId, Random, Uuid, well_known};
use aspis_token::{
    Bind, Checker, Forgotten, KeysError, Kind, Login, MAX_DATE, MAX_LEEWAY, Now, Problem, Proof,
    Reason, Refused, Thumbprint, Token, WorkloadToken,
    testing::{self, nothing_forgotten},
};
use common::*;
use idl_rt::rpc::v1::types::TokenProblem;

/// Another program's ID, and another person's.
fn other(number: u64) -> ObjectId {
    id(Class::PRINCIPAL, 0x100 + number)
}

fn access(story: &Story, text: &[u8], now: Option<Now>) -> Result<(), Refused> {
    story.checker().access_token(text, now).map(|_| ())
}

fn workload(story: &Story, text: &[u8], now: Option<Now>) -> Result<(), Refused> {
    story.checker().workload_token(text, now).map(|_| ())
}

/// Checks `text` as the proof of the story's tokens.
fn proof(story: &Story, text: &[u8], now: Option<Now>) -> Result<(), Refused> {
    let tokens = story.tokens();
    let checker = story.checker();
    let shown = checker.access_token(tokens.access.as_str().as_bytes(), at(story.issued));
    let program = checker.workload_token(tokens.workload.as_str().as_bytes(), at(story.issued));
    checker
        .proof(
            text,
            &program.unwrap(),
            Some(&shown.unwrap()),
            &story.bind,
            &nothing_forgotten(),
            now,
        )
        .map(|_| ())
}

fn refused(kind: Kind, reason: Reason) -> Result<(), Refused> {
    Err(Refused { kind, reason })
}

/// The three tokens' checks, by kind.
type Check = fn(&Story, &[u8], Option<Now>) -> Result<(), Refused>;
const CHECKS: [(Kind, Check); 3] = [
    (Kind::Access, access),
    (Kind::Workload, workload),
    (Kind::Proof, proof),
];

fn of(tokens: &Tokens, kind: Kind) -> &Token {
    match kind {
        Kind::Access => &tokens.access,
        Kind::Workload => &tokens.workload,
        Kind::Proof => &tokens.proof,
    }
}

/// The key that signs a token of this kind in the story.
fn signer(story: &Story, kind: Kind) -> &'static str {
    match kind {
        Kind::Proof => story.program_key,
        _ => story.token_key,
    }
}

#[test]
fn good_tokens_say_what_they_were_given() {
    let story = Story::default();
    let tokens = story.signed_tokens();
    let checker = story.real_checker();
    let token = checker.access_token(tokens.access.as_str().as_bytes(), at(NOW));
    let token = token.unwrap();
    assert_eq!(*token.person(), story.person);
    assert_eq!(*token.program(), story.program);
    assert_eq!(token.scopes(), &scopes());
    assert!(token.login() == Login::Passphrase);
    assert_eq!(token.authenticated(), NOW - 100);
    assert_eq!(token.end(), NOW + 600);
    assert_eq!(token.id().octets(), &[1; 16]);
    assert_eq!(*token.key(), Thumbprint::of(public(PROGRAM_KEY)));
    assert_eq!(*token.hash(), tokens.access.hash());
    let program = checker.workload_token(tokens.workload.as_str().as_bytes(), at(NOW));
    let program = program.unwrap();
    assert_eq!(*program.program().id(), story.program);
    assert_eq!(*program.program().realm(), story.realm);
    assert_eq!(program.end(), NOW + 3_600);
    assert_eq!(program.id().octets(), &[0x41; 16]);
    assert_eq!(program.key(), token.key());
    assert_eq!(*program.hash(), tokens.workload.hash());
    let text = tokens.proof.as_str().as_bytes();
    let proof = checker.proof(
        text,
        &program,
        Some(&token),
        &story.bind,
        &nothing_forgotten(),
        at(NOW),
    );
    let proof = proof.unwrap();
    assert_eq!(proof.id().octets(), &[0x81; 16]);
    assert_eq!(proof.key(), token.key());
    assert_eq!(proof.remember_until(), NOW + 60 + 60);

    // A WIT alone names a program, and no person.
    let alone = sign_with(
        story.proof(&tokens.workload, None),
        &private(PROGRAM_KEY),
        4,
    );
    let alone = alone.as_str().as_bytes();
    let proof = checker.proof(
        alone,
        &program,
        None,
        &story.bind,
        &nothing_forgotten(),
        at(NOW),
    );
    assert_eq!(proof.unwrap().key(), program.key());
}

/// Each token at each check, as it is and with the header of the other
/// kind. Only the three on the diagonal pass.
#[test]
fn no_kind_passes_as_another() {
    let story = Story::default();
    let tokens = story.tokens();
    let types = ["at+jwt", "wit+jwt", "wpt+jwt"];
    for (i, (kind, check)) in CHECKS.into_iter().enumerate() {
        for (j, (from, _)) in CHECKS.into_iter().enumerate() {
            let token = of(&tokens, from);
            let found = check(&story, token.as_str().as_bytes(), at(NOW));
            if i == j {
                assert_eq!(found, Ok(()));
                continue;
            }
            let reasons = [Reason::Type, Reason::Form, Reason::TooLong];
            let found = found.unwrap_err();
            assert_eq!(found.kind, kind);
            assert!(reasons.contains(&found.reason), "{from:?} as {kind:?}");
            // With the right type, signed by the key that may.
            let (_, claims) = opened(token.as_str());
            let (header, _) = opened(of(&tokens, kind).as_str());
            assert!(header.contains(types[i]));
            let text = forged(&header, &claims, signer(&story, kind));
            let found = check(&story, &text, at(NOW)).unwrap_err();
            assert!(reasons.contains(&found.reason), "{from:?} as {kind:?}");
        }
        // The other types, and other spellings of its own.
        let own = types[i];
        for typ in [
            "JWT",
            "",
            &own.to_uppercase(),
            &format!("application/{own}"),
        ] {
            let (from, to) = (format!(r#""typ":"{own}""#), format!(r#""typ":"{typ}""#));
            let text = changed(of(&tokens, kind), signer(&story, kind), &from, &to);
            assert_eq!(
                check(&story, &text, at(NOW)),
                refused(kind, Reason::Type),
                "{typ}"
            );
        }
        for alg in [
            "none",
            "ML-DSA-65",
            "PS256",
            "HS256",
            "urn:oid:1.3.6.1.5.5.7.6.48",
        ] {
            // A WIT has the name twice: in the header, and in its key.
            let (header, claims) = opened(of(&tokens, kind).as_str());
            let header = header.replace("urn:oid:1.3.6.1.5.5.7.6.41", alg);
            let text = forged(&header, &claims, signer(&story, kind));
            assert_eq!(
                check(&story, &text, at(NOW)),
                refused(kind, Reason::Algorithm),
                "{alg}"
            );
        }
    }
}

#[test]
fn no_realm_passes_as_another() {
    let story = Story::default();
    let tokens = story.tokens();
    let partner = Story {
        realm: domain("partner.test"),
        token_key: OTHER_REALM_KEY,
        ..Story::default()
    };
    let foreign = partner.tokens();
    // One that has the realm's own key, by an accident.
    let shared = Story {
        realm: domain("partner.test"),
        ..Story::default()
    };
    let same_key = shared.tokens();
    for (kind, check) in &CHECKS[..2] {
        let text = of(&foreign, *kind).as_str().as_bytes();
        let found = check(&story, text, at(NOW));
        assert_eq!(found, refused(*kind, Reason::UnknownKey));
        let text = of(&same_key, *kind).as_str().as_bytes();
        let found = check(&story, text, at(NOW));
        assert_eq!(found, refused(*kind, Reason::Issuer));
    }
    // Issued here for another realm. This is the audience of a token.
    let text = changed(
        &tokens.access,
        TOKEN_KEY,
        r#""aud":"spiffe://realm.test""#,
        r#""aud":"spiffe://partner.test""#,
    );
    assert_eq!(
        access(&story, &text, at(NOW)),
        refused(Kind::Access, Reason::Audience)
    );
    // Issued here about another realm's program, or by the other about ours.
    let (ours, theirs) = ("spiffe://realm.test/", "spiffe://partner.test/");
    let text = changed(&tokens.workload, TOKEN_KEY, ours, theirs);
    assert_eq!(
        workload(&story, &text, at(NOW)),
        refused(Kind::Workload, Reason::Subject)
    );
    // A lookalike.
    for name in ["realm.test.evil.test", "xrealm.test", "realm.tes"] {
        let (from, to) = ("https://realm.test\"", format!("https://{name}\""));
        let text = changed(&tokens.access, TOKEN_KEY, from, &to);
        assert_eq!(
            access(&story, &text, at(NOW)),
            refused(Kind::Access, Reason::Issuer)
        );
    }

    // Tokens that another realm's checker took don't pass here.
    let checked = shared.checker();
    let person = checked.access_token(same_key.access.as_str().as_bytes(), at(NOW));
    let program = checked.workload_token(same_key.workload.as_str().as_bytes(), at(NOW));
    let (person, program) = (person.unwrap(), program.unwrap());
    let here = story.checker();
    let found = same_key.check_proof(&here, &program, Some(&person), &story.bind, at(NOW));
    assert_eq!(found, refused(Kind::Workload, Reason::Issuer));
    let ours = here.workload_token(tokens.workload.as_str().as_bytes(), at(NOW));
    let found = tokens.check_proof(&here, &ours.unwrap(), Some(&person), &story.bind, at(NOW));
    assert_eq!(found, refused(Kind::Access, Reason::Issuer));
}

#[test]
fn a_proof_is_for_one_bind() {
    let story = Story::default();
    let bind = |object, face, major, minor| Bind::new(object, face, major, minor).unwrap();
    let object = id(Class::DIRECTORY, 3);
    let all = [
        story.bind,
        bind(id(Class::DIRECTORY, 4), interface(1), 1, 0),
        bind(id(Class::FILE, 3), interface(1), 1, 0),
        bind(object, interface(2), 1, 0),
        bind(object, interface(1), 2, 0),
        bind(object, interface(1), 1, 1),
        bind(object, interface(1), 0, 1),
        bind(object, interface(1), 11, 0),
        bind(object, interface(1), 1, 10),
        bind(interface(1), interface(1), 1, 0),
    ];
    let checker = story.checker();
    for made in all {
        let tokens = Story {
            bind: made,
            ..story.clone()
        }
        .tokens();
        for asked in all {
            let expected = if made == asked {
                Ok(())
            } else {
                refused(Kind::Proof, Reason::Audience)
            };
            assert_eq!(tokens.check(&checker, &asked, at(NOW)), expected);
        }
    }
    // The two IDs can't be mixed up: only one is an interface's.
    assert!(Bind::new(interface(1), object, 1, 0).is_none());
    for (class, name) in REGISTRY {
        let found = Bind::new(object, id(*class, 9), 1, 0).is_some();
        assert_eq!(found, *class == Class::INTERFACE, "{name}");
    }
}

#[test]
fn only_minted_principals_are_named() {
    let story = Story::default();
    let tokens = story.tokens();
    let authority = Uuid::v8_from_hash(&[0x5a; Uuid::LEN]);
    let principal = |authority, sequence, version| {
        ObjectId::from_parts(
            authority,
            sequence,
            version,
            Class::PRINCIPAL,
            Random::from_octets([0; 5]),
        )
    };
    let mut wrong: Vec<_> = REGISTRY
        .iter()
        .filter(|(class, _)| *class != Class::PRINCIPAL)
        .map(|(class, _)| id(*class, 7))
        .collect();
    let first = ObjectId::FIRST_MINTED;
    wrong.extend([
        well_known::node_object(authority).unwrap(),
        principal(authority, 5, 1),
        principal(authority, first, 0),
        principal(authority, first, 2),
        principal(Uuid::MAX, first, 1),
        ObjectId::from_octets([0; 32]),
        ObjectId::from_octets([0xff; 32]),
    ]);
    for id in wrong {
        let id = id.to_string();
        for (kind, name, old) in [
            (Kind::Access, "sub", story.person),
            (Kind::Access, "client_id", story.program),
        ] {
            let (from, to) = (
                format!(r#""{name}":"{old}""#),
                format!(r#""{name}":"{id}""#),
            );
            let text = changed(&tokens.access, TOKEN_KEY, &from, &to);
            assert_eq!(
                access(&story, &text, at(NOW)),
                refused(kind, Reason::Subject),
                "{name} {id}"
            );
        }
        let text = changed(&tokens.workload, TOKEN_KEY, &story.program.to_string(), &id);
        let found = workload(&story, &text, at(NOW));
        assert_eq!(found, refused(Kind::Workload, Reason::Subject), "{id}");
    }
    // An access token about the program itself.
    let (person, program) = (story.person.to_string(), story.program.to_string());
    let text = changed(&tokens.access, TOKEN_KEY, &person, &program);
    assert_eq!(
        access(&story, &text, at(NOW)),
        refused(Kind::Access, Reason::Subject)
    );
}

/// Who signed: the key that the header names, of those that the realm has.
#[test]
fn no_key_passes_as_another() {
    let story = Story::default();
    let next = Story {
        token_key: NEXT_TOKEN_KEY,
        ..Story::default()
    };
    let both = [
        public(TOKEN_KEY).clone(),
        public(NEXT_TOKEN_KEY).clone(),
        public(OTHER_REALM_KEY).clone(),
    ];
    let checker = testing::checker(story.realm.clone(), &both).unwrap();
    for story in [&story, &next] {
        let tokens = story.tokens();
        assert_eq!(tokens.check(&checker, &story.bind, at(NOW)), Ok(()));
        for (kind, token) in [
            (Kind::Access, &tokens.access),
            (Kind::Workload, &tokens.workload),
        ] {
            let (header, claims) = opened(token.as_str());
            let check = |text: &[u8]| match kind {
                Kind::Access => checker.access_token(text, at(NOW)).map(|_| ()),
                _ => checker.workload_token(text, at(NOW)).map(|_| ()),
            };
            // Each key but the one named, the program's own among them.
            for key in [
                TOKEN_KEY,
                NEXT_TOKEN_KEY,
                OTHER_REALM_KEY,
                PROGRAM_KEY,
                "root",
            ] {
                let found = check(&forged(&header, &claims, key));
                if key == story.token_key {
                    assert_eq!(found, Ok(()));
                } else {
                    assert_eq!(found, refused(kind, Reason::Signature), "{key}");
                }
            }
            // A key that names itself, and isn't the realm's.
            let own = base64url(Thumbprint::of(public(story.token_key)).octets());
            for key in [PROGRAM_KEY, "root"] {
                let name = base64url(Thumbprint::of(public(key)).octets());
                let text = forged(&header.replace(&own, &name), &claims, key);
                assert_eq!(check(&text), refused(kind, Reason::UnknownKey), "{key}");
            }
        }
    }
    // A proof by a key that isn't the WIT's: the realm's, another program's.
    let tokens = story.tokens();
    let (header, claims) = opened(tokens.proof.as_str());
    for key in [TOKEN_KEY, OTHER_PROGRAM_KEY] {
        let text = forged(&header, &claims, key);
        assert_eq!(
            proof(&story, &text, at(NOW)),
            refused(Kind::Proof, Reason::Signature)
        );
    }
    // A WIT that gives a program one of the realm's own keys.
    let jwk = |key: &str| base64url(&public(key).to_bytes());
    for key in [TOKEN_KEY, NEXT_TOKEN_KEY] {
        let text = changed(&tokens.workload, TOKEN_KEY, &jwk(PROGRAM_KEY), &jwk(key));
        assert_eq!(
            checker.workload_token(&text, at(NOW)).map(|_| ()),
            refused(Kind::Workload, Reason::KeyReuse)
        );
    }
}

/// The tokens of two programs, and of two persons, mixed.
#[test]
fn the_three_agree() {
    let story = Story::default();
    let checker = story.checker();
    let with = |change: fn(&mut Story)| {
        let mut story = Story::default();
        change(&mut story);
        story.tokens().check(&checker, &story.bind, at(NOW))
    };
    assert_eq!(with(|_| {}), Ok(()));
    assert_eq!(
        with(|s| s.access_key = OTHER_PROGRAM_KEY),
        refused(Kind::Proof, Reason::OtherKey)
    );
    assert_eq!(
        with(|s| s.access_program = other(1)),
        refused(Kind::Proof, Reason::OtherProgram)
    );
    // Another program that got hold of the person's token.
    assert_eq!(
        with(|s| s.program_key = OTHER_PROGRAM_KEY),
        refused(Kind::Proof, Reason::OtherKey)
    );
    assert_eq!(
        with(|s| s.program = other(1)),
        refused(Kind::Proof, Reason::OtherProgram)
    );

    // wth and oth, each right, wrong, missing and too much.
    let tokens = story.tokens();
    let another = Story { number: 2, ..story }.tokens();
    let story = Story::default();
    let person = checker.access_token(tokens.access.as_str().as_bytes(), at(NOW));
    let program = checker.workload_token(tokens.workload.as_str().as_bytes(), at(NOW));
    let (person, program) = (person.unwrap(), program.unwrap());
    let found = |proof: Token, access| {
        let proof = proof.as_str().as_bytes();
        checker
            .proof(
                proof,
                &program,
                access,
                &story.bind,
                &nothing_forgotten(),
                at(NOW),
            )
            .map(|_| ())
            .map_err(|refused| {
                assert_eq!(refused.kind, Kind::Proof);
                refused.reason
            })
    };
    let made = |wit: &Token, access| testing::sign(story.proof(wit, access)).unwrap();
    let (wit, access) = (&tokens.workload, &tokens.access);
    assert_eq!(found(made(wit, Some(access)), Some(&person)), Ok(()));
    assert_eq!(found(made(wit, None), None), Ok(()));
    let wrong = Err(Reason::OtherAccessToken);
    assert_eq!(found(made(wit, None), Some(&person)), wrong);
    assert_eq!(found(made(wit, Some(access)), None), wrong);
    assert_eq!(
        found(made(wit, Some(&another.access)), Some(&person)),
        wrong
    );
    assert_eq!(found(made(wit, Some(wit)), Some(&person)), wrong);
    let wrong = Err(Reason::OtherWorkloadToken);
    let other_wit = &another.workload;
    assert_eq!(found(made(other_wit, Some(access)), Some(&person)), wrong);
    assert_eq!(found(made(access, Some(access)), Some(&person)), wrong);
    // Left out, or in an oth that says more.
    let (header, claims) = opened(made(wit, Some(access)).as_str());
    let wth = claims.find(r#","wth""#).unwrap();
    for claims in [
        format!("{}}}", &claims[..wth]),
        claims.replacen(r#""}"#, r#"","id_token":"x"}"#, 1),
        claims.replace(r#""oth":{"access_token""#, r#""oth":{"id_token""#),
    ] {
        let text = forged(&header, &claims, PROGRAM_KEY);
        let found = checker.proof(
            &text,
            &program,
            Some(&person),
            &story.bind,
            &nothing_forgotten(),
            at(NOW),
        );
        assert_eq!(found.unwrap_err().reason, Reason::Form, "{claims}");
    }
}

/// Signatures by the right key over something else, with the real algorithm:
/// under another context, and over a certificate.
#[test]
fn no_other_signature_makes_a_token() {
    let story = Story::default();
    let checker = story.real_checker();
    let key = private(TOKEN_KEY);
    let unsigned = story.access();
    let signed = String::from_utf8(unsigned.message().to_vec()).unwrap();
    let random = [9; aspis_crypto::composite::RANDOMNESS_LEN];
    let check = |signature: aspis_crypto::composite::CompositeSignature| {
        let text = format!("{signed}.{}", base64url(&signature.to_bytes()));
        checker.access_token(text.as_bytes(), at(NOW)).map(|_| ())
    };
    let message = unsigned.message();
    assert_eq!(check(key.sign(message, b"", &random).unwrap()), Ok(()));
    let wrong = refused(Kind::Access, Reason::Signature);
    for context in [
        "aspis.tree.root/1",
        "aspis.succession/1",
        "aspis.token/1",
        " ",
        "\0",
    ] {
        let signature = key.sign(message, context.as_bytes(), &random).unwrap();
        assert_eq!(check(signature), wrong, "{context:?}");
        let unsigned = story.access();
        assert!(
            unsigned
                .finish(&key.sign(message, context.as_bytes(), &random).unwrap())
                .is_err()
        );
    }
    let certificate = include_bytes!("../../x509/tests/data/node.cer");
    let signature = key.sign(certificate, b"", &random).unwrap();
    assert_eq!(check(signature), wrong);
    // And the other way: what a token's signature covers never starts as a
    // certificate does.
    assert_eq!(certificate[0], 0x30);
    for (kind, _) in CHECKS {
        assert!(of(&story.tokens(), kind).as_str().starts_with("eyJhbGciOi"));
    }
}

#[test]
fn dates_hold_from_the_first_second_to_the_last() {
    let story = Story::default();
    let tokens = story.tokens();
    for uncertainty in [0, 4, 5, 6, 59, 60] {
        let leeway = uncertainty.clamp(5, 60);
        let now = |seconds| Now::new(seconds, uncertainty);
        for (kind, check) in CHECKS {
            let life = match kind {
                Kind::Access => 600,
                Kind::Workload => 3_600,
                Kind::Proof => 60,
            };
            assert_eq!(life, kind.max_life());
            let found =
                |seconds| check(&story, of(&tokens, kind).as_str().as_bytes(), now(seconds));
            assert_eq!(found(NOW), Ok(()));
            assert_eq!(found(NOW - leeway), Ok(()));
            let early = match kind {
                // The tokens beside it are looked at first.
                Kind::Proof => refused(Kind::Workload, Reason::NotYet),
                _ => refused(kind, Reason::NotYet),
            };
            assert_eq!(found(NOW - leeway - 1), early, "{kind:?} {leeway}");
            let end = NOW + life + leeway;
            assert_eq!(found(end - 1), Ok(()));
            assert_eq!(found(end), refused(kind, Reason::Expired));
            assert_eq!(found(MAX_DATE), {
                let first = if kind == Kind::Proof {
                    Kind::Workload
                } else {
                    kind
                };
                refused(first, Reason::Expired)
            });
        }
    }
}

/// Dates that no writer of ours gives.
#[test]
fn dates_are_in_order_and_lives_short() {
    let story = Story::default();
    let tokens = story.tokens();
    let dates = |kind: Kind, iat: u64, nbf: u64, exp: u64| {
        let (header, claims) = opened(of(&tokens, kind).as_str());
        let mut claims = claims;
        for (name, date) in [("iat", iat), ("nbf", nbf), ("exp", exp)] {
            let from = claims.find(&format!(r#""{name}":"#)).unwrap() + 6;
            let len = claims[from..].find(',').unwrap();
            claims.replace_range(from..from + len, &date.to_string());
        }
        // The person logged in before that.
        let claims = claims.replace(&format!(r#""auth_time":{}"#, NOW - 100), r#""auth_time":0"#);
        let text = forged(&header, &claims, TOKEN_KEY);
        match kind {
            Kind::Access => access(&story, &text, at(NOW)),
            _ => workload(&story, &text, at(NOW)),
        }
    };
    for kind in [Kind::Access, Kind::Workload] {
        let life = kind.max_life();
        let wrong = refused(kind, Reason::Dates);
        assert_eq!(dates(kind, NOW, NOW, NOW + life), Ok(()));
        assert_eq!(dates(kind, NOW - 9, NOW, NOW + life - 9), Ok(()));
        // One second too long, also if it starts late, and very much.
        assert_eq!(dates(kind, NOW, NOW, NOW + life + 1), wrong);
        assert_eq!(dates(kind, NOW - 1, NOW, NOW + life), wrong);
        assert_eq!(dates(kind, 0, 0, MAX_DATE), wrong);
        assert_eq!(dates(kind, NOW, NOW, MAX_DATE), wrong);
        // Out of order, and with no life at all.
        assert_eq!(dates(kind, NOW, NOW - 1, NOW + 10), wrong);
        assert_eq!(dates(kind, NOW, NOW, NOW), wrong);
        assert_eq!(dates(kind, NOW, NOW + 3, NOW + 2), wrong);
        assert_eq!(dates(kind, NOW, NOW, NOW - 1), wrong);
        // Past 2^32, at the end of time and at its start.
        let early = refused(kind, Reason::NotYet);
        assert_eq!(dates(kind, 1 << 32, 1 << 32, (1 << 32) + life), early);
        assert_eq!(dates(kind, MAX_DATE - 1, MAX_DATE - 1, MAX_DATE), early);
        assert_eq!(dates(kind, 0, 0, life), refused(kind, Reason::Expired));
        // Issued now, and starts later than the leeway.
        assert_eq!(dates(kind, NOW, NOW + 5, NOW + 60), Ok(()));
        assert_eq!(dates(kind, NOW, NOW + 6, NOW + 60), early);
    }
    // Logged in after the token was issued.
    let from = format!(r#""auth_time":{}"#, NOW - 100);
    for (time, expected) in [
        (NOW, Ok(())),
        (0, Ok(())),
        (NOW + 1, refused(Kind::Access, Reason::Dates)),
        (MAX_DATE, refused(Kind::Access, Reason::Dates)),
    ] {
        let to = format!(r#""auth_time":{time}"#);
        let text = changed(&tokens.access, TOKEN_KEY, &from, &to);
        assert_eq!(access(&story, &text, at(NOW)), expected, "{time}");
    }
}

/// A checker works at the end of time too: no sum of dates overflows.
#[test]
fn the_last_dates_hold() {
    let story = Story {
        issued: MAX_DATE - 600,
        lives: [600, 600, 60],
        ..Story::default()
    };
    let tokens = story.tokens();
    let checker = story.checker();
    let found = |now| tokens.check(&checker, &story.bind, Now::new(now, 60));
    assert_eq!(found(story.issued), Ok(()));
    assert_eq!(found(MAX_DATE), refused(Kind::Proof, Reason::Expired));
    assert_eq!(Now::new(MAX_DATE + 1, 0), None);
    assert_eq!(Now::new(u64::MAX, 0), None);
    let last = tokens.access.as_str().as_bytes();
    assert!(checker.access_token(last, Now::new(MAX_DATE, 60)).is_ok());
}

#[test]
fn a_proof_cannot_be_made_long_before() {
    let story = Story::default();
    let tokens = story.tokens();
    for (uncertainty, leeway) in [(0, 5), (30, 30), (60, 60)] {
        let now = Now::new(NOW, uncertainty);
        for (end, expected) in [
            (NOW + leeway + 60, Ok(())),
            (NOW + leeway + 61, refused(Kind::Proof, Reason::Dates)),
            (MAX_DATE, refused(Kind::Proof, Reason::Dates)),
            (NOW - leeway + 1, Ok(())),
            (NOW - leeway, refused(Kind::Proof, Reason::Expired)),
            (0, refused(Kind::Proof, Reason::Expired)),
        ] {
            let (from, to) = (format!(r#""exp":{}"#, NOW + 60), format!(r#""exp":{end}"#));
            let text = changed(&tokens.proof, PROGRAM_KEY, &from, &to);
            assert_eq!(proof(&story, &text, now), expected, "{end} at {leeway}");
        }
    }
}

/// The story's WIT, checked, and proofs of its program alone.
struct Alone {
    story: Story,
    tokens: Tokens,
    checker: Checker,
    program: WorkloadToken,
}

impl Alone {
    fn new() -> Self {
        let story = Story::default();
        let tokens = story.tokens();
        let checker = story.checker();
        let program = checker.workload_token(tokens.workload.as_str().as_bytes(), at(NOW));
        Self {
            program: program.unwrap(),
            story,
            tokens,
            checker,
        }
    }

    /// A proof that ends at `end`.
    fn ends(&self, end: u64) -> Vec<u8> {
        let made = self.story.proof(&self.tokens.workload, None);
        let (from, to) = (format!(r#""exp":{}"#, NOW + 60), format!(r#""exp":{end}"#));
        changed(&testing::sign(made).unwrap(), PROGRAM_KEY, &from, &to)
    }

    fn check(&self, text: &[u8], forgotten: &Forgotten, now: Option<Now>) -> Result<Proof, Reason> {
        self.checker
            .proof(text, &self.program, None, &self.story.bind, forgotten, now)
            .map_err(|refused| refused.reason)
    }
}

/// A manager that remembers a proof's name as long as it is told takes no
/// proof twice, however its clock's uncertainty changes meanwhile, **and
/// however far its date steps back after that.**
#[test]
fn a_remembered_proof_never_comes_back() {
    let alone = Alone::new();
    let (mut taken, mut back) = (0, 0);
    for end in NOW - 61..=NOW + 121 {
        let text = alone.ends(end);
        for uncertainty in [0, 30, 60] {
            let Ok(proof) = alone.check(&text, &nothing_forgotten(), Now::new(NOW, uncertainty))
            else {
                continue;
            };
            taken += 1;
            let until = proof.remember_until();
            assert!(until > NOW && until <= NOW + 180, "{end}");
            let mut forgotten = nothing_forgotten();
            // With a date that doesn't step back, the time alone would do.
            for later in [until, until + 1, until + 100] {
                for uncertainty in [0, 60] {
                    let found = alone.check(&text, &forgotten, Now::new(later, uncertainty));
                    assert_eq!(found.err(), Some(Reason::Expired));
                }
            }
            forgotten.forget(&proof);
            for step in [1, 5, 21, 40, 59, 60, 61, 70, 100, 125, 180, 600] {
                for uncertainty in [0, 5, 40, 60] {
                    let now = Now::new(until - step, uncertainty);
                    let found = alone.check(&text, &forgotten, now);
                    let reason = found.err().expect("a used proof is taken again");
                    assert!([Reason::Expired, Reason::NotYet].contains(&reason));
                    back += u32::from(alone.check(&text, &nothing_forgotten(), now).is_ok());
                }
            }
        }
    }
    assert!(taken > 300, "{taken}");
    // Most of them would have come back, or the test would be blind.
    assert!(back > 5_000, "{back}");
}

/// The date steps back by 70 seconds, as after a person's correction. Used
/// proofs stay refused, and a program's new ones are taken.
#[test]
fn a_step_back_stops_no_new_proof() {
    let alone = Alone::new();
    let used = alone.ends(NOW + 60);
    let proof = alone.check(&used, &nothing_forgotten(), at(NOW)).unwrap();
    let mut forgotten = nothing_forgotten();
    forgotten.forget(&proof);
    let now = proof.remember_until() + 1 - 70;
    let found = alone.check(&used, &forgotten, at(now));
    assert_eq!(found.err(), Some(Reason::Expired));
    assert!(alone.check(&used, &nothing_forgotten(), at(now)).is_ok());
    let new = alone.ends(now + 60);
    assert!(alone.check(&new, &forgotten, at(now)).is_ok());
    // Forgotten in any order, what ends last counts.
    let last = alone.check(&new, &forgotten, at(now)).unwrap();
    forgotten.forget(&last);
    forgotten.forget(&proof);
    let found = alone.check(&new, &forgotten, at(now));
    assert_eq!(found.err(), Some(Reason::Expired));
    assert!(
        alone
            .check(&alone.ends(now + 61), &forgotten, at(now + 1))
            .is_ok()
    );
}

/// A manager that starts anew knows of no proof that was used. It takes none
/// that was made before, by a clock that said how unsure it was.
#[test]
fn a_new_manager_takes_no_older_proof() {
    let alone = Alone::new();
    let mut blind = true;
    for uncertainty in [0u64, 5, 6, 30, 60] {
        // Now is the true time. The program made its proof at this moment, by
        // a clock that was ahead, and the manager's is behind.
        for ahead in [0, 5, 60] {
            for behind in [0, uncertainty] {
                let text = alone.ends(NOW + ahead + 60);
                let start = NOW - behind;
                let forgotten = Forgotten::at_start(Now::new(start, uncertainty).unwrap());
                for later in 0..300 {
                    let now = Now::new(start + later, uncertainty);
                    assert!(alone.check(&text, &forgotten, now).is_err());
                    blind &= alone.check(&text, &nothing_forgotten(), now).is_err();
                }
            }
        }
        // New ones are taken as soon as they must have been made later.
        let forgotten = Forgotten::at_start(Now::new(NOW, uncertainty).unwrap());
        let wait = 60 + uncertainty.max(5);
        for (later, expected) in [(wait, Some(Reason::Expired)), (wait + 1, None)] {
            let text = alone.ends(NOW + later + 60);
            let found = alone.check(&text, &forgotten, Now::new(NOW + later, uncertainty));
            assert_eq!(found.err(), expected, "{later}");
        }
    }
    assert!(!blind);
    // At the end of time nothing overflows.
    let last = Forgotten::at_start(Now::new(MAX_DATE, 60).unwrap());
    let found = alone.check(&alone.ends(NOW + 60), &last, at(NOW));
    assert_eq!(found.err(), Some(Reason::Expired));
}

#[test]
fn without_a_date_nothing_is_checked() {
    let story = Story::default();
    let tokens = story.tokens();
    let checker = story.checker();
    for uncertainty in [MAX_LEEWAY + 1, 1_000, u64::MAX] {
        assert_eq!(Now::new(NOW, uncertainty), None);
    }
    for (kind, check) in CHECKS {
        let expected = match kind {
            Kind::Proof => Kind::Workload,
            _ => kind,
        };
        let good = of(&tokens, kind).as_str().as_bytes();
        let found = check(&story, good, None).unwrap_err();
        assert_eq!(found, expected_no_date(expected));
        assert_eq!(found.problem(), Problem::Other);
    }
    // Not even looked at.
    for text in ["", "x"] {
        assert_eq!(
            checker.access_token(text.as_bytes(), None).unwrap_err(),
            expected_no_date(Kind::Access)
        );
    }
}

fn expected_no_date(kind: Kind) -> Refused {
    Refused {
        kind,
        reason: Reason::NoDate,
    }
}

/// A manager keeps checked tokens, and asks again later.
#[test]
fn a_checked_token_is_asked_again() {
    let story = Story::default();
    let tokens = story.tokens();
    let checker = story.checker();
    let person = checker.access_token(tokens.access.as_str().as_bytes(), at(NOW));
    let program = checker.workload_token(tokens.workload.as_str().as_bytes(), at(NOW));
    let (person, program) = (person.unwrap(), program.unwrap());
    let holds = |checker: &Checker, now| {
        [
            checker.access_token_holds(&person, now),
            checker.workload_token_holds(&program, now),
        ]
        .map(|found| found.map_err(|refused| refused.reason))
    };
    assert_eq!(holds(&checker, at(NOW)), [Ok(()), Ok(())]);
    assert_eq!(holds(&checker, None), [Err(Reason::NoDate); 2]);
    assert_eq!(
        holds(&checker, at(NOW + 605)),
        [Err(Reason::Expired), Ok(())]
    );
    assert_eq!(holds(&checker, at(NOW + 3_605)), [Err(Reason::Expired); 2]);
    assert_eq!(holds(&checker, at(NOW - 6)), [Err(Reason::NotYet); 2]);
    // A new proof beside a person's token that ended meanwhile.
    let late = Story {
        issued: NOW + 605,
        ..story.clone()
    };
    let proof = testing::sign(late.proof(&tokens.workload, Some(&tokens.access))).unwrap();
    let proof = proof.as_str().as_bytes();
    let found = checker.proof(
        proof,
        &program,
        Some(&person),
        &story.bind,
        &nothing_forgotten(),
        at(late.issued),
    );
    assert_eq!(
        found.map(|_| ()),
        refused(Kind::Access, Reason::Expired),
        "the person's token"
    );
    // The realm no longer has the key that signed them.
    let key = [public(NEXT_TOKEN_KEY).clone()];
    let rotated = testing::checker(story.realm.clone(), &key).unwrap();
    assert_eq!(holds(&rotated, at(NOW)), [Err(Reason::UnknownKey); 2]);
    let found = tokens.check_proof(&rotated, &program, Some(&person), &story.bind, at(NOW));
    assert_eq!(found, refused(Kind::Workload, Reason::UnknownKey));
    // Another realm, with the same key.
    let key = [public(TOKEN_KEY).clone()];
    let elsewhere = testing::checker(domain("partner.test"), &key).unwrap();
    assert_eq!(holds(&elsewhere, at(NOW)), [Err(Reason::Issuer); 2]);
}

/// 2,350 octets that are no key. The realm signed them, so this is a fault
/// of the provider, and it is still refused.
#[test]
fn a_workload_token_holds_a_key() {
    let story = Story::default();
    let tokens = story.tokens();
    let key = public(PROGRAM_KEY).to_bytes();
    let mut broken = key;
    // The first octet of the RSA half, a SEQUENCE's tag.
    broken[1_952] ^= 1;
    for (octets, expected) in [
        (broken, Reason::Key),
        ([0; 2_350], Reason::Key),
        ([0xff; 2_350], Reason::Key),
    ] {
        let (from, to) = (base64url(&key), base64url(&octets));
        let text = changed(&tokens.workload, TOKEN_KEY, &from, &to);
        assert_eq!(
            workload(&story, &text, at(NOW)),
            refused(Kind::Workload, expected)
        );
        // Nobody looks at the key of a token that the realm didn't sign.
        let text = changed(&tokens.workload, PROGRAM_KEY, &from, &to);
        assert_eq!(
            workload(&story, &text, at(NOW)),
            refused(Kind::Workload, Reason::Signature)
        );
    }
}

#[test]
fn a_checker_has_one_to_four_keys() {
    let names = [
        TOKEN_KEY,
        NEXT_TOKEN_KEY,
        OTHER_REALM_KEY,
        PROGRAM_KEY,
        "root",
    ];
    let keys = names.map(|name| public(name).clone());
    let new = |keys: &[_]| Checker::new(domain("realm.test"), keys).map(|_| ());
    assert_eq!(new(&[]), Err(KeysError::Count));
    for n in 1..=Checker::MAX_KEYS {
        assert_eq!(new(&keys[..n]), Ok(()));
    }
    assert_eq!(new(&keys), Err(KeysError::Count));
    let twice = [keys[0].clone(), keys[1].clone(), keys[0].clone()];
    assert_eq!(new(&twice), Err(KeysError::Repeated));
}

/// Every reason of every token, and what the client is told (rule 11), in
/// the numbers of `aspis.rpc`.
#[test]
fn reasons_become_token_problems() {
    for (ours, theirs) in [
        (Problem::Expired, TokenProblem::EXPIRED),
        (Problem::BadProof, TokenProblem::BAD_PROOF),
        (Problem::WrongAudience, TokenProblem::WRONG_AUDIENCE),
        (Problem::UnknownIssuer, TokenProblem::UNKNOWN_ISSUER),
        (Problem::Other, TokenProblem::OTHER),
    ] {
        assert_eq!(ours as u8, theirs.0);
    }
    let problem = |kind, reason| Refused { kind, reason }.problem();
    for (kind, _) in CHECKS {
        assert_eq!(problem(kind, Reason::Expired), Problem::Expired);
        assert_eq!(problem(kind, Reason::Audience), Problem::WrongAudience);
        assert_eq!(problem(kind, Reason::Issuer), Problem::UnknownIssuer);
        assert_eq!(problem(kind, Reason::UnknownKey), Problem::UnknownIssuer);
        assert_eq!(problem(kind, Reason::NoDate), Problem::Other);
        for reason in [
            Reason::TooLong,
            Reason::Form,
            Reason::Algorithm,
            Reason::Type,
            Reason::Subject,
            Reason::Dates,
            Reason::NotYet,
            Reason::KeyReuse,
            Reason::Signature,
            Reason::Key,
            Reason::OtherKey,
            Reason::OtherProgram,
            Reason::OtherWorkloadToken,
            Reason::OtherAccessToken,
        ] {
            let expected = match kind {
                Kind::Proof => Problem::BadProof,
                _ => Problem::Other,
            };
            assert_eq!(problem(kind, reason), expected, "{kind:?} {reason:?}");
        }
    }
}

/// Neither a token nor a refusal of one prints anything that it said.
#[test]
fn nothing_of_a_token_is_printed() {
    let story = Story::default();
    let tokens = story.tokens();
    let checker = story.checker();
    let person = checker.access_token(tokens.access.as_str().as_bytes(), at(NOW));
    let program = checker.workload_token(tokens.workload.as_str().as_bytes(), at(NOW));
    let (person, program) = (person.unwrap(), program.unwrap());
    let text = tokens.proof.as_str().as_bytes();
    let proof = checker.proof(
        text,
        &program,
        Some(&person),
        &story.bind,
        &nothing_forgotten(),
        at(NOW),
    );
    let proof = proof.unwrap();
    for (found, expected) in [
        (format!("{:?}", tokens.access), "Token(..)"),
        (format!("{:#?}", story.access()), "Unsigned(..)"),
        (format!("{person:#?}"), "AccessToken(..)"),
        (format!("{program:?}"), "WorkloadToken(..)"),
        (format!("{proof:?}"), "Proof(..)"),
        (format!("{:?}", person.scopes()), "Scopes(..)"),
        (format!("{:?}", person.id()), "TokenId(..)"),
        (format!("{:?}", person.hash()), "TokenHash(..)"),
        (format!("{:?}", person.key()), "Thumbprint(..)"),
        (format!("{:?}", person.login()), "Login(..)"),
        (format!("{:?}", story.bind), "Bind(..)"),
        (format!("{checker:?}"), "Checker(realm.test, 1 keys)"),
        (
            checker
                .access_token(b"secret", at(NOW))
                .unwrap_err()
                .to_string(),
            "access token: not in the one form",
        ),
    ] {
        assert_eq!(found, expected);
    }
}
