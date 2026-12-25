// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a hostile token costs (ADR 0099, rule 9): work that is linear in its
//! length, nothing at all if it is too long, and at most one signature
//! check. All of it is counted, so a slow host changes nothing. The heap is
//! counted in `crates/rt/tests/token_heap.rs`, since an allocator takes
//! `unsafe` code.

mod common;

use aspis_token::{
    Kind, Reason,
    testing::{self, nothing_forgotten},
};
use common::*;

/// Most steps for each octet of a token, in one check. The most measured is
/// between 4 and 5: a text is split, decoded, read, signed over and hashed,
/// and a WIT's key is written once more for its thumbprint.
const STEPS_PER_OCTET: u64 = 5;
/// Steps that don't depend on the length: a refused literal, a short text.
const STEPS_ANYWAY: u64 = 200;

/// The story's token of this kind, with `more` octets put into its claims
/// where `after` ends.
fn stuffed(kind: Kind, after: &str, piece: &str, len: usize) -> Vec<u8> {
    let story = Story::default();
    let tokens = story.tokens();
    let (token, key) = match kind {
        Kind::Access => (&tokens.access, TOKEN_KEY),
        Kind::Workload => (&tokens.workload, TOKEN_KEY),
        Kind::Proof => (&tokens.proof, PROGRAM_KEY),
    };
    let (header, mut claims) = opened(token.as_str());
    let at = claims.find(after).unwrap() + after.len();
    let room = (len - token.as_str().len()) * 3 / 4;
    claims.insert_str(at, &piece.repeat(room / piece.len()));
    forged(&header, &claims, key)
}

/// Texts of at most `len` octets that are to cost as much as they can.
fn hostile(kind: Kind, len: usize) -> Vec<(String, Vec<u8>)> {
    let story = Story::default();
    let mut all: Vec<(String, Vec<u8>)> = ["A", ".", "=", "\0", "e30.", "AA.", "\u{e9}"]
        .iter()
        .map(|piece| {
            let text = piece.repeat(len / piece.len());
            (format!("{piece:?} repeated"), text.into_bytes())
        })
        .collect();
    let signature = "A".repeat(4_924);
    let room = len - signature.len() - 2;
    all.push((
        "a long header".into(),
        format!("{}.e30.{signature}", "A".repeat((room - 3) / 4 * 4)).into(),
    ));
    let after: &[&str] = match kind {
        Kind::Access => &["{", r#""acr":""#, r#""aud":""#, r#""exp":"#, r#""scope":""#],
        Kind::Workload => &["{", r#""pub":""#, r#""iss":""#, r#""iat":"#, r#""sub":""#],
        Kind::Proof => &["{", r#""aud":""#, r#""exp":"#, r#""jti":""#, r#""wth":""#],
    };
    for after in after {
        for piece in ["a", "1", "\"", " ", "a.b/1/c ", "a.", "{\"a\":", "\\u0061"] {
            let text = stuffed(kind, after, piece, len);
            assert!(text.len() <= len);
            all.push((format!("{piece:?} after {after}"), text));
        }
    }
    let tokens = story.tokens();
    for token in [tokens.access, tokens.workload, tokens.proof] {
        let text = token.into_string();
        // The same with a signature that is wrong, and with none.
        let wrong = format!("{}{signature}", &text[..=text.rfind('.').unwrap()]);
        all.extend([
            ("another's".into(), text.into()),
            ("forged".into(), wrong.into()),
        ]);
    }
    all
}

/// One test, because the counts are the whole process's.
#[test]
fn a_hostile_token_has_its_price() {
    let story = Story::default();
    let tokens = story.tokens();
    // Four keys, so that a check that tried each would show.
    let keys = [NEXT_TOKEN_KEY, OTHER_REALM_KEY, "root", TOKEN_KEY];
    let keys = keys.map(|name| public(name).clone());
    let checker = testing::checker(story.realm.clone(), &keys).unwrap();
    let person = checker.access_token(tokens.access.as_str().as_bytes(), at(NOW));
    let program = checker.workload_token(tokens.workload.as_str().as_bytes(), at(NOW));
    let (person, program) = (person.unwrap(), program.unwrap());
    let check = |kind, text: &[u8]| {
        let before = (testing::steps(), testing::signature_checks());
        let found = match kind {
            Kind::Access => checker.access_token(text, at(NOW)).map(|_| ()),
            Kind::Workload => checker.workload_token(text, at(NOW)).map(|_| ()),
            Kind::Proof => checker
                .proof(
                    text,
                    &program,
                    Some(&person),
                    &story.bind,
                    &nothing_forgotten(),
                    at(NOW),
                )
                .map(|_| ()),
        };
        let steps = testing::steps() - before.0;
        (found, steps, testing::signature_checks() - before.1)
    };

    let mut most = 0;
    for kind in [Kind::Access, Kind::Workload, Kind::Proof] {
        let mut texts = hostile(kind, kind.max_len());
        texts.push(("nothing".into(), Vec::new()));
        let mut signatures = 0;
        for (name, text) in &texts {
            let (found, steps, checks) = check(kind, text);
            let bound = STEPS_PER_OCTET * text.len() as u64 + STEPS_ANYWAY;
            assert!(steps <= bound, "{kind:?}, {name}: {steps} over {bound}");
            most = most.max(steps / (text.len() as u64).max(100));
            // A signature is looked at once, and only when all else is right.
            assert!(checks <= 1, "{kind:?}, {name}: {checks} signatures");
            let right_but_for_it = match found {
                Ok(()) => true,
                Err(refused) => matches!(refused.reason, Reason::Signature | Reason::Key),
            };
            assert_eq!(checks == 1, right_but_for_it, "{kind:?}, {name}: {found:?}");
            signatures += checks;
        }
        // The good one and the forged one, or the test would be blind.
        assert_eq!(signatures, 2, "{kind:?}");

        // Too long: not a step, whatever it is.
        for len in [kind.max_len() + 1, 1 << 20] {
            for piece in ["A", ".", "e30."] {
                let text = piece.repeat(len.div_ceil(piece.len()));
                let (found, steps, checks) = check(kind, text.as_bytes());
                assert_eq!(found.unwrap_err().reason, Reason::TooLong);
                assert_eq!((steps, checks), (0, 0), "{kind:?}");
            }
        }
    }
    eprintln!("most steps an octet: {most}");

    // Asking again about a checked token costs neither.
    let before = (testing::steps(), testing::signature_checks());
    checker.access_token_holds(&person, at(NOW)).unwrap();
    checker.workload_token_holds(&program, at(NOW)).unwrap();
    assert_eq!(before, (testing::steps(), testing::signature_checks()));
}
