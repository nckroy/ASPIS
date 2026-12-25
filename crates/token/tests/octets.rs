// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A changed octet anywhere in a token is refused, with the real algorithm:
//! in the header, the claims and the signature of each of the three.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use aspis_token::testing::{self, nothing_forgotten};
use common::{NOW, Story, at, private, sign_with};

/// Each octet of `text` in turn is changed to another character of its
/// alphabet, and to an octet outside it. `check` says whether the changed
/// text passes. Two threads share the work, about 15,000 signature checks.
fn no_change_passes(name: &str, text: &str, check: impl Fn(&[u8]) -> bool + Sync) {
    assert!(check(text.as_bytes()), "{name}");
    let next = AtomicUsize::new(0);
    let work = || {
        let mut changed = text.as_bytes().to_vec();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(&octet) = text.as_bytes().get(i) else {
                return;
            };
            let other = match octet {
                b'.' => b'A',
                b'A' => b'Q',
                _ => b'A',
            };
            for to in [other, octet ^ 0x80] {
                changed[i] = to;
                assert!(!check(&changed), "{name}: {i} is {to:#x}");
            }
            changed[i] = octet;
        }
    };
    std::thread::scope(|threads| {
        threads.spawn(work);
        work();
    });
    for len in [0, 1, text.len() / 2, text.len() - 1] {
        assert!(!check(&text.as_bytes()[..len]), "{name}: {len} octets");
    }
    for more in ["A", "=", ".", " ", "\n", "\0"] {
        assert!(!check(format!("{text}{more}").as_bytes()), "{name}{more:?}");
        assert!(!check(format!("{more}{text}").as_bytes()), "{more:?}{name}");
    }
}

#[test]
fn a_changed_octet_anywhere_is_refused() {
    let story = Story::default();
    let tokens = story.signed_tokens();
    let checker = story.real_checker();
    let now = at(NOW);
    no_change_passes("access token", tokens.access.as_str(), |text| {
        checker.access_token(text, now).is_ok()
    });
    no_change_passes("WIT", tokens.workload.as_str(), |text| {
        checker.workload_token(text, now).is_ok()
    });
    let access = tokens.access.as_str().as_bytes();
    let access = checker.access_token(access, now).unwrap();
    let workload = tokens.workload.as_str().as_bytes();
    let workload = checker.workload_token(workload, now).unwrap();
    no_change_passes("proof", tokens.proof.as_str(), |text| {
        checker
            .proof(
                text,
                &workload,
                Some(&access),
                &story.bind,
                &nothing_forgotten(),
                now,
            )
            .is_ok()
    });
    assert!(testing::signature_checks() > 10_000);
}

/// A token with the same claims and another signature holds by itself. The
/// proof was made for the first text, and takes no other beside it.
#[test]
fn a_proof_holds_beside_the_exact_texts_alone() {
    let story = Story::default();
    let checker = story.real_checker();
    let tokens = story.signed_tokens();
    let key = private(story.token_key);
    tokens.check(&checker, &story.bind, at(NOW)).unwrap();
    let mut other = tokens.clone();
    other.access = sign_with(story.access(), &key, 7);
    let refused = other.check(&checker, &story.bind, at(NOW)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "workload proof token: made for another access token"
    );
    let mut other = tokens;
    other.workload = sign_with(story.workload(), &key, 8);
    let refused = other.check(&checker, &story.bind, at(NOW)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "workload proof token: made for another workload identity token"
    );
}
