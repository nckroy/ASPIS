// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is said of a panic, and what of one in an entry that holds secrets.

use aspis_boot::last_words::LastWords;

fn said(text: Option<&str>, secret: bool) -> String {
    LastWords { text, secret }.to_string()
}

const REST: &str = ", and it holds secrets, so its message isn't said";

#[test]
fn an_entry_without_secrets_has_its_whole_text_said() {
    let text = "crates/x/src/lib.rs:12: left: 1, right: 2";
    assert_eq!(said(Some(text), false), text);
    assert_eq!(said(None, false), "its message can't be read");
}

#[test]
fn of_an_entry_with_secrets_only_the_place_is_said() {
    for (text, place) in [
        (
            "programs/entropy-service/src/main.rs:7: no key: [1, 2]",
            "programs/entropy-service/src/main.rs:7",
        ),
        (
            "/rustc/0a1b/library/core/src/option.rs:2175: secret",
            "/rustc/0a1b/library/core/src/option.rs:2175",
        ),
        // Only the first colons count.
        ("a.rs:1: b.rs:2: secret", "a.rs:1"),
        ("a.rs:1234567: secret: 3", "a.rs:1234567"),
    ] {
        assert_eq!(said(Some(text), true), format!("{place}{REST}"));
    }
}

#[test]
fn a_text_that_only_looks_like_a_place_is_not_said() {
    let long = format!("{}.rs:1: x", "a".repeat(98));
    let at_the_limit = format!("{}.rs:1: x", "a".repeat(97));
    for text in [
        "",
        "secret",
        "secret:12: x",
        "secret.rs",
        "secret.rs:",
        "secret.rs:12",
        "secret.rs:12:x",
        "secret.rs:: x",
        "secret.rs:12345678: x",
        "secret.rs:-1: x",
        "secret.rs:1 2: x",
        "secret.rs:0x1f: x",
        "secret.rs:secret: x",
        "a secret.rs:12: x",
        "secret\n.rs:12: x",
        "s\u{e9}cret.rs:12: x",
        "secret=1.rs:12: x",
        &long,
    ] {
        assert_eq!(
            said(Some(text), true),
            format!("its place can't be read{REST}"),
            "{text}"
        );
    }
    assert!(said(Some(&at_the_limit), true).starts_with(&"a".repeat(97)));
    assert_eq!(said(None, true), format!("its place can't be read{REST}"));
}

/// Whatever the text is, no octet of what comes after the place is said.
#[test]
fn the_message_never_shows() {
    let secret = "9f86d081884c7d65";
    for before in ["", "a.rs:1: ", "a.rs:1:", "a.rs: ", "a:1: ", "a.rs:1: \n"] {
        let text = format!("{before}{secret}");
        assert!(!said(Some(&text), true).contains(secret), "{text}");
    }
}
