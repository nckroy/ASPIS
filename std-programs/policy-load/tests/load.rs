// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The count of words and signs, and each limit of `load`, at its edge and
//! one past it. What Cedar needs at the limits is worst.rs's to measure.

use aspis_policy_load::{
    ALL_TEXT, ALL_WORDS, DEPTH, Full, Kind, NoContext, POLICIES, Policies, REASON, Refused, TEXT,
    VALUES, WORDS, context, count, values,
};
use serde_json::json;

/// The least policy: 9 words and signs.
const ALL: &str = "permit(principal, action, resource);";

#[test]
fn what_counts_as_a_word() {
    for (text, want) in [
        ("", 0),
        (" \t\r\n\x0c", 0),
        // Cedar skips it, and it isn't ASCII white space for Rust.
        ("\x0b", 1),
        ("a", 1),
        ("abc_9", 1),
        ("_", 1),
        ("a1", 1),
        ("1", 1),
        ("123", 1),
        // Cedar reads these as a number and a name.
        ("1a", 2),
        ("1_", 2),
        ("12ab34", 2),
        ("a b", 2),
        ("a.b", 3),
        ("a::b", 4),
        ("&&", 2),
        ("[1,1]", 5),
        // What is in a string or a comment counts.
        ("\"a b\"", 4),
        ("// a b", 4),
        // An escape is a sign and a word.
        (r#""\n\u{1}""#, 9),
        // Every octet over 127.
        ("é", 2),
        ("\"日本\"", 8),
        ("aéb", 4),
        (r#"aspis::Action::"aspis.catalog/1/watch","#, 16),
        (ALL, 9),
    ] {
        assert_eq!(count(text.as_bytes()), want, "{text:?}");
    }
    // Any octets, not text alone.
    assert_eq!(count(&[0xff; 7]), 7);
    assert_eq!(count(&[0; 7]), 7);
}

/// Splitting a text at white space never makes the count smaller, so the
/// count is at least that of the words that any order of reading finds.
#[test]
fn the_longest_texts_are_counted_at_once() {
    for (octet, want) in [(b'(', TEXT), (b'a', 1), (b' ', 0), (b'1', 1)] {
        assert_eq!(count(&vec![octet; TEXT]), want);
    }
    assert_eq!(count(&b"1a ".repeat(TEXT / 3)), TEXT / 3 * 2);
}

/// A policy of exactly `words`, by a comment behind it.
fn of_words(words: usize) -> String {
    let base = format!("{ALL} // ");
    let more = words - count(base.as_bytes());
    base + &"a ".repeat(more)
}

/// A policy of exactly `octets`, with few words.
fn of_octets(octets: usize) -> String {
    let base = format!("{ALL} // ");
    let more = octets - base.len();
    base + &"a".repeat(more)
}

#[test]
fn a_text_at_a_limit_and_one_past_it() {
    let mut p = Policies::new();
    assert_eq!(count(of_words(WORDS).as_bytes()), WORDS);
    assert_eq!(p.load(Kind::Policy, "words", &of_words(WORDS)), Ok(()));
    let over = p.load(Kind::Policy, "more", &of_words(WORDS + 1));
    assert_eq!(over, Err(Refused::TooManyWords(WORDS + 1)));
    assert_eq!(p.load(Kind::Policy, "octets", &of_octets(TEXT)), Ok(()));
    let over = p.load(Kind::Policy, "more", &of_octets(TEXT + 1));
    assert_eq!(over, Err(Refused::TooLong(TEXT + 1)));
    // A refused text leaves no trace.
    let (n, words, octets) = p.sizes();
    let octets_1 = of_words(WORDS).len();
    let words_2 = count(of_octets(TEXT).as_bytes());
    assert_eq!((n, words, octets), (2, WORDS + words_2, octets_1 + TEXT));
}

/// A chain of `n` operands.
fn chain(n: usize) -> String {
    let or = vec!["true"; n].join(" || ");
    format!("permit(principal, action, resource) when {{ {or} }};")
}

#[test]
fn an_expression_at_the_depth_and_past_it() {
    let mut p = Policies::new();
    let brackets = |n: usize| {
        let (open, close) = ("(".repeat(n), ")".repeat(n));
        format!("permit(principal, action, resource) when {{ {open}true{close} }};")
    };
    assert_eq!(p.load(Kind::Policy, "few", &chain(DEPTH / 2)), Ok(()));
    for (id, text) in [("or", chain(2 * DEPTH)), ("in", brackets(3 * DEPTH))] {
        match p.load(Kind::Policy, id, &text) {
            Err(Refused::Unreadable(why)) => assert!(why.contains("limit of 64"), "{why}"),
            other => panic!("{id}: {other:?}"),
        }
    }
    // Where exactly the edge is, is Cedar's to say. It is near 64.
    let deepest = (1..=2 * DEPTH)
        .take_while(|&n| Policies::new().load(Kind::Policy, "p", &chain(n)).is_ok())
        .count();
    assert!((DEPTH - 4..=DEPTH + 1).contains(&deepest), "{deepest}");
}

#[test]
fn the_limits_for_all_together() {
    let mut p = Policies::new();
    for n in 0..POLICIES {
        assert_eq!(p.load(Kind::Policy, &n.to_string(), ALL), Ok(()));
    }
    let more = p.load(Kind::Template, "more", ALL);
    assert_eq!(more, Err(Refused::Full(Full::Policies)));

    let mut p = Policies::new();
    for n in 0..ALL_WORDS / WORDS {
        let id = n.to_string();
        assert_eq!(p.load(Kind::Policy, &id, &of_words(WORDS)), Ok(()));
    }
    let more = p.load(Kind::Policy, "more", ALL);
    assert_eq!(more, Err(Refused::Full(Full::Words)));

    let mut p = Policies::new();
    let whole = ALL_TEXT / TEXT;
    for n in 0..whole {
        let id = n.to_string();
        assert_eq!(p.load(Kind::Policy, &id, &of_octets(TEXT)), Ok(()));
    }
    let left = ALL_TEXT - whole * TEXT;
    let more = p.load(Kind::Policy, "more", &of_octets(left + 1));
    assert_eq!(more, Err(Refused::Full(Full::Octets)));
    assert_eq!(p.load(Kind::Policy, "last", &of_octets(left)), Ok(()));
    assert_eq!(p.sizes().2, ALL_TEXT);
}

#[test]
fn a_name_is_free_again_once_its_policy_is_out() {
    let mut p = Policies::new();
    let template = "permit(principal == ?principal, action, resource);";
    assert_eq!(p.load(Kind::Policy, "a", ALL), Ok(()));
    assert_eq!(p.load(Kind::Template, "t", template), Ok(()));
    for id in ["a", "t"] {
        let again = p.load(Kind::Policy, id, ALL);
        assert_eq!(again, Err(Refused::NameTaken));
    }
    assert_eq!(
        p.sizes(),
        (
            2,
            9 + count(template.as_bytes()),
            ALL.len() + template.len()
        )
    );
    assert!(p.remove("a") && p.remove("t"));
    assert!(!p.remove("a") && !p.remove("never"));
    assert_eq!(p.sizes(), (0, 0, 0));
    assert!(p.set().is_empty());
    assert_eq!(p.load(Kind::Policy, "a", ALL), Ok(()));
}

#[test]
fn what_cedar_cant_read_is_said_in_short() {
    let mut p = Policies::new();
    let template = "permit(principal == ?principal, action, resource);";
    for (kind, text) in [
        (Kind::Policy, ""),
        (Kind::Policy, "permit"),
        (Kind::Policy, "permit(principal, action, resource)"),
        (Kind::Policy, template),
        (Kind::Template, ALL),
        // Two policies in one text.
        (Kind::Policy, &format!("{ALL}{ALL}")),
        (Kind::Policy, &format!("permit({}", "[,".repeat(900))),
        // A long name, in a message with letters of two octets.
        (
            Kind::Policy,
            &format!(
                "permit(principal, action, resource) when {{ \"{}\".é }};",
                "é".repeat(500)
            ),
        ),
    ] {
        match p.load(kind, "p", text) {
            Err(Refused::Unreadable(why)) => {
                assert!(!why.is_empty() && why.len() <= REASON, "{why:?}");
            }
            other => panic!("{text:.40}: {other:?}"),
        }
    }
    assert_eq!(p.sizes(), (0, 0, 0));
}

#[test]
fn the_values_of_a_request() {
    assert_eq!(values(&json!(1)), 1);
    assert_eq!(values(&json!([])), 1);
    assert_eq!(values(&json!({ "a": [1, "b", { "c": null }], "d": {} })), 7);
    // The object, the list and what is in it.
    let list = |n: usize| json!({ "a": vec![1; n - 2] });
    assert_eq!(values(&list(VALUES)), VALUES);
    assert!(context(list(VALUES)).is_ok());
    let more = context(list(VALUES + 1)).unwrap_err();
    assert_eq!(more, NoContext::TooManyValues(VALUES + 1));
    assert!(matches!(context(json!([1])), Err(NoContext::Unusable(_))));
}
