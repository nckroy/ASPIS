// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The count of words and signs, and each limit of `load`, at its edge and
//! one past it. What Cedar needs at the limits is worst.rs's to measure.

use aspis_policy_load::{
    ALL_LISTED, ALL_PARTS, ALL_PATTERNS, ALL_TEXT, ALL_WORDS, DEPTH, Full, Kind, LEVELS, LISTED,
    NoContext, PARTS, PATTERNS, POLICIES, Policies, REASON, REQUEST, Refused, STRING, Shape, Size,
    TEXT, VALUES, WORDS, context, count, shape, worst,
};
use cedar_policy::{Authorizer, Context, Decision, Entities, Request};
use serde_json::{Value, json};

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
    let want = Size {
        policies: 2,
        words: WORDS + count(of_octets(TEXT).as_bytes()),
        octets: of_words(WORDS).len() + TEXT,
        parts: 0,
        patterns: 0,
        listed: 0,
    };
    assert_eq!(p.sizes(), want);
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
            Err(Refused::Unreadable(why)) => assert!(why.contains("limit of 32"), "{why}"),
            other => panic!("{id}: {other:?}"),
        }
    }
    // Where exactly the edge is, is Cedar's to say. It is near 32.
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
    assert_eq!(p.sizes().octets, ALL_TEXT);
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
        Size {
            policies: 2,
            words: 9 + count(template.as_bytes()),
            octets: ALL.len() + template.len(),
            parts: 0,
            patterns: 0,
            listed: 0,
        }
    );
    assert!(p.remove("a") && p.remove("t"));
    assert!(!p.remove("a") && !p.remove("never"));
    assert_eq!(p.sizes(), Size::default());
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
    assert_eq!(p.sizes(), Size::default());
}

/// A policy whose condition is `text`.
fn when(text: &str) -> String {
    format!("permit(principal, action, resource) when {{ {text} }};")
}

/// `like` with a pattern of `n` characters and stars.
fn like(n: usize) -> String {
    format!("\"a\" like \"*{}\"", "a".repeat(n - 1))
}

/// Each time, the text has few words, so the count of them lets it through.
#[test]
fn the_length_of_patterns_and_strings() {
    let mut p = Policies::new();
    assert_eq!(p.load(Kind::Policy, "p", &when(&like(PATTERNS))), Ok(()));
    assert_eq!(p.sizes().patterns, PATTERNS);
    let long = Err(Refused::LongPatterns(PATTERNS + 1));
    let half = like(PATTERNS / 2);
    let template = "permit(principal == ?principal, action, resource) when";
    for (kind, text) in [
        (Kind::Policy, when(&like(PATTERNS + 1))),
        // All of its patterns together, wherever they are.
        (
            Kind::Policy,
            when(&format!("[{half}, {half}, {}]", like(1))),
        ),
        (
            Kind::Policy,
            when(&format!("if {half} then {half} else {{ a: {} }}", like(1))),
        ),
        (
            Kind::Policy,
            ALL.replace(
                ';',
                &format!(
                    " when {{ {half} }} unless {{ {half} }} when {{ {} }};",
                    like(1)
                ),
            ),
        ),
        (
            Kind::Template,
            format!("{template} {{ {} }};", like(PATTERNS + 1)),
        ),
        // A comment between the two words, and other ways to write a letter
        // and a star, each of which is one character.
        (
            Kind::Policy,
            when(&format!(
                "\"a\" like // \"b\"\n\"{}{}{}\"",
                "\\u{61}".repeat(200),
                r"\*".repeat(200),
                "a".repeat(PATTERNS + 1 - 400)
            )),
        ),
    ] {
        assert_eq!(p.load(kind, "more", &text), long, "{text:.120}");
    }

    let string = |n: usize| when(&format!("[\"{}\"]", "a".repeat(n)));
    assert_eq!(p.load(Kind::Policy, "s", &string(STRING)), Ok(()));
    let more = p.load(Kind::Policy, "more", &string(STRING + 1));
    assert_eq!(more, Err(Refused::LongString(STRING + 1)));
    assert_eq!(p.sizes().policies, 2);

    let mut p = Policies::new();
    for n in 0..ALL_PATTERNS / PATTERNS {
        let answer = p.load(Kind::Policy, &n.to_string(), &when(&like(PATTERNS)));
        assert_eq!(answer, Ok(()));
    }
    let more = p.load(Kind::Policy, "more", &when(&like(1)));
    assert_eq!(more, Err(Refused::Full(Full::Patterns)));
    // One with fewer can take the place of one of them.
    assert_eq!(p.replace(Kind::Policy, "0", &when(&like(1))), Ok(()));
    assert_eq!(p.sizes().patterns, ALL_PATTERNS - PATTERNS + 1);
}

/// The parts of an expression are those that Cedar evaluates, each as often as
/// it does.
#[test]
fn how_many_parts_an_expression_may_have() {
    let of = |text: &str| {
        let mut p = Policies::new();
        p.load(Kind::Policy, "p", &when(text))
            .map(|()| p.sizes().parts)
    };
    let list = worst::of_parts;
    let twice = "(if true then principal else principal) is A in context.a";
    for (text, want) in [
        ("true".into(), Ok(1)),
        ("context.a".into(), Ok(2)),
        ("context.a == {b: [1, \"c\"]}".into(), Ok(7)),
        // "Not" and the opposite.
        ("1 != 2".into(), Ok(4)),
        ("1 > 2".into(), Ok(4)),
        ("principal is A".into(), Ok(2)),
        // `principal is A && principal in resource`.
        ("principal is A in resource".into(), Ok(6)),
        (twice.into(), Ok(2 * 4 + 5)),
        (worst::twice("true", 1), Ok(2 * 4 + 4)),
        (worst::twice("true", 6), Ok(694)),
        // 1,398, of which nobody counts more than the limit and one.
        (worst::twice("true", 7), Err(Refused::ManyParts)),
        (list(PARTS), Ok(PARTS)),
        (list(PARTS + 1), Err(Refused::ManyParts)),
    ] {
        assert_eq!(of(&text), want, "{text:.80}");
    }
    let template = "permit(principal == ?principal, action, resource) when";
    let text = format!("{template} {{ {} }};", list(PARTS + 1));
    let answer = Policies::new().load(Kind::Template, "t", &text);
    assert_eq!(answer, Err(Refused::ManyParts));

    let mut p = Policies::new();
    for n in 0..ALL_PARTS / PARTS {
        let answer = p.load(Kind::Policy, &n.to_string(), &when(&list(PARTS)));
        assert_eq!(answer, Ok(()));
    }
    let more = p.load(Kind::Policy, "more", &when("true"));
    assert_eq!(more, Err(Refused::Full(Full::Parts)));
    assert_eq!(p.replace(Kind::Policy, "0", &when("true")), Ok(()));
    assert_eq!(p.sizes().parts, ALL_PARTS - PARTS + 1);
}

#[test]
fn how_often_a_list_may_name_a_variable() {
    let of = |text: &str| {
        let mut p = Policies::new();
        p.load(Kind::Policy, "p", &when(text))
            .map(|()| p.sizes().listed)
    };
    let list = |n: usize, member: &str| format!("[{}]", vec![member; n].join(","));
    let long = |n: usize| Err(Refused::ManyListed(n));
    for (text, want) in [
        // Not in a list, however often.
        (list(100, "1") + " == context.a", Ok(0)),
        (
            "{a: context, b: principal} == {a: resource, b: action}".into(),
            Ok(0),
        ),
        ("[\"context\", \"a\"].contains(context.a)".into(), Ok(0)),
        // Each variable, anywhere in a member.
        ("[principal, action, resource, context.a.b]".into(), Ok(4)),
        (
            "[{a: context, b: {c: context}}, if context.a then 1 else -context.b]".into(),
            Ok(4),
        ),
        ("[1].contains(1) && [context] == [resource]".into(), Ok(2)),
        // Once for each list around it.
        ("[[[context], resource]]".into(), Ok(5)),
        (list(LISTED, "context"), Ok(LISTED)),
        (list(LISTED + 1, "context"), long(LISTED + 1)),
        (list(LISTED / 2, "[context]"), Ok(LISTED)),
        (list(LISTED / 2 + 1, "[context]"), long(LISTED + 2)),
        (
            format!(
                "{}, {}",
                "[[context.a", "context] == [context, {a: context}]]"
            ),
            Ok(8),
        ),
    ] {
        assert_eq!(of(&text), want, "{text:.80}");
    }
    let template = "permit(principal == ?principal, action, resource) when";
    let text = format!("{template} {{ {} }};", list(LISTED + 1, "context"));
    assert_eq!(
        Policies::new().load(Kind::Template, "t", &text),
        long(LISTED + 1).map(|_: usize| ())
    );

    let mut p = Policies::new();
    let most = when(&list(LISTED, "context"));
    for n in 0..ALL_LISTED / LISTED {
        assert_eq!(p.load(Kind::Policy, &n.to_string(), &most), Ok(()));
    }
    let more = p.load(Kind::Policy, "more", &when("[resource]"));
    assert_eq!(more, Err(Refused::Full(Full::Listed)));
    assert_eq!(p.replace(Kind::Policy, "0", &when("[resource]")), Ok(()));
    assert_eq!(p.sizes().listed, ALL_LISTED - LISTED + 1);
}

/// The two policies that ship today, with a name of a group for the place
/// that the ceremony fills.
#[test]
fn what_ships_is_within_every_limit() {
    let administrators = include_str!("../../../crates/ceremony/policies/administrators-ask.cedar");
    let mut p = Policies::new();
    for (id, text) in [
        (
            "ask",
            administrators.replace("{{administrators}}", &"0".repeat(36)),
        ),
        (
            "ceiling",
            include_str!("../../../crates/ceremony/policies/token-ceiling.cedar").into(),
        ),
    ] {
        assert_eq!(p.load(Kind::Policy, id, &text), Ok(()), "{id}");
        let deepest = (1..=DEPTH).find(|&depth| {
            #[expect(clippy::disallowed_methods, reason = "a text of the repository's")]
            cedar_policy::Policy::parse_with_depth_limit(None, &text, depth).is_ok()
        });
        assert!(deepest.is_some_and(|n| n <= DEPTH / 2), "{id}: {deepest:?}");
    }
    let sizes = p.sizes();
    assert_eq!((sizes.policies, sizes.patterns, sizes.listed), (2, 0, 0));
    // Together they take well under half of what one policy may.
    assert!(
        sizes.words < WORDS / 2 && sizes.octets < TEXT / 2 && sizes.parts < PARTS / 2,
        "{sizes:?}"
    );
}

fn allows(p: &Policies) -> bool {
    #[expect(clippy::disallowed_methods, reason = "a constant")]
    let who = || r#"A::"a""#.parse().unwrap();
    let request = Request::new(who(), who(), who(), Context::empty(), None).unwrap();
    let answer = Authorizer::new().is_authorized(&request, p.set(), &Entities::empty());
    answer.decision() == Decision::Allow
}

/// A `forbid` whose next version is refused, for each reason there is, still
/// forbids.
#[test]
fn a_refused_new_version_leaves_the_old_one() {
    let forbid = "forbid(principal, action, resource);";
    let mut p = Policies::new();
    assert_eq!(p.load(Kind::Policy, "all", ALL), Ok(()));
    assert!(allows(&p));
    assert_eq!(p.load(Kind::Policy, "no", forbid), Ok(()));
    let sizes = p.sizes();
    for (kind, text) in [
        (
            Kind::Policy,
            "forbid(principal, action, resource) when { [ };",
        ),
        (Kind::Policy, &of_octets(TEXT + 1)),
        (Kind::Policy, &of_words(WORDS + 1)),
        (Kind::Policy, &chain(2 * DEPTH)),
        (Kind::Policy, &when(&worst::twice("true", 7))),
        (Kind::Policy, &when(&like(PATTERNS + 1))),
        (
            Kind::Policy,
            &when(&format!("[{}1]", "context,".repeat(LISTED + 1))),
        ),
        (
            Kind::Policy,
            &when(&format!("\"{}\"", "a".repeat(STRING + 1))),
        ),
        (Kind::Template, forbid),
    ] {
        assert!(p.replace(kind, "no", text).is_err(), "{text:.60}");
        assert!(!allows(&p), "{text:.60}");
        assert_eq!(p.sizes(), sizes);
    }
    let never = p.replace(Kind::Policy, "never", forbid);
    assert_eq!(never, Err(Refused::NotThere));
    assert_eq!(p.sizes(), sizes);

    // A good one takes its place, of the other kind too, and back.
    let scoped = r#"forbid(principal == A::"b", action, resource);"#;
    let template = "forbid(principal == ?principal, action, resource);";
    for (kind, text) in [(Kind::Policy, scoped), (Kind::Template, template)] {
        assert_eq!(p.replace(kind, "no", text), Ok(()));
        assert!(allows(&p));
        assert_eq!(p.sizes().octets, ALL.len() + text.len());
        assert_eq!(p.sizes().policies, 2);
    }
    assert_eq!(p.replace(Kind::Policy, "no", forbid), Ok(()));
    assert!(!allows(&p));
    assert_eq!(p.sizes(), sizes);
    assert!(p.remove("no") && allows(&p));
}

/// What is there already counts for the new version only as far as it stays.
#[test]
fn a_new_version_when_all_is_full() {
    let mut p = Policies::new();
    for n in 0..ALL_WORDS / WORDS {
        let id = n.to_string();
        assert_eq!(p.load(Kind::Policy, &id, &of_words(WORDS)), Ok(()));
    }
    let full = p.sizes();
    assert_eq!(p.replace(Kind::Policy, "0", &of_words(WORDS)), Ok(()));
    assert_eq!(p.sizes(), full);
    assert_eq!(p.replace(Kind::Policy, "0", &of_words(WORDS - 9)), Ok(()));
    assert_eq!(p.load(Kind::Policy, "more", ALL), Ok(()));
    let more = p.replace(Kind::Policy, "0", &of_words(WORDS - 8));
    assert_eq!(more, Err(Refused::Full(Full::Words)));
    assert_eq!(p.sizes().words, ALL_WORDS);
}

/// The values, levels and longest string of a tree, the slow way.
fn of_tree(json: &Value) -> (usize, usize, usize) {
    let written = |s: &str| json!(s).to_string().len() - 2;
    let inside: Vec<_> = match json {
        Value::Array(list) => list.iter().map(of_tree).collect(),
        Value::Object(members) => members
            .iter()
            .map(|(name, v)| {
                let (values, levels, longest) = of_tree(v);
                (values, levels, longest.max(written(name)))
            })
            .collect(),
        Value::String(s) => return (1, 0, written(s)),
        _ => return (1, 0, 0),
    };
    let levels = inside.iter().map(|i| i.1).max().unwrap_or(0) + 1;
    let longest = inside.iter().map(|i| i.2).max().unwrap_or(0);
    (
        1 + inside.iter().map(|i| i.0).sum::<usize>(),
        levels,
        longest,
    )
}

/// Any value, from a generator of its own that always gives the same.
fn any(seed: &mut u64, deep: usize) -> Value {
    let mut below = |n: u64| {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (*seed >> 33) % n
    };
    let strings = [
        "", "a", "a,b", "[{", "}]", "\"", "\\", "\\\"", "é\n", "\u{1}",
    ];
    let some = |n: u64| strings[usize::try_from(n).unwrap()];
    match below(if deep == 0 { 4 } else { 6 }) {
        0 => json!(below(1000)),
        1 => json!(null),
        2 | 3 => json!(some(below(10))),
        4 => {
            let n = below(4);
            (0..n).map(|_| any(seed, deep - 1)).collect()
        }
        _ => {
            let names: Vec<_> = (0..below(4)).map(|_| some(below(10))).collect();
            let members = names
                .into_iter()
                .map(|n| (n.to_string(), any(seed, deep - 1)));
            Value::Object(members.collect())
        }
    }
}

/// The shape of a text is that of the tree which a parser makes of it.
#[test]
fn the_shape_of_a_text() {
    let mut seed = 1;
    let mut most = Shape::default();
    for _ in 0..5_000 {
        let json = any(&mut seed, 6);
        let want = of_tree(&json);
        for text in [json.to_string(), format!("\n{json:#} ")] {
            let of = shape(&text);
            assert_eq!((of.values, of.levels, of.longest), want, "{text}");
            most.values = most.values.max(of.values);
            most.levels = most.levels.max(of.levels);
        }
    }
    assert!(most.values > 30 && most.levels == 6, "{most:?}");
    // Not JSON, and it ends.
    for text in ["", "\"", "\"\\", "[", "]]]", "{\"a", "\\\"[", ",,,"] {
        let of = shape(text);
        assert!(of.values <= 4 && of.levels <= 1, "{text}: {of:?}");
    }
}

#[test]
fn the_limits_of_a_request() {
    // The object, the list and what is in it.
    let list = |n: usize| json!({ "a": vec![1; n - 2] }).to_string();
    assert!(context(&list(VALUES)).is_ok());
    let more = context(&list(VALUES + 1)).unwrap_err();
    assert_eq!(more, NoContext::TooManyValues(VALUES + 1));

    let deep = |n: usize| format!("{{\"a\":{}{}}}", "[".repeat(n - 1), "]".repeat(n - 1));
    assert!(context(&deep(LEVELS)).is_ok());
    let more = context(&deep(LEVELS + 1)).unwrap_err();
    assert_eq!(more, NoContext::TooDeep(LEVELS + 1));

    let string = |n: usize| json!({ "a": "a".repeat(n) }).to_string();
    let name = |n: usize| json!({ "a".repeat(n): 1 }).to_string();
    for text in [string, name] {
        assert!(context(&text(STRING)).is_ok());
        let more = context(&text(STRING + 1)).unwrap_err();
        assert_eq!(more, NoContext::LongString(STRING + 1));
    }

    let octets = |n: usize| format!("{{}}{}", " ".repeat(n - 2));
    assert!(context(&octets(REQUEST)).is_ok());
    let more = context(&octets(REQUEST + 1)).unwrap_err();
    assert_eq!(more, NoContext::TooLong(REQUEST + 1));

    for text in ["", "[1]", "{", "{}{}", "{\"a\":nul}", "{\"a\":null}"] {
        match context(text) {
            Err(NoContext::Unusable(why)) => assert!(!why.is_empty() && why.len() <= REASON),
            other => panic!("{text}: {other:?}"),
        }
    }
}
