// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the reader takes and refuses: each rule of `src/read.rs`, each
//! [`Refused`], and the agreement with `grammars/authzen.vectors`.

mod common;

use std::num::NonZeroU64;

use aspis_authzen::{
    Asked, Decision, Denial, MAX_DEPENDS, MAX_EVALUATIONS, MAX_PAGE_TOKEN, MAX_POLICIES,
    MAX_RESULTS, MAX_TEXT, Permit, Principal, Refused, Semantic, TreeKey, actions, decision,
    decisions, subjects,
};
use common::{
    ANN, DENY, NODE, answer, batch, id, id_text, key, key_text, keys, matches, padded, permit,
    vectors,
};

const ANY: Asked = Asked { min_epoch: None };

const SEMANTICS: [Semantic; 3] = [
    Semantic::ExecuteAll,
    Semantic::DenyOnFirstDeny,
    Semantic::PermitOnFirstPermit,
];

fn epoch(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

#[track_caller]
fn permitted(text: &str) -> Permit<'_> {
    match decision(text, &ANY) {
        Ok(Decision::Permit(p)) => p,
        other => panic!("{text}: {other:?}"),
    }
}

#[track_caller]
fn denied(text: &str) -> Denial<'_> {
    match decision(text, &ANY) {
        Ok(Decision::Deny(d)) => d,
        other => panic!("{text}: {other:?}"),
    }
}

#[track_caller]
fn refused(text: &str, why: Refused) {
    match decision(text, &ANY) {
        Err(r) => assert_eq!(r, why, "{text}"),
        other => panic!("{text}: {other:?}"),
    }
}

/// A permit's `aspis` members, with one of them replaced or left out.
fn permit_with(name: &str, value: Option<&str>) -> String {
    let policy = format!("[{}]", key_text(3, 1));
    let body: Vec<String> = [
        ("policies", policy.as_str()),
        ("depends", "[]"),
        ("epoch", "\"7\""),
    ]
    .iter()
    .filter_map(|&(n, v)| {
        let v = if n == name { value? } else { v };
        Some(format!("\"{n}\":{v}"))
    })
    .collect();
    answer(true, &body.join(","))
}

#[test]
fn a_permit_says_what_it_rests_on() {
    let text = permit();
    let p = permitted(&text);
    assert_eq!(p.policies.len(), 1);
    assert_eq!(p.policies.collect::<Vec<_>>(), [key(3, 0xab)]);
    assert_eq!(p.depends.collect::<Vec<_>>(), [key(1, 0xcd)]);
    assert_eq!(p.epoch, epoch(4127));

    for name in ["policies", "depends", "epoch"] {
        permitted(&permit_with("none", None));
        refused(&permit_with(name, None), Refused::Shape);
        for bad in ["null", "{}", "7", "true", "\"\"", "[7]", "[\"7\"]", "[[]]"] {
            refused(&permit_with(name, Some(bad)), Refused::Shape);
        }
    }
    // A permit of no policy, without a context, or with an empty one.
    refused(&permit_with("policies", Some("[]")), Refused::Shape);
    refused(r#"{"decision":true}"#, Refused::Shape);
    refused(r#"{"decision":true,"context":{}}"#, Refused::Shape);
    refused(r#"{"decision":true,"context":null}"#, Refused::Shape);
    refused(
        r#"{"decision":true,"context":{"aspis":[]}}"#,
        Refused::Shape,
    );
}

#[test]
fn a_permit_with_something_unknown_is_refused() {
    let good = permit();
    let inside = good.replace("\"epoch\"", "\"obligation\":{},\"epoch\"");
    refused(&inside, Refused::Unknown);
    let beside = good.replace("{\"aspis\"", "{\"obligations\":[],\"aspis\"");
    refused(&beside, Refused::Unknown);
    // A name that only looks like a known one.
    for name in ["Epoch", "epoch ", "epochs", "epoc", "", "\\u0435poch"] {
        let text = good.replace("\"epoch\"", &format!("\"{name}\":1,\"epoch\""));
        refused(&text, Refused::Unknown);
    }
    // A denial's hints on a permit.
    for hint in [
        r#""reason":"tree_too_stale""#,
        r#""step_up":{"max_age":"1"}"#,
    ] {
        let text = good.replace("\"epoch\"", &format!("{hint},\"epoch\""));
        refused(&text, Refused::Shape);
    }
    // Outside the context it is ignored (AuthZEN, section 10.1.1).
    permitted(&good.replace("{\"decision\"", "{\"obligations\":[1e999,{}],\"decision\""));
}

#[test]
fn a_permit_is_no_older_than_the_request_accepts() {
    let text = permit();
    for (min, good) in [
        (1, true),
        (4126, true),
        (4127, true),
        (4128, false),
        (u64::MAX, false),
    ] {
        let asked = Asked {
            min_epoch: NonZeroU64::new(min),
        };
        let r = decision(&text, &asked);
        assert_eq!(r.is_ok(), good, "{min}");
        assert!(good || matches!(r, Err(Refused::Epoch)));
        // A denial is one from any tree.
        let old = answer(false, r#""epoch":"1""#);
        assert!(matches!(decision(&old, &asked), Ok(Decision::Deny(_))));
    }
    for (text, value) in [("1", 1), ("18446744073709551615", u64::MAX)] {
        let p = permit_with("epoch", Some(&format!("\"{text}\"")));
        assert_eq!(permitted(&p).epoch, epoch(value));
    }
    for bad in [
        "0",
        "00",
        "01",
        "+1",
        "-1",
        "1 ",
        " 1",
        "1.0",
        "1e3",
        "18446744073709551616",
        "٣",
    ] {
        refused(
            &permit_with("epoch", Some(&format!("\"{bad}\""))),
            Refused::Shape,
        );
    }
}

/// A manager reads an answer with the newest tree it has applied, whatever
/// it asked with: a tree that came while the request was on its way may have
/// revoked what the permit rests on (ADR 0085, rule 8).
#[test]
fn a_permit_older_than_the_applied_tree_makes_no_session() {
    let text = permit();
    let two = batch(&[&text, &text]);
    for (min, applied, want) in [
        (None, 4126, Some(4126)),
        (None, 4127, Some(4127)),
        (None, 4128, Some(4128)),
        (Some(4127), 4128, Some(4128)),
        // It never takes back what the request asked.
        (Some(4128), 1, Some(4128)),
        (Some(4127), 1, Some(4127)),
    ] {
        let asked = Asked {
            min_epoch: min.and_then(NonZeroU64::new),
        }
        .at_least(epoch(applied));
        assert_eq!(asked.min_epoch.map(NonZeroU64::get), want);
        let good = want <= Some(4127);
        let r = decision(&text, &asked);
        assert_eq!(r.is_ok(), good, "{min:?} {applied}");
        assert!(good || matches!(r, Err(Refused::Epoch)));
        let r = decisions(&two, &asked, 2, Semantic::DenyOnFirstDeny);
        assert_eq!(r.is_ok(), good, "{min:?} {applied}");
    }
}

#[test]
fn a_permit_may_say_when_it_expires() {
    let with = |v: &str| {
        permit().replace(
            "\"epoch\":\"4127\"",
            &format!("\"epoch\":\"4127\",\"expires\":{v}"),
        )
    };
    assert_eq!(permitted(&permit()).expires, None);
    for (text, value) in [
        ("\"0\"", 0),
        ("\"1800000000\"", 1_800_000_000),
        ("\"18446744073709551615\"", u64::MAX),
    ] {
        assert_eq!(permitted(&with(text)).expires, Some(value));
    }
    // One that can't be read is no permit without an end.
    for bad in [
        "null",
        "1800000000",
        "\"\"",
        "\"01\"",
        "\"-1\"",
        "\"1e9\"",
        "\"18446744073709551616\"",
        "[]",
    ] {
        refused(&with(bad), Refused::Shape);
        refused(
            &answer(false, &format!("\"expires\":{bad}")),
            Refused::Shape,
        );
    }
    denied(&answer(false, r#""expires":"1""#));
}

#[test]
fn a_denial_needs_nothing_more() {
    let d = denied(DENY);
    assert!(d.epoch.is_none() && d.step_up.is_none() && !d.stale);
    for text in [
        r#"{"decision":false,"context":{}}"#,
        r#"{"decision":false,"context":{"aspis":{}}}"#,
        r#"{"decision":false,"context":{"reason":7,"aspis":{"new":[1]}}}"#,
        r#"{"decision":false,"context":{"aspis":{"policies":[],"depends":[]}}}"#,
        r#"{"decision":false,"context":{"aspis":{"reason":"other"}}}"#,
    ] {
        assert!(!denied(text).stale, "{text}");
    }
    let text = answer(false, r#""epoch":"3","reason":"tree_too_stale""#);
    let d = denied(&text);
    assert!(d.stale);
    assert_eq!(d.epoch, Some(epoch(3)));

    let text = answer(
        false,
        r#""step_up":{"acr_values":"urn:a \u0075rn:b","max_age":"300","new":0}"#,
    );
    let s = denied(&text).step_up.unwrap();
    assert!(s.acr_values.unwrap().is("urn:a urn:b"));
    assert_eq!(s.max_age, Some(300));
    let text = answer(false, r#""step_up":{"max_age":"0"}"#);
    let s = denied(&text).step_up.unwrap();
    assert!(s.acr_values.is_none());
    assert_eq!(s.max_age, Some(0));

    // A member it knows, with the wrong shape, is refused even here.
    for bad in [
        r#""epoch":3"#,
        r#""epoch":"0""#,
        r#""policies":{}"#,
        r#""depends":["ab"]"#,
        r#""reason":null"#,
        r#""reason":"a\u0000""#,
        r#""step_up":{}"#,
        r#""step_up":"mfa""#,
        r#""step_up":{"max_age":300}"#,
        r#""step_up":{"max_age":"-1"}"#,
        r#""step_up":{"acr_values":[]}"#,
        r#""step_up":{"acr_values":"\u0000"}"#,
    ] {
        refused(&answer(false, bad), Refused::Shape);
    }
    for bad in [
        r#"{"decision":false,"context":[]}"#,
        r#"{"decision":false,"context":{"aspis":7}}"#,
    ] {
        refused(bad, Refused::Shape);
    }
}

#[test]
fn a_decision_is_a_boolean() {
    for bad in [
        "{}",
        "[]",
        "true",
        "null",
        "\"decision\"",
        r#"{"decision":1}"#,
        r#"{"decision":"true"}"#,
        r#"{"decision":null}"#,
        r#"{"decision":[true]}"#,
        r#"{"decision":{"decision":true}}"#,
        r#"{"Decision":false}"#,
        r#"[{"decision":false}]"#,
        r#"{"x":{"decision":false}}"#,
    ] {
        refused(bad, Refused::Shape);
    }
}

#[test]
fn a_name_given_twice_is_refused() {
    let good = permit();
    for twice in [
        r#"{"decision":false,"decision":true}"#.to_string(),
        r#"{"decision":false,"\u0064ecision":true}"#.to_string(),
        good.replace("\"epoch\"", "\"epoch\":\"9\",\"epoch\""),
        good.replace("\"epoch\"", "\"\\u0065poch\":\"9\",\"epoch\""),
        good.replace("{\"aspis\"", "{\"\\u0061spis\":{},\"aspis\""),
        r#"{"decision":false,"x":[{"a":1,"a":2}]}"#.to_string(),
    ] {
        refused(&twice, Refused::Json);
    }
}

/// Members in any order, with whitespace, and with every name and string
/// escaped, are the same answer.
#[test]
fn order_space_and_escapes_change_nothing() {
    let (a, b) = (key_text(3, 0xab), key_text(1, 0xcd));
    let reversed = format!(
        r#"{{"context":{{"aspis":{{"epoch":"4127","depends":[{b}],"policies":[{a}]}}}},"decision":true}}"#
    );
    let spaced = format!(
        "\r\n{{ \"decision\" :\ttrue , \"context\" : {{ \"aspis\" : {{ \"policies\" : [ {a} ] ,\n\"depends\" : [ {b} ] , \"epoch\" : \"4127\" }} }} }} "
    );
    // Every octet between quotes, as an escape.
    let mut escaped = String::new();
    let mut inside = false;
    for c in permit().chars() {
        match c {
            '"' => {
                inside = !inside;
                escaped.push(c);
            }
            c if inside => escaped.push_str(&format!("\\u{:04X}", c as u32)),
            c => escaped.push(c),
        }
    }
    for text in [reversed, spaced, escaped] {
        let p = permitted(&text);
        assert_eq!(p.policies.collect::<Vec<_>>(), [key(3, 0xab)], "{text}");
        assert_eq!(p.depends.collect::<Vec<_>>(), [key(1, 0xcd)]);
        assert_eq!(p.epoch, epoch(4127));
    }
}

/// What stands in a string inside a value that is passed over is text: a
/// bracket or a whole answer there moves nothing.
#[test]
fn brackets_in_a_string_that_is_passed_over_are_text() {
    let hidden = permit().replace('"', "\\\"");
    for text in [
        "}",
        "]",
        "{",
        "[",
        "}}",
        "]]",
        "},",
        "\\\\",
        "\\\"",
        "\\\"}",
        "\\\\\\\"]",
        "\\u0022}",
        &hidden,
    ] {
        for value in [
            format!(r#"{{"a":"{text}"}}"#),
            format!(r#"["{text}"]"#),
            format!(r#"[{{"a":["{text}",1]}},"{text}"]"#),
            format!(r#"{{"b{text}":{{}}}}"#),
        ] {
            // Before the decision, after it, and in a denial's context.
            denied(&format!(r#"{{"x":{value},"decision":false}}"#));
            denied(&format!(r#"{{"decision":false,"x":{value}}}"#));
            let d = answer(false, &format!(r#""x":{value},"epoch":"7""#));
            assert_eq!(denied(&d).epoch, Some(epoch(7)), "{d}");
            let p = permit().replacen('{', &format!(r#"{{"x":{value},"#), 1);
            assert_eq!(permitted(&p).epoch, permitted(&permit()).epoch, "{p}");
        }
    }
}

#[test]
fn a_path_is_66_lowercase_digits() {
    let with = |k: &str| permit_with("depends", Some(&format!("[\"{k}\"]")));
    let good = "0f".to_string() + &"9a".repeat(32);
    let text = with(&good);
    let mut want = [0x9a; TreeKey::LEN];
    want[0] = TreeKey::MAX_TREE;
    assert_eq!(permitted(&text).depends.next(), Some(TreeKey(want)));
    let bad = [
        good[1..].to_string(),
        good.clone() + "0",
        good.to_uppercase(),
        good.replace("0f", "10"),
        good.replace("0f", "ff"),
        good.replacen('9', "g", 1),
        good.replacen('9', " ", 1),
        good.replacen("9a", "é", 1),
        String::new(),
    ];
    for k in bad {
        refused(&with(&k), Refused::Shape);
    }
}

#[test]
fn every_limit_at_it_and_over_it() {
    let policies = |n| permit_with("policies", Some(&format!("[{}]", keys(n))));
    let depends = |n| permit_with("depends", Some(&format!("[{}]", keys(n))));
    assert_eq!(
        permitted(&policies(MAX_POLICIES)).policies.count(),
        MAX_POLICIES
    );
    refused(&policies(MAX_POLICIES + 1), Refused::Limit);
    assert_eq!(
        permitted(&depends(MAX_DEPENDS)).depends.count(),
        MAX_DEPENDS
    );
    refused(&depends(MAX_DEPENDS + 1), Refused::Limit);
    // And in a denial.
    refused(
        &answer(false, &format!("\"policies\":[{}]", keys(MAX_POLICIES + 1))),
        Refused::Limit,
    );

    permitted(&padded(&permit(), MAX_TEXT));
    refused(&padded(&permit(), MAX_TEXT + 1), Refused::Size);
    refused(&"x".repeat(MAX_TEXT + 1), Refused::Size);

    // The I-JSON check's own: 64 members, and 32 levels.
    let members = |n: usize| {
        let m: Vec<String> = (1..n).map(|i| format!("\"k{i}\":0")).collect();
        format!("{{\"decision\":false,{}}}", m.join(","))
    };
    denied(&members(64));
    refused(&members(65), Refused::Json);
    let deep = |n: usize| {
        format!(
            "{{\"decision\":false,\"x\":{}{}}}",
            "[".repeat(n),
            "]".repeat(n)
        )
    };
    denied(&deep(31));
    refused(&deep(32), Refused::Json);
}

/// With several things wrong, the first in `Refused`'s order is given,
/// whatever the order of the members.
#[test]
fn the_first_problem_is_given_in_any_order() {
    let (over, few) = (keys(MAX_POLICIES + 1), key_text(3, 1));
    let asked = Asked {
        min_epoch: NonZeroU64::new(9),
    };
    let cases = [
        (
            vec![
                format!("\"policies\":[{over}]"),
                "\"depends\":7".into(),
                "\"new\":1".into(),
            ],
            Refused::Shape,
        ),
        (
            vec![format!("\"policies\":[{over}]"), "\"epoch\":\"1\"".into()],
            Refused::Shape,
        ),
        (
            vec![
                format!("\"policies\":[{over}]"),
                "\"depends\":[]".into(),
                "\"new\":1".into(),
                "\"epoch\":\"1\"".into(),
            ],
            Refused::Limit,
        ),
        (
            vec![
                format!("\"policies\":[{few}]"),
                "\"depends\":[]".into(),
                "\"new\":1".into(),
                "\"epoch\":\"1\"".into(),
            ],
            Refused::Unknown,
        ),
        (
            vec![
                format!("\"policies\":[{few}]"),
                "\"depends\":[]".into(),
                "\"epoch\":\"1\"".into(),
            ],
            Refused::Epoch,
        ),
    ];
    for (mut members, want) in cases {
        for _ in 0..members.len() {
            members.rotate_left(1);
            for _ in 0..2 {
                members.reverse();
                let text = answer(true, &members.join(","));
                assert_eq!(decision(&text, &asked).unwrap_err(), want, "{want:?}");
            }
        }
    }
}

/// Every cut of a good answer is refused, and so is anything after it.
#[test]
fn no_part_of_an_answer_is_taken() {
    let two = batch(&[&permit(), DENY]);
    let page = format!(
        r#"{{"page":{{"next_token":"é"}},"results":[{{"type":"aspis.principal","id":"{}"}}]}}"#,
        id_text(ANN)
    );
    let named = r#"{"results":[{"name":"aspis.file/1/read"}]}"#.to_string();
    decisions(&two, &ANY, 2, Semantic::ExecuteAll)
        .unwrap()
        .for_each(drop);
    subjects(&page).unwrap();
    actions(&named).unwrap();
    for text in [permit(), DENY.into(), two, page, named] {
        let cuts = (0..text.len())
            .filter_map(|n| text.get(..n))
            .map(str::to_string);
        let longer = [",", "}", "{}", "x", "\u{feff}", "\0"].map(|s| format!("{text}{s}"));
        for bad in cuts.chain(longer) {
            assert_eq!(decision(&bad, &ANY).unwrap_err(), Refused::Json, "{bad}");
            for s in SEMANTICS {
                assert_eq!(decisions(&bad, &ANY, 2, s).unwrap_err(), Refused::Json);
            }
            assert_eq!(subjects(&bad).unwrap_err(), Refused::Json);
            assert_eq!(actions(&bad).unwrap_err(), Refused::Json);
        }
    }
}

/// Every batch of up to five answers, asked with up to five questions, under
/// each semantic, against the rule as a person would say it.
#[test]
fn a_batch_has_the_right_number_of_answers() {
    let good = permit();
    for n in 0..=5usize {
        for bits in 0..1u32 << n {
            let permits: Vec<bool> = (0..n).map(|i| bits >> i & 1 == 1).collect();
            let of: Vec<&str> = permits
                .iter()
                .map(|&p| if p { good.as_str() } else { DENY })
                .collect();
            let text = batch(&of);
            for questions in 0..=5usize {
                for semantic in SEMANTICS {
                    let stop = match semantic {
                        Semantic::ExecuteAll => None,
                        Semantic::DenyOnFirstDeny => permits.iter().position(|p| !p),
                        Semantic::PermitOnFirstPermit => permits.iter().position(|p| *p),
                    };
                    // The batch ends at the first answer that stops it, and
                    // otherwise after the last question.
                    let right =
                        questions > 0 && n <= questions && n == stop.map_or(questions, |at| at + 1);
                    match decisions(&text, &ANY, questions, semantic) {
                        Ok(d) => {
                            assert!(right, "{permits:?} for {questions}, {semantic:?}");
                            assert_eq!(d.len(), n);
                            let got: Vec<bool> =
                                d.map(|d| matches!(d, Decision::Permit(_))).collect();
                            assert_eq!(got, permits);
                        }
                        Err(r) => {
                            assert!(!right, "{permits:?} for {questions}, {semantic:?}");
                            assert_eq!(r, Refused::Count);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_batch_is_read_whole_first() {
    let good = permit();
    // One bad answer, anywhere, and there is no batch.
    let unknown = good.replace("\"epoch\"", "\"new\":1,\"epoch\"");
    for (bad, why) in [
        ("{}", Refused::Shape),
        ("7", Refused::Shape),
        (r#"{"decision":true}"#, Refused::Shape),
        (unknown.as_str(), Refused::Unknown),
    ] {
        for at in 0..3 {
            let mut of = [good.as_str(); 3];
            of[at] = bad;
            for s in [Semantic::ExecuteAll, Semantic::DenyOnFirstDeny] {
                assert_eq!(
                    decisions(&batch(&of), &ANY, 3, s).unwrap_err(),
                    why,
                    "{bad} at {at}"
                );
            }
        }
    }
    let old = Asked {
        min_epoch: NonZeroU64::new(4128),
    };
    let two = batch(&[DENY, &good]);
    assert_eq!(
        decisions(&two, &old, 2, Semantic::ExecuteAll).unwrap_err(),
        Refused::Epoch
    );
    // A `decision` beside the answers is ignored, and never one of its own.
    let beside = two.replace("{\"evaluations\"", "{\"decision\":true,\"evaluations\"");
    let d = decisions(&beside, &ANY, 2, Semantic::ExecuteAll).unwrap();
    assert_eq!(d.filter(|d| matches!(d, Decision::Permit(_))).count(), 1);
    refused(&beside, Refused::Shape);
    // A single answer isn't a batch, and a batch isn't a single answer.
    assert_eq!(
        decisions(&good, &ANY, 1, Semantic::ExecuteAll).unwrap_err(),
        Refused::Shape
    );
    refused(&two, Refused::Shape);
    for bad in [r#"{"evaluations":{}}"#, r#"{"evaluations":null}"#, "[]"] {
        assert_eq!(
            decisions(bad, &ANY, 1, Semantic::ExecuteAll).unwrap_err(),
            Refused::Shape
        );
    }
    let many = vec![DENY; MAX_EVALUATIONS + 1];
    decisions(
        &batch(&many[1..]),
        &ANY,
        MAX_EVALUATIONS,
        Semantic::ExecuteAll,
    )
    .unwrap()
    .for_each(drop);
    assert_eq!(
        decisions(
            &batch(&many),
            &ANY,
            MAX_EVALUATIONS + 1,
            Semantic::ExecuteAll
        )
        .unwrap_err(),
        Refused::Count
    );
}

#[test]
fn a_page_of_principals() {
    let one = |n: u8| {
        format!(
            r#"{{"id":"{}","type":"aspis.principal","properties":{{}}}}"#,
            id_text(n)
        )
    };
    let text = format!(
        r#"{{"results":[{},{}],"context":{{"new":1}},"page":{{"count":2,"next_token":"a\"b"}}}}"#,
        one(ANN),
        one(NODE)
    );
    let p = subjects(&text).unwrap();
    assert_eq!(p.results.len(), 2);
    assert_eq!(
        p.results.collect::<Vec<_>>(),
        [Principal(id(ANN)), Principal(id(NODE))]
    );
    let next = p.next.unwrap();
    let mut buf = [0; 8];
    assert_eq!(next.copy_to(&mut buf), Some("a\"b"));
    assert_eq!(next.copy_to(&mut [0; 2]), None);
    assert_eq!((next.to_string().as_str(), next.octets()), ("a\"b", 3));

    for (text, results) in [
        (r#"{"results":[]}"#.to_string(), 0),
        (r#"{"results":[],"page":{"next_token":""}}"#.to_string(), 0),
        (format!(r#"{{"results":[{}]}}"#, one(ANN)), 1),
    ] {
        let p = subjects(&text).unwrap();
        assert!(p.next.is_none());
        assert_eq!(p.results.count(), results);
    }
    let i = id_text(ANN);
    for bad in [
        "{}".to_string(),
        r#"{"results":{}}"#.into(),
        r#"{"results":[7]}"#.into(),
        r#"{"results":[{}]}"#.into(),
        r#"{"results":[{"type":"aspis.principal"}]}"#.into(),
        format!(r#"{{"results":[{{"id":"{i}"}}]}}"#),
        format!(r#"{{"results":[{{"type":"aspis.group","id":"{i}"}}]}}"#),
        format!(
            r#"{{"results":[{{"type":"aspis.principal","id":"{}"}}]}}"#,
            i.to_uppercase()
        ),
        format!(r#"{{"results":[{{"type":"aspis.principal","id":"{i}0"}}]}}"#),
        // A page object with no token might not be the last page.
        r#"{"results":[],"page":{}}"#.into(),
        r#"{"results":[],"page":{"next_token":null}}"#.into(),
        r#"{"results":[],"page":{"next_token":"\u0000"}}"#.into(),
        r#"{"results":[],"page":[]}"#.into(),
    ] {
        assert_eq!(subjects(&bad).unwrap_err(), Refused::Shape, "{bad}");
    }
}

#[test]
fn a_page_of_actions() {
    let text = r#"{"results":[{"name":"aspis.file/1/read"},{"name":"aspis\u002efile/2/write"}]}"#;
    let p = actions(text).unwrap();
    let names: Vec<String> = p.results.map(|t| t.to_string()).collect();
    assert_eq!(names, ["aspis.file/1/read", "aspis.file/2/write"]);
    for bad in [
        "read",
        "aspis.file/1/@read",
        "aspis.file/1/*",
        "",
        &"a".repeat(400),
    ] {
        let text = format!(r#"{{"results":[{{"name":"{bad}"}}]}}"#);
        assert_eq!(actions(&text).unwrap_err(), Refused::Shape, "{bad}");
    }
    let many = |n: usize| {
        format!(
            r#"{{"results":[{}]}}"#,
            vec![r#"{"name":"a.b/1/c"}"#; n].join(",")
        )
    };
    assert_eq!(
        actions(&many(MAX_RESULTS)).unwrap().results.count(),
        MAX_RESULTS
    );
    assert_eq!(actions(&many(MAX_RESULTS + 1)).unwrap_err(), Refused::Limit);
    // The token's length is counted unescaped.
    let token = |n: usize| {
        format!(
            r#"{{"results":[],"page":{{"next_token":"{}"}}}}"#,
            "\\u0061".repeat(n)
        )
    };
    assert!(actions(&token(MAX_PAGE_TOKEN)).unwrap().next.is_some());
    assert_eq!(
        actions(&token(MAX_PAGE_TOKEN + 1)).unwrap_err(),
        Refused::Limit
    );
}

/// The reader takes every answer that the grammar does, and refuses every
/// answer that the vectors say isn't one.
#[test]
fn the_vectors_agree() {
    let mut checked = 0;
    for (line, rule, text, good) in vectors() {
        assert_eq!(matches(&rule, &text), good, "line {line}");
        let taken = match rule.as_str() {
            "authzen-decision" => decision(&text, &ANY).is_ok(),
            "authzen-decisions" => {
                let n = text.matches("\"decision\"").count();
                decisions(&text, &ANY, n, Semantic::ExecuteAll).is_ok()
            }
            "authzen-subjects" => subjects(&text).is_ok(),
            "authzen-actions" => actions(&text).is_ok(),
            _ => continue,
        };
        assert_eq!(taken, good, "line {line}: {text}");
        checked += 1;
    }
    assert!(checked >= 20, "only {checked} answers");
    // The longest answer a PDP may write.
    let text = permit_with("depends", Some(&format!("[{}]", keys(MAX_DEPENDS))));
    assert!(matches("authzen-decision", &text));
    assert!(matches("authzen-decision", &permit()));
}

/// Good answers with octets changed, taken out and put in: nothing panics,
/// and whatever is still taken as a permit has all that a permit needs.
#[test]
fn no_mutant_panics() {
    let id = id_text(ANN);
    let base = [
        permit(),
        batch(&[&permit(), DENY, &permit()]),
        answer(
            false,
            r#""epoch":"3","step_up":{"acr_values":"a b","max_age":"300"},"reason":"tree_too_stale""#,
        ),
        format!(
            r#"{{"page":{{"next_token":"x"}},"results":[{{"type":"aspis.principal","id":"{id}"}}]}}"#
        ),
        r#"{"results":[{"name":"aspis.file/1/read"}]}"#.to_string(),
    ];
    const PIECES: [&str; 18] = [
        "{",
        "}",
        "[",
        "]",
        "\"",
        "\\",
        ",",
        ":",
        " ",
        "0",
        "f",
        "true",
        "false",
        "null",
        "\\u0061",
        "\"decision\":true,",
        "é",
        "\u{0}",
    ];
    let mut seed = 0x31u64;
    let mut below = |n: usize| {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = (seed ^ (seed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    };
    let mut taken = 0;
    for round in 0..40_000 {
        let mut text = base[round % base.len()].clone();
        for _ in 0..=below(3) {
            let mut at = below(text.len());
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            if below(2) == 0 {
                text.remove(at);
            }
            if below(2) == 0 {
                text.insert_str(at, PIECES[below(PIECES.len())]);
            }
        }
        if let Ok(Decision::Permit(p)) = decision(&text, &ANY) {
            assert!(p.policies.len() > 0 && p.policies.count() > 0, "{text}");
            taken += 1;
        }
        for s in SEMANTICS {
            if let Ok(d) = decisions(&text, &ANY, 3, s) {
                assert_eq!(d.len(), d.count(), "{text}");
            }
        }
        if let Ok(p) = subjects(&text) {
            assert_eq!(p.results.len(), p.results.count());
        }
        if let Ok(p) = actions(&text) {
            assert_eq!(p.results.len(), p.results.count());
        }
    }
    assert!(taken > 0);
}
