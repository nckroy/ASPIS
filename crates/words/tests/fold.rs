// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Long sentences, broken between words.

mod common;

use aspis_words::{
    ending::{Failure, Reason, Why, Work},
    fold::{folded, sentence},
    help::ERRORS,
    screen::{Kind, Line, Span, width},
    shell::SHELL,
    taste::PROSE,
};
use common::node::text;
use idl_rt::error::Outcome;

fn lines(of: &str) -> Vec<String> {
    let lines = sentence(of, Kind::Plain).unwrap();
    lines.iter().map(text).collect()
}

fn named(text: &str) -> Span {
    Span {
        text: text.into(),
        kind: Kind::Path,
        names: Some(text.into()),
    }
}

/// Whatever goes on stands below the text that it belongs to, and never begins as a
/// message or a typed line does.
#[test]
fn what_goes_on_stands_below() {
    let words = "word ".repeat(30);
    let words = words.trim_end();
    for (begins, under) in [
        ("", ""),
        ("? (ld) - ", "  "),
        ("?? (crd) - ", "   "),
        ("  done: ", "  "),
        ("  -last n          ", "                   "),
    ] {
        let all = lines(&format!("{begins}{words}"));
        assert!(all.len() > 1);
        for line in &all[1..] {
            let rest = line.strip_prefix(under).unwrap();
            assert!(rest.starts_with("word"), "{line:?}");
        }
    }
    // The sign would stand at 79 or before it.
    for sign in ["?", "$"] {
        let all = lines(&format!("{} {sign} {words}", "a".repeat(77)));
        assert!(all.iter().all(|line| !line.starts_with(sign)), "{all:?}");
    }
}

/// What fits stays as it is, and so does what has no blank.
#[test]
fn only_what_is_too_long_is_broken() {
    let exact = format!("{} b", "a".repeat(PROSE - 2));
    assert_eq!(lines(&exact), [exact.clone()]);
    let more = format!("{} bc", "a".repeat(PROSE - 2));
    assert_eq!(lines(&more), ["a".repeat(PROSE - 2), "bc".into()]);
    let long = "a".repeat(300);
    assert_eq!(lines(&long), [long.clone()]);
    assert_eq!(lines(&format!("{long} b")), [long, "b".into()]);
    assert_eq!(lines(""), [""]);
    // Two columns each.
    let wide = format!("{} \u{3042}", "\u{3042}".repeat(39));
    assert_eq!(lines(&wide).len(), 2);
}

/// What can be chosen, what is in quotes and what is in brackets is never broken.
#[test]
fn what_belongs_together_stays_together() {
    let fill = "a".repeat(60);
    for one in [
        "\"my own directory of letters\"",
        "[-since a time of today]",
    ] {
        let all = lines(&format!("{fill} {one} b"));
        assert_eq!(all, [fill.clone(), format!("{one} b")]);
    }
    // One that is alone holds nothing together.
    for one in ["\"", "@\"", "["] {
        let all = lines(&format!("{one} {fill} some more words that are here"));
        assert!(all.iter().all(|line| width(line) <= PROSE), "{all:?}");
        assert!(all[0].len() > 65);
    }
    let name = "\"a b c d e f g h i j k l m n o p q r s t u v w x y z\"";
    let say = |text: &str| Span::new(text.into(), Kind::Error);
    let line: Line = vec![
        say("? (dlt) "),
        named(name),
        say(" "),
        named(name),
        say(" - No."),
    ];
    let all = folded(vec![line]).unwrap();
    assert_eq!(all.len(), 2);
    let names = all
        .iter()
        .flatten()
        .filter_map(|span| span.names.as_deref());
    assert_eq!(names.collect::<Vec<_>>(), [name, name]);
}

/// Of any line every word is there, in its order and its kind, and nothing is twice.
#[test]
fn nothing_is_lost() {
    let mut seed = 7_u64;
    let mut next = move |below: u64| {
        seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(9);
        (seed >> 33) % below
    };
    for _ in 0..2_000 {
        let mut line = Line::new();
        for _ in 0..next(6) + 1 {
            let words = [
                "a",
                "two",
                "\u{3042}\u{3042}",
                "?",
                "$",
                "[",
                "]",
                "\"",
                "x  y",
                "\u{e9}t\u{e9}",
            ];
            let mut one = String::new();
            for _ in 0..next(14) + 1 {
                one += words[next(10) as usize];
                one += [" ", "", "  "][next(3) as usize];
            }
            line.push(match next(4) {
                0 => named(&one),
                1 => Span::new(one, Kind::Error),
                _ => Span::new(one, Kind::Plain),
            });
        }
        let letters = |lines: &[Line]| -> Vec<(char, Kind)> {
            let spans = lines.iter().flatten();
            let all = spans.flat_map(|s| s.text.chars().map(|c| (c, s.kind)));
            all.filter(|(c, _)| *c != ' ').collect()
        };
        let before = letters(std::slice::from_ref(&line));
        let chosen = line.iter().filter(|s| s.names.is_some()).count();
        let all = folded(vec![line]).unwrap();
        assert_eq!(letters(&all), before);
        let after = all.iter().flatten().filter(|s| s.names.is_some());
        assert!(after.clone().all(|s| s.names.as_deref() == Some(&s.text)));
        assert_eq!(after.count(), chosen);
    }
}

/// Every error of every interface, as the command with the longest name says it.
#[test]
fn no_message_leaves_the_pad() {
    let command = SHELL.commands.iter().max_by_key(|c| c.name.len()).unwrap();
    let names: [&[u8]; 1] = [b"services/names"];
    for error in ERRORS {
        for sent in [false, true] {
            let mut work = Work::new(command, &names);
            if sent {
                work.sends();
            }
            let report = work.ends(Why::Failed(Failure {
                outcome: Outcome::Failed,
                key: error.key,
            }));
            let Some(Reason::Error(_)) = report.ending.reason else {
                panic!("{report:?}");
            };
            for line in report.lines.unwrap() {
                assert!(width(&text(&line)) <= PROSE, "{}", text(&line));
            }
        }
    }
}
