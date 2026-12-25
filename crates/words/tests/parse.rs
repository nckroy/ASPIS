// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reader of a line, at its rules' edges: what is kept, where a fault is,
//! and each bound. The examples of the plan are in `lines.txt`.

use std::ops::Range;

use aspis_words::{
    fault::What,
    letters::KEPT,
    limits::{COMMANDS, LINE, WORDS},
    parse::{Kind, Quote, parse, parse_cut},
};

/// The words of a line, commands apart.
fn words(line: &str) -> Vec<Vec<String>> {
    let line = parse(line).unwrap_or_else(|fault| panic!("{line:?}: {fault}"));
    let text = |text: &[u8]| String::from_utf8(text.to_vec()).unwrap();
    line.commands
        .iter()
        .map(|command| command.words.iter().map(|w| text(&w.text)).collect())
        .collect()
}

fn fault(line: &str) -> (What, Range<usize>) {
    let fault = parse(line).expect_err(line);
    (fault.what, fault.at)
}

/// Each kept character is refused wherever it stands in a plain word, with its
/// own place, and taken in quotes and after `@`.
#[test]
fn every_kept_character_is_refused_plain_and_taken_quoted() {
    for c in KEPT.iter().flat_map(|(signs, _)| signs.chars()) {
        for (before, after) in [("", ""), ("a", ""), ("", "b"), ("a", "b"), ("-", "")] {
            let what = (What::Kept(c), 3 + before.len()..4 + before.len());
            assert_eq!(fault(&format!("ld {before}{c}{after}")), what);
            let text = format!("{before}{c}{after}");
            assert_eq!(words(&format!("ld '{text}'")), [["ld", &text]]);
            assert_eq!(words(&format!("ld {before}@{c}{after}")), [["ld", &text]]);
            if c != '^' {
                assert_eq!(words(&format!("ld \"{text}\"")), [["ld", &text]]);
            }
        }
        // As a command's name, and glued to a pipe.
        assert_eq!(fault(&c.to_string()), (What::Kept(c), 0..1));
        assert_eq!(fault(&format!("a|{c}")), (What::Kept(c), 2..3));
        // Nothing in a comment counts.
        assert_eq!(words(&format!("ld # {c}")), [["ld"]]);
    }
    assert_eq!(fault("ld \"a^\""), (What::Caret, 5..6));
    assert_eq!(words("ld \"a@^\""), [["ld", "a^"]]);
}

/// What is kept, and is no character by itself.
#[test]
fn the_other_kept_forms() {
    for (line, what, at) in [
        ("ld -", What::Dash, 3..4),
        ("ld - x", What::Dash, 3..4),
        ("ld a@", What::LineEnd, 4..5),
        ("ld @", What::LineEnd, 3..4),
        ("ld ...", What::Dots, 3..6),
        ("ld /a/...", What::Dots, 6..9),
        ("ld .../a", What::Dots, 3..6),
        ("ld a/.../b", What::Dots, 5..8),
        ("ld ...|srf", What::Dots, 3..6),
        ("/bin/ld", What::PathAsName, 0..7),
        ("./ld a", What::PathAsName, 0..4),
        ("a | b/c", What::PathAsName, 4..7),
    ] {
        assert_eq!(fault(line), (what, at), "{line}");
    }
    for (line, text) in [
        ("ld '-'", "-"),
        ("ld @-", "-"),
        ("ld \"a@@\"", "a@"),
        ("ld a@@", "a@"),
        ("ld @...", "..."),
        ("ld a/@.../b", "a/.../b"),
        ("ld '.../...'", ".../..."),
        ("ld ....", "...."),
        ("ld ..", ".."),
        ("ld a...", "a..."),
        ("ld ...a", "...a"),
        // The `@` only counts where the dots would.
        ("ld a@...", "a@..."),
        ("ld @....", "@...."),
        ("ld @..", "@.."),
    ] {
        assert_eq!(words(line), [["ld", text]], "{line}");
    }
}

#[test]
fn an_at_sign() {
    for (typed, text) in [
        ("ada@example.org", "ada@example.org"),
        ("@a@b", "@a@b"),
        ("a@ b", "a b"),
        ("@'a", "'a"),
        ("@\"a", "\"a"),
        ("@|", "|"),
        ("@#a", "#a"),
        ("a@#b", "a#b"),
        ("@@@@", "@@"),
        ("@-x", "-x"),
        ("a@-x", "a@-x"),
        ("a@:0ab", "a\nb"),
        ("@:c3@:a9", "é"),
        ("'@@@:0a'", "@@@:0a"),
        ("\"@@@\"@^@:0a@x@ \"", "@\"^\n@x@ "),
    ] {
        assert_eq!(words(&format!("ld {typed}")), [["ld", text]], "{typed}");
    }
    for (typed, what, at) in [
        ("@:41", What::Needless('A', false), 3..7),
        ("@:20", What::Needless(' ', true), 3..7),
        ("\"a@:7e\"", What::Needless('~', false), 5..9),
        ("\"a@:40\"", What::Needless('@', true), 5..9),
        ("a@:7e", What::Needless('~', true), 4..8),
        ("@:2dx", What::Needless('-', true), 3..7),
        ("x@:2d", What::Needless('-', false), 4..8),
        ("@:00", What::Zero, 3..7),
        ("\"@:00\"", What::Zero, 4..8),
        ("@:", What::Digits, 3..5),
        ("@:0", What::Digits, 3..6),
        ("@:0A", What::Digits, 3..6),
        ("a@:x", What::Digits, 4..6),
        ("\"@:\"", What::Digits, 4..6),
        ("@\t", What::Unseen('\t'), 3..5),
        // The `@` is a part of the mistake: before an `@:` it means something.
        ("a@\u{200d}b", What::Unseen('\u{200d}'), 4..8),
        ("\"a@\u{200d}b\"", What::Unseen('\u{200d}'), 5..9),
        ("\"@@\u{200d}b\"", What::Unseen('\u{200d}'), 6..9),
    ] {
        assert_eq!(fault(&format!("ld {typed}")), (what, at), "{typed}");
    }
    // An octet that is no text.
    let line = parse("ld @:ff").unwrap();
    assert_eq!(line.commands[0].words[1].text, [0xff]);
}

#[test]
fn quotes() {
    for (typed, text) in [
        ("it's", "it's"),
        ("a\"b", "a\"b"),
        ("''", ""),
        ("\"\"", ""),
        ("'a \"b'", "a \"b"),
        ("\"a 'b\"", "a 'b"),
        ("'a|b #c'", "a|b #c"),
    ] {
        assert_eq!(words(&format!("ld {typed}")), [["ld", text]], "{typed}");
    }
    for (line, what, at) in [
        ("ld 'a", What::OpenQuote(Quote::Single), 3..4),
        ("ld \"a", What::OpenQuote(Quote::Double), 3..4),
        ("ld \"a@\"", What::OpenQuote(Quote::Double), 3..4),
        ("ld 'a'b", What::BehindQuote, 6..7),
        ("ld 'a''b'", What::BehindQuote, 6..7),
        ("ld 'a'#", What::BehindQuote, 6..7),
        // A mark on the quote.
        ("ld 'a'\u{301}", What::BehindQuote, 6..8),
        ("ld 'a\tb'", What::UnseenSingle('\t'), 5..6),
        ("ld 'a@\tb'", What::UnseenSingle('\t'), 6..7),
        ("ld 'a\0b'", What::Unseen('\0'), 5..6),
        ("'ld' a", What::QuotedName, 0..4),
    ] {
        assert_eq!(fault(line), (what, at), "{line}");
    }
    assert_eq!(words("a 'b'|c"), [vec!["a", "b"], vec!["c"]]);
}

#[test]
fn options_and_numbers() {
    let kinds = |line: &str| {
        let line = parse(line).unwrap();
        let words = &line.commands[0].words[1..];
        words.iter().map(|w| w.kind).collect::<Vec<_>>()
    };
    use Kind::*;
    assert_eq!(
        kinds("a -x -1 -20 -1a --x -@:0a -007"),
        [Option, Number, Number, Option, Option, Option, Number]
    );
    assert_eq!(
        kinds("a '-x' \"-1\" @-x @-1 1 x-y -a@b"),
        [Word, Word, Word, Word, Word, Word, Option]
    );
}

#[test]
fn pipes_and_comments() {
    assert_eq!(words(""), Vec::<Vec<String>>::new());
    assert_eq!(words(" \t # ld | |"), Vec::<Vec<String>>::new());
    assert_eq!(words("a|b |c"), [["a"], ["b"], ["c"]]);
    assert_eq!(words("a b#c # d"), [["a", "b#c"]]);
    assert_eq!(parse("ab | c").unwrap().commands[1].pipe, Some(3));
    for (line, what, at) in [
        ("| a", What::NothingBefore, 0..1),
        ("a || b", What::NothingBefore, 3..4),
        ("a |", What::NothingAfter, 2..3),
        ("a | # b", What::NothingAfter, 2..3),
        ("|", What::NothingBefore, 0..1),
        ("a # \u{202e}", What::Unseen('\u{202e}'), 4..7),
        ("a # \n", What::Unseen('\n'), 4..5),
        ("a \u{a0}b", What::Unseen('\u{a0}'), 2..4),
        ("a \u{301}\u{fffd}", What::Unseen('\u{fffd}'), 4..7),
    ] {
        assert_eq!(fault(line), (what, at), "{line}");
    }
}

#[test]
fn names() {
    let long = "a".repeat(32);
    for name in ["a", "ld", "a1_", &long] {
        assert_eq!(words(name), [[name]]);
    }
    let long = "a".repeat(33);
    for name in ["A", "1a", "_a", "a-b", "a.b", "é", "-a", "-1", "@a", &long] {
        assert_eq!(fault(name), (What::BadName, 0..name.len()), "{name}");
    }
}

#[test]
fn bounds() {
    // The length counts characters, and not octets.
    for c in ["a", "\u{10437}"] {
        let line = format!("a {}", c.repeat(LINE - 2));
        assert_eq!(words(&line)[0][1].len(), (LINE - 2) * c.len());
        let over = format!("{line} ");
        assert_eq!(fault(&over), (What::LongLine, line.len()..over.len()));
    }
    // It is the first thing that is looked at.
    assert_eq!(fault(&";".repeat(LINE + 1)).0, What::LongLine);

    let line = |words: usize| vec!["a"; words].join(" ");
    assert_eq!(words(&line(WORDS))[0].len(), WORDS);
    assert_eq!(fault(&line(WORDS + 1)), (What::ManyWords, 128..129));
    // Over several commands too.
    let two = format!("{}|{}", line(WORDS / 2), line(WORDS / 2));
    assert_eq!(words(&two).len(), 2);
    assert_eq!(fault(&format!("{two} a")).0, What::ManyWords);

    let line = |commands: usize| vec!["a"; commands].join("|");
    assert_eq!(words(&line(COMMANDS)).len(), COMMANDS);
    assert_eq!(fault(&line(COMMANDS + 1)), (What::ManyCommands, 15..16));
}

/// Before a cursor a word may be unfinished, and nothing else is forgiven.
#[test]
fn before_a_cursor() {
    for (line, touches, open, text) in [
        ("ld /se", true, false, "/se"),
        ("ld '/a b", true, true, "/a b"),
        ("ld \"a@", true, true, "a@"),
        ("ld a@", true, false, "a@"),
        ("ld 'a'", true, false, "a"),
        ("ld -", true, false, "-"),
        ("ld a ", false, false, "a"),
        ("L", true, false, "L"),
        ("a | b/", true, false, "b/"),
    ] {
        let cut = parse_cut(line).unwrap();
        assert_eq!((cut.touches, cut.open), (touches, open), "{line}");
        let word = cut.line.commands.last().unwrap().words.last().unwrap();
        assert_eq!(word.text, text.as_bytes(), "{line}");
    }
    assert!(parse_cut("ld # a").unwrap().in_comment);
    let after_pipe = parse_cut("ld |").unwrap();
    assert!(after_pipe.line.commands[1].words.is_empty() && !after_pipe.touches);
    for (line, what) in [
        ("ld @:", What::Half),
        ("ld \"@:0", What::Half),
        ("ld @:x", What::Digits),
        ("ld a;", What::Kept(';')),
        ("ld ...", What::Dots),
        ("L ", What::BadName),
        ("ld - ", What::Dash),
        ("| ", What::NothingBefore),
    ] {
        assert_eq!(parse_cut(line).unwrap_err().what, what, "{line}");
    }
}
