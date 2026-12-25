// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one written form of a field: any octets go out and come back, and
//! nothing in them can pass for something else.

mod common;

use aspis_words::{
    letters::{is_seen, joined},
    parse::{Kind, parse},
    written::{Unread, decoded, in_double, plain, quoted, word, written},
};
use common::{Rng, octets, runs};

fn form(text: &[u8]) -> String {
    written(text).unwrap()
}

/// What a line makes of one word after a command's name.
fn typed(word: &str) -> Vec<u8> {
    let line = format!("ld {word}");
    let line = parse(&line).unwrap_or_else(|fault| panic!("{word:?}: {fault}"));
    let [command] = &line.commands[..] else {
        panic!("{word:?}")
    };
    let [_, argument] = &command.words[..] else {
        panic!("{word:?}")
    };
    assert_eq!(argument.kind, Kind::Word, "{word:?}");
    argument.text.clone()
}

#[test]
fn forms() {
    for (text, field) in [
        (&b""[..], ""),
        (b"plain name", "plain name"),
        (b"ada@example.org", "ada@@example.org"),
        (b"a\"b^c'd", "a@\"b@^c'd"),
        (b"@:0a", "@@:0a"),
        (b"a\tb\nc\0", "a@:09b@:0ac@:00"),
        (b"\x1b[31m", "@:1b[31m"),
        ("naïve 字".as_bytes(), "naïve 字"),
        // Not UTF-8, cut short, and too long a form of `/`.
        (b"\xff\xe5\xad", "@:ff@:e5@:ad"),
        (b"\xc0\xaf", "@:c0@:af"),
        ("a\u{202e}b".as_bytes(), "a@:e2@:80@:aeb"),
        ("\u{fffd}".as_bytes(), "@:ef@:bf@:bd"),
        // A mark on a letter stays. One that has none is written out, and so is
        // one that would stand on the field's own `@:0a` or `@@`.
        ("e\u{301}".as_bytes(), "e\u{301}"),
        ("\u{301}e".as_bytes(), "@:cc@:81e"),
        ("\n\u{301}\u{301}".as_bytes(), "@:0a@:cc@:81@:cc@:81"),
        ("@\u{301}".as_bytes(), "@@@:cc@:81"),
        // A Korean syllable in its parts stays, and a lone later part doesn't.
        ("\u{1112}\u{1161}".as_bytes(), "\u{1112}\u{1161}"),
        ("a\u{1161}".as_bytes(), "a@:e1@:85@:a1"),
        // A sign that joins what comes after it.
        ("\u{600}1".as_bytes(), "\u{600}1"),
        ("\u{600}".as_bytes(), "@:d8@:80"),
        ("\u{600}\u{600}\n".as_bytes(), "@:d8@:80@:d8@:80@:0a"),
        ("\u{600}\u{600}@".as_bytes(), "@:d8@:80@:d8@:80@@"),
        ("\u{600}\u{301}".as_bytes(), "\u{600}\u{301}"),
    ] {
        assert_eq!(form(text), field);
        assert_eq!(decoded(field).as_deref(), Ok(text));
    }
}

#[test]
fn words() {
    for (text, plain_or_quoted, in_quotes) in [
        (&b"services"[..], "services", "'services'"),
        (b"", "''", "''"),
        (b"my dir", "'my dir'", "'my dir'"),
        (b"it's", "it's", "\"it's\""),
        (b"'s", "\"'s\"", "\"'s\""),
        (b"ada@example.org", "ada@example.org", "'ada@example.org'"),
        (b"a@", "'a@'", "'a@'"),
        (b"a@@b", "'a@@b'", "'a@@b'"),
        (b"@:0a", "'@:0a'", "'@:0a'"),
        (b"@-x", "'@-x'", "'@-x'"),
        (b"-old", "'-old'", "'-old'"),
        (b"-1", "'-1'", "'-1'"),
        (b"-", "'-'", "'-'"),
        (b"#a", "'#a'", "'#a'"),
        (b"a#b", "a#b", "'a#b'"),
        (b"a|b", "'a|b'", "'a|b'"),
        (b"a/.../b", "'a/.../b'", "'a/.../b'"),
        (b"a/..../b", "a/..../b", "'a/..../b'"),
        (b"a/@...", "'a/@...'", "'a/@...'"),
        (b"it's\n", "\"it's@:0a\"", "\"it's@:0a\""),
        (b"\"^@\n", "\"@\"@^@@@:0a\"", "\"@\"@^@@@:0a\""),
        ("\u{301}".as_bytes(), "\"@:cc@:81\"", "\"@:cc@:81\""),
        ("字".as_bytes(), "字", "'字'"),
    ] {
        assert_eq!(word(text).unwrap(), plain_or_quoted);
        assert_eq!(quoted(text).unwrap(), in_quotes);
        assert_eq!(plain(text).is_some(), plain_or_quoted.as_bytes() == text);
        assert_eq!(typed(plain_or_quoted), text);
        assert_eq!(typed(in_quotes), text);
    }
}

/// What nobody may be able to forge with a field, whatever is in it.
fn check_field(text: &[u8], field: &str) {
    assert!(field.chars().all(is_seen), "{field:?}");
    // No bare quote, so nothing in it ends a `"…"`.
    let bare = field.replace("@@", "").replace("@\"", "").replace("@^", "");
    assert!(!bare.contains(['"', '^']), "{field:?}");
    // It joins nothing that stands beside it.
    if let (Some(first), Some(last)) = (field.chars().next(), field.chars().last()) {
        for beside in ['"', '\'', 'a', ' '] {
            assert!(!joined(beside, first) && !joined(last, beside), "{field:?}");
        }
    }
    assert_eq!(decoded(field).as_deref(), Ok(text), "{field:?}");
}

#[test]
fn any_octets_come_back() {
    for seed in 0..runs(30_000) {
        let text = octets(&mut Rng(seed), 12);
        let field = form(&text);
        check_field(&text, &field);
        // One form: what the reader makes of it is written the same again.
        assert_eq!(form(&decoded(&field).unwrap()), field, "seed {seed}");
        for word in [
            format!("\"{field}\""),
            in_double(&text).unwrap(),
            quoted(&text).unwrap(),
            word(&text).unwrap(),
        ] {
            assert_eq!(typed(&word), text, "seed {seed}: {word:?}");
        }
        // With zeros in it only the filters read it.
        let mut zeros = text.clone();
        zeros.insert(text.len() / 2, 0);
        check_field(&zeros, &form(&zeros));
    }
}

#[test]
fn every_octet_and_every_code_point_come_back() {
    for a in 0..=255 {
        for b in 0..=255 {
            let field = form(&[a, b]);
            check_field(&[a, b], &field);
            if a != 0 && b != 0 {
                assert_eq!(typed(&format!("\"{field}\"")), [a, b]);
            }
        }
    }
    for c in '\u{1}'..=char::MAX {
        let text = c.to_string();
        let word = word(text.as_bytes()).unwrap();
        assert_eq!(typed(&word), text.as_bytes(), "{:x}", u32::from(c));
    }
}

/// Two fields that are not the same aren't written the same, so neither are
/// two that look the same but for what nobody sees.
#[test]
fn what_isnt_a_field() {
    for (no, at) in [
        ("a\"b", 1),
        ("a^", 1),
        ("a@:", 1),
        ("@:0", 0),
        ("@:0A", 0),
        ("ab@:41", 2),
        ("a\tb", 1),
        ("a\u{202e}", 1),
    ] {
        assert_eq!(decoded(no), Err(Unread::At(at)), "{no:?}");
    }
    // Other spellings that a line takes too.
    assert_eq!(decoded("a@b@").as_deref(), Ok(&b"a@b@"[..]));
    assert_eq!(decoded("@:c3@:a9").as_deref(), Ok("é".as_bytes()));
}
