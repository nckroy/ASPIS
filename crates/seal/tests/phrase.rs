// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The passphrase itself: which characters and lengths it can have, and what
//! a new one is refused for. That each phrase on the list is refused is
//! tested beside the list, in `src/phrase.rs`.

use aspis_seal::Phrase;
use aspis_seal::phrase::Weak;

fn phrase(text: &str) -> Phrase {
    let mut out = Phrase::new();
    assert!(text.chars().all(|c| out.push(c)));
    out
}

/// `len` characters with nothing against them but their number.
fn varied(len: usize) -> String {
    ('!'..='~').cycle().take(len).collect()
}

#[test]
fn printable_ascii_and_the_space() {
    for c in (0..=0x2ff)
        .filter_map(char::from_u32)
        .chain(['\u{20ac}', '\u{ff21}'])
    {
        let mut one = Phrase::new();
        assert_eq!(one.push(c), (' '..='~').contains(&c), "{c:?}");
        assert_eq!(one.pop(), (' '..='~').contains(&c));
    }
}

#[test]
fn fifteen_to_128_characters() {
    for (len, expected) in [
        (0, Err(Weak::TooShort)),
        (14, Err(Weak::TooShort)),
        (15, Ok(())),
        (128, Ok(())),
        (129, Err(Weak::TooLong)),
        (1000, Err(Weak::TooLong)),
    ] {
        let phrase = phrase(&varied(len));
        assert_eq!(phrase.check_new(), expected, "{len}");
        let octets = expected.is_ok().then(|| varied(len).into_bytes());
        assert_eq!(phrase.as_bytes().map(<[u8]>::to_vec), octets, "{len}");
    }
}

/// A phrase that is too long isn't cut, and taking characters back brings it
/// within the limit again.
#[test]
fn taking_back_undoes_each_character() {
    let text = varied(131);
    let mut long = phrase(&text);
    for left in (0..131).rev() {
        assert!(long.pop());
        assert_eq!(long, phrase(&text[..left]), "{left}");
    }
    assert!(!long.pop());
    assert_eq!(long, Phrase::new());
    // Nothing of it is left behind what is typed next.
    let mut again = phrase(&varied(20));
    while again.pop() {}
    for c in "fifteen letters".chars() {
        again.push(c);
    }
    assert_eq!(again.as_bytes(), Some(&b"fifteen letters"[..]));
}

#[test]
fn too_few_different_characters() {
    for (text, expected) in [
        ("aaaaaaaaaaaaaaaaaaaa", Err(Weak::FewDifferent)),
        ("               ", Err(Weak::FewDifferent)),
        ("abcdabcdabcdabcd", Err(Weak::FewDifferent)),
        ("abc abc abc abc abc", Err(Weak::FewDifferent)),
        ("abcdeabcdeabcde", Ok(())),
        ("abcd abcd abcd abcd", Ok(())),
        ("AaBbCAaBbCAaBbC", Ok(())),
    ] {
        assert_eq!(phrase(text).check_new(), expected, "{text}");
    }
}

#[test]
fn a_listed_phrase_however_it_is_spaced_or_written() {
    for text in [
        "correct horse battery staple",
        "CorrectHorseBatteryStaple",
        " c o r r e c t horsebatterystaple  ",
        "QWERTYUIOP asdfghjkl",
        "Five or more random words",
    ] {
        assert_eq!(phrase(text).check_new(), Err(Weak::Listed), "{text}");
    }
    // Compared whole, so a phrase that only holds one is taken.
    for text in [
        "correct horse battery staples",
        "my correct horse battery staple",
    ] {
        assert_eq!(phrase(text).check_new(), Ok(()), "{text}");
    }
}

#[test]
fn equality_is_exact() {
    let one = phrase("fifteen letters");
    assert_eq!(one, phrase("fifteen letters"));
    for other in [
        "fifteen Letters",
        "fifteen letters ",
        " fifteen letters",
        "fifteen letter",
    ] {
        assert_ne!(one, phrase(other));
    }
    // Two that are too long and differ only past what is kept.
    assert_ne!(phrase(&varied(129)), phrase(&varied(130)));
}
