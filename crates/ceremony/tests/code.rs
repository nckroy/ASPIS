// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The code that a person starts with (ADR 0099, rule 17): how it is
//! written, what is read, what is stored, and that it doesn't show.

use aspis_ceremony::code::{CODE, Code, FORM};
use aspis_object_id::{Class, ObjectId, Random, Uuid};

const OCTETS: [u8; CODE] = [
    0x0f, 0x1b, 0x22, 0x39, 0x40, 0x57, 0x6e, 0x75, 0x8c, 0x93, 0xaa, 0xb1, 0xc8, 0xdf, 0xe6, 0xfd,
];
const TEXT: &str = "0f1b-2239-4057-6e75-8c93-aab1-c8df-e6fd";

fn code() -> Code {
    Code::copied(&OCTETS).unwrap()
}

fn person(n: u64) -> ObjectId {
    let random = Random::from_octets([1, 2, 3, 4, 5]);
    let authority = Uuid::v8_from_hash(&[1; 16]);
    ObjectId::from_parts(authority, 0x1_0000 + n, 1, Class::PRINCIPAL, random)
}

/// Two codes are one if they have one hash.
fn is(code: Option<Code>, octets: &[u8; CODE]) -> bool {
    let hash = |code: Code| code.hash(&person(0));
    code.map(hash) == Code::copied(octets).map(hash)
}

#[test]
fn a_code_is_written_in_its_form_and_read_again() {
    assert_eq!(code().text().as_str(), TEXT);
    assert_eq!(TEXT.len(), FORM.len());
    // Every octet, at every place.
    for octet in 0..=u8::MAX {
        for at in 0..CODE {
            let mut octets = [0x5a; CODE];
            octets[at] = octet;
            let text = Code::copied(&octets).unwrap().text();
            let digits: String = octets.iter().map(|o| format!("{o:02x}")).collect();
            assert_eq!(text.as_str().replace('-', ""), digits);
            let form = |c: char| if c == '-' { c } else { 'x' };
            assert_eq!(text.as_str().chars().map(form).collect::<String>(), FORM);
            assert!(is(Code::read(text.as_str().as_bytes()), &octets));
        }
    }
}

#[test]
fn what_is_typed() {
    let digits = TEXT.replace('-', "");
    let every = |n: usize, by: &str| {
        let digits: Vec<char> = digits.chars().collect();
        let groups: Vec<String> = digits.chunks(n).map(String::from_iter).collect();
        groups.join(by)
    };
    for good in [
        digits.clone(),
        digits.to_uppercase(),
        TEXT.to_uppercase(),
        TEXT.replacen('f', "F", 1),
        every(4, " "),
        every(1, " "),
        every(8, " - "),
        format!("  {TEXT}--"),
    ] {
        assert!(is(Code::read(good.as_bytes()), &OCTETS), "{good}");
    }
    for wrong in [
        String::new(),
        "-".repeat(32),
        digits[..31].to_string(),
        format!("{digits}0"),
        format!("{digits}{digits}"),
        digits.replacen('f', "g", 1),
        digits.replacen('f', "_f", 1),
        digits.replacen('f', "\u{ff46}", 1),
        format!("0x{}", &digits[2..]),
        TEXT.replace('-', "\u{2013}"),
        format!("{TEXT}\n"),
        format!("{TEXT}\0"),
    ] {
        assert!(Code::read(wrong.as_bytes()).is_none(), "{wrong:?}");
    }
}

/// A buffer that nobody filled is no code, and nor is what it would print as.
#[test]
fn zeros_are_no_code() {
    assert!(Code::copied(&[0; CODE]).is_none());
    assert!(Code::read(FORM.replace('x', "0").as_bytes()).is_none());
    for at in 0..CODE {
        let mut octets = [0; CODE];
        octets[at] = 1;
        assert!(Code::copied(&octets).is_some());
    }
}

/// The hash was computed apart from the library, with Python's hashlib:
/// `sha3_256(b"aspis.login.code/1" + person + code)`.
#[test]
fn what_is_stored() {
    let hex = |octets: &[u8]| {
        octets
            .iter()
            .map(|o| format!("{o:02x}"))
            .collect::<String>()
    };
    assert_eq!(hex(&person(0).octets()), PERSON);
    assert_eq!(hex(&code().hash(&person(0))), HASH);
    // Another person's, and another code's.
    assert_ne!(code().hash(&person(1)), code().hash(&person(0)));
    let mut other = OCTETS;
    other[15] ^= 1;
    let other = Code::copied(&other).unwrap();
    assert_ne!(other.hash(&person(0)), code().hash(&person(0)));
}

const PERSON: &str = "0101010101018101810101010101010100000000000100000100030102030405";
const HASH: &str = "7eb86df55db04eb3f69001025ed592534a79196a9929d96932caf390c0156293";

#[test]
fn a_code_never_shows() {
    let (code, text) = (code(), code().text());
    for shown in [format!("{code:?}"), format!("{code:#?}")] {
        assert_eq!(shown, "Code(..)");
    }
    for shown in [format!("{text:?}"), format!("{text:#?}")] {
        assert_eq!(shown, "Text(..)");
    }
}

/// Neither can be cloned: a type with `Clone` has two of these, and this
/// doesn't compile.
#[test]
fn a_code_has_no_copy() {
    trait One<A> {
        fn only() {}
    }
    impl<T> One<()> for T {}
    impl<T: Clone> One<u8> for T {}
    <Code as One<_>>::only();
    <aspis_ceremony::code::Text as One<_>>::only();
}
