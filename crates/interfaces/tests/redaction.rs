// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `Debug` of a generated type never shows a `[sensitive]` field's value:
//! a message that prints a request, a stored record or an error can't put
//! a private key or a token into a log (docs/design/call-language.md, "The
//! canonical call text", whose JSON writes `null` there).

use aspis_interfaces::aspis::{kernel::cnode, login};
use idl_fixtures::org::example::kinds::{v1 as kinds, v1_0 as old};
use idl_rt::{
    view::{Seq, Str, Unknown},
    wire::{DecodeCx, EncodeCx, Mode, Writer, decode_all},
};

const SECRET: &str = "xyzzy-and-plugh";

fn thing(secret: Option<&'static str>) -> kinds::types::Thing<'static> {
    kinds::types::Thing {
        key: 7,
        count: 3,
        tags: Seq::Slice(&[]),
        blob: None,
        nested: None,
        pt: None,
        secret: secret.map(Str::Borrowed),
        extra: None,
        more: None,
        unknown_: Unknown::default(),
    }
}

/// Neither the text nor its octets, as numbers, are in what is printed,
/// in either of `Debug`'s forms.
#[track_caller]
fn hides(v: &dyn core::fmt::Debug) {
    for shown in [format!("{v:?}"), format!("{v:#?}")] {
        assert!(!shown.contains(SECRET), "{shown}");
        // "120, 121, 122": how a slice of octets prints.
        let flat: String = shown.split_whitespace().collect();
        assert!(!flat.contains("120,121,122"), "{shown}");
        assert!(shown.contains(".."), "{shown}");
    }
}

#[test]
fn a_sensitive_field_prints_as_two_dots() {
    let given = thing(Some(SECRET));
    hides(&given);
    let shown = format!("{given:?}");
    assert!(shown.starts_with("Thing { key: 7, count: 3, "), "{shown}");
    assert!(shown.contains("secret: .., extra: None"), "{shown}");
    // Nothing tells whether a value was given.
    assert_eq!(shown, format!("{:?}", thing(None)));
}

#[test]
fn it_stays_hidden_inside_other_types() {
    hides(&kinds::types::Event::Created(thing(Some(SECRET))));
    hides(&[Some(thing(Some(SECRET)))]);
    hides(&kinds::methods::get::Request {
        key: 1,
        secret: Some(Str::Borrowed(SECRET)),
        unknown_: Unknown::default(),
    });
}

/// Everything that a person types to log in, their name too, and the token
/// that comes back.
#[test]
fn a_login_shows_nothing_that_was_typed() {
    use login::v1::{
        methods::{change_passphrase, first_passphrase, log_in},
        types::{Date, Method, Token, TypedPassphrase},
    };
    let typed = Str::Borrowed(SECRET);
    let method = Method::Passphrase(TypedPassphrase {
        text: typed.clone(),
    });
    hides(&method);
    let name = Str::Borrowed("a-name-that-is-no-secret");
    let mistyped = log_in::Request {
        name: typed.clone(),
        method,
        unknown_: Unknown::default(),
    };
    hides(&mistyped);
    let asked = log_in::Request { name, ..mistyped };
    hides(&asked);
    assert!(!format!("{asked:?}").contains("a-name"), "{asked:?}");
    hides(&first_passphrase::Request {
        name: typed.clone(),
        code: typed.clone(),
        passphrase: typed.clone(),
        unknown_: Unknown::default(),
    });
    hides(&change_passphrase::Request {
        login: 1,
        old: typed.clone(),
        new: typed.clone(),
        unknown_: Unknown::default(),
    });
    hides(&Token {
        text: typed.clone(),
        ends: Date {
            seconds: 1,
            nanos: 0,
        },
    });
}

#[test]
fn a_struct_with_one_hides_what_it_doesnt_know() {
    // 1.0 reads a field of 1.1, and can't tell whether it is sensitive.
    let mut new = thing(Some(SECRET));
    new.extra = Some(0x7879_7a78_797a_7879);
    let mut buf = [0u8; 256];
    let mut w = Writer::new(&mut buf);
    new.encode(&mut w, &EncodeCx::ANY).unwrap();
    let n = w.len();
    let mut cx = DecodeCx::new(0, Mode::Tolerant, 0);
    let read = decode_all(&buf[..n], &mut cx, old::types::Thing::decode).unwrap();
    assert_eq!(read.unknown_.count(), 1);
    hides(&read);
    assert!(format!("{read:?}").contains("unknown_: .."));
}

#[test]
fn a_kernel_interfaces_plain_values_too() {
    let e = cnode::v1::plain::SlotName {
        cnode: 0x7879_7a78,
        index: 0x7879_7a79,
        ..Default::default()
    };
    let shown = format!("{e:?}");
    assert!(shown.contains("cnode: .., index: .."), "{shown}");
    for n in [0x7879_7a78u64, 0x7879_7a79] {
        assert!(!shown.contains(&n.to_string()), "{shown}");
    }
}
