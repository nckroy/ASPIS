// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The checks of names, paths and links, held to grammars/namespace.vectors
//! (ADR 0013, rule 6), and what the grammar can't say.

use abnf::vectors::{Tag, parse};
use aspis_names::name::{
    BadTarget, check_variant_target, components, is_entry_name, is_node_name, is_symbolic_target,
    is_walk_path,
};

const VECTORS: &[u8] = include_bytes!("../../../grammars/namespace.vectors");

#[test]
fn every_vector_gets_the_grammars_answer() {
    let file = parse(VECTORS).unwrap();
    let mut seen = [0; 4];
    for v in &file.vectors {
        let (i, takes) = match v.rule.as_str() {
            "entry-name" => (0, is_entry_name(&v.octets)),
            "walk-path" => (1, is_walk_path(&v.octets)),
            "variant-target" => (2, check_variant_target(&v.octets).is_ok()),
            "node-name" => (3, is_node_name(&v.octets)),
            other => panic!("line {}: no check for {other}", v.line),
        };
        seen[i] += 1;
        assert_eq!(takes, v.tag == Tag::Ok, "line {}", v.line);
    }
    assert!(seen.iter().all(|n| *n > 8), "{seen:?}");
}

#[test]
fn a_node_name_isnt_a_uuid() {
    for no in [
        "0190f3a4-7c1e-7b2a-9f00-0123456789ab",
        "00000000-0000-0000-0000-000000000000",
        "deadbeef-dead-beef-dead-beefdeadbeef",
    ] {
        assert!(!is_node_name(no.as_bytes()), "{no}");
    }
    for yes in [
        // One digit fewer or more in a group, a letter that is no digit, a
        // group fewer or more, and the digits with no hyphen.
        "0190f3a4-7c1e-7b2a-9f00-0123456789a",
        "0190f3a4-7c1e-7b2a-9f00-0123456789abc",
        "190f3a4-7c1e-7b2a-9f00-0123456789ab",
        "0190f3a4-7c1e7-b2a-9f00-0123456789ab",
        "0190f3a4-7c1e-7b2a-9f00-0123456789ag",
        "0190f3a4-7c1e-7b2a-9f00",
        "0190f3a4-7c1e-7b2a-9f00-0123456789ab-0",
        "0190f3a47c1e7b2a9f000123456789ab",
        "a",
        "7",
    ] {
        assert!(is_node_name(yes.as_bytes()), "{yes}");
    }
    assert!(!is_node_name(b""));
}

/// A target that is well formed, but for a variable's name, says so: a
/// client made a mistake in the name, not in the link.
#[test]
fn an_unknown_variable_is_told_from_a_bad_form() {
    let of = |t: &str| check_variant_target(t.as_bytes());
    for t in [
        "$(HOME)",
        "/a/$(arch)",
        "$()",
        "$(ARCH)$(X)",
        "$( ARCH)",
        "$((ARCH)",
    ] {
        assert_eq!(of(t), Err(BadTarget::Variable), "{t}");
    }
    for t in [
        "",
        "$",
        "$ARCH",
        "$(ARCH",
        "$(X)$",
        "$(X)$(",
        "$$(ARCH)",
        "$(HOME)\0",
    ] {
        assert_eq!(of(t), Err(BadTarget::Form), "{t}");
    }
    for t in [
        "$(SYSTYPE)/$(ARCH)/$(NODE)/$(REALM)",
        "a)(b",
        "bin.$(ARCH))",
    ] {
        assert_eq!(of(t), Ok(()), "{t}");
    }
}

#[test]
fn a_symbolic_target_is_only_measured() {
    assert!(!is_symbolic_target(b""));
    assert!(is_symbolic_target(b"\0/../$("));
    assert!(is_symbolic_target(&[b'a'; 400]));
    assert!(!is_symbolic_target(&[b'a'; 401]));
}

#[test]
fn components_say_where_they_end() {
    let of = |p: &'static str| {
        let v: Vec<_> = components(p.as_bytes()).collect();
        v
    };
    assert_eq!(of(""), []);
    assert_eq!(of("ab"), [(&b"ab"[..], 2)]);
    let want: [(&[u8], usize); 3] = [(b"ab", 2), (b"c", 4), (b"def", 8)];
    assert_eq!(of("ab/c/def"), want);
}
