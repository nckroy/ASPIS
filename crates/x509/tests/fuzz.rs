// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fuzz entries (ADR 0068, rule 5) over every seed the fuzz gate gives
//! them, and over inputs with one octet changed. A broken property panics
//! inside the entry. Every kind of refusal is reached, or named here as one
//! that the structure can't have.

mod common;

use std::collections::BTreeSet;

use aspis_x509::fuzz::{self, World};
use aspis_x509::{ProfileError, TrustAnchor};
use common::pki::{self, NOW, PARTNER, PKI, golden, public};
use common::seeds;

/// The kinds that `kinds_of` gives for `octets`, in the order they came.
type Kinds = Vec<&'static str>;

fn certificate(octets: &[u8]) -> Kinds {
    // What isn't DER may be an identity's text.
    if octets.first().is_some_and(u8::is_ascii_lowercase) {
        return vec![fuzz::identity(octets).map_or_else(fuzz::name_kind, |_| "identity")];
    }
    match fuzz::certificate(octets) {
        Ok(read) => {
            let issuer = fuzz::issuer(&read);
            vec!["accepted", issuer.map_or_else(fuzz::name_kind, |_| "ca")]
        }
        Err(error) => vec![fuzz::decode_kind(error)],
    }
}

fn profile(answer: Result<(), ProfileError>) -> Kinds {
    vec![answer.map_or_else(fuzz::profile_kind, |()| "accepted")]
}

fn request(octets: &[u8]) -> Kinds {
    match fuzz::request(octets, &pki::realm(), &pki::policy()) {
        Ok(answer) => profile(answer.map(drop)),
        Err(error) => vec![fuzz::decode_kind(error)],
    }
}

fn crl(octets: &[u8]) -> Kinds {
    match fuzz::crl(octets, &PKI.anchor) {
        Ok(answer) => profile(answer.map(drop)),
        Err(error) => vec![fuzz::decode_kind(error)],
    }
}

fn bundle(octets: &[u8]) -> Kinds {
    vec![fuzz::bundle(octets).map_or_else(fuzz::decode_kind, |_| "accepted")]
}

/// Runs `kinds_of` over `seeds`, each of which must reach the kind it is
/// named after, and gives every kind they reach.
fn reached(seeds: seeds::Seeds, kinds_of: fn(&[u8]) -> Kinds) -> BTreeSet<&'static str> {
    let mut names = BTreeSet::new();
    let mut all = BTreeSet::new();
    for (name, octets) in seeds {
        let kinds = kinds_of(&octets);
        let kind = name.split('.').next().unwrap();
        assert!(kinds.contains(&kind), "{name} reaches {kinds:?}");
        assert!(names.insert(name.clone()), "{name} twice");
        all.extend(kinds);
    }
    all
}

/// Every refusal in `tables` is among `reached`, but for the ones in
/// `never`, which aren't.
fn check_all(what: &str, reached: &BTreeSet<&str>, tables: &[&[&str]], never: &[&str]) {
    for kind in tables.concat() {
        let expected = !never.contains(&kind);
        assert_eq!(reached.contains(kind), expected, "{what}: {kind}");
    }
}

#[test]
fn each_decoder_reaches_every_refusal_it_has() {
    let found = reached(seeds::certificates(), certificate);
    // A CRL's and a request's own; a date in another form is not canonical in
    // a certificate; and a name of generation 0 is no CA's.
    let never = [
        "time",
        "attribute",
        "next-update",
        "order",
        "revocation",
        "crl-extension",
        "crl-number",
        "name-generation",
    ];
    check_all(
        "certificate",
        &found,
        &[fuzz::DECODE_KINDS, fuzz::NAME_KINDS],
        &never,
    );

    let found = reached(seeds::requests(), request);
    let never = [
        "version",
        "unique-id",
        "serial",
        "validity",
        "time",
        "next-update",
        "order",
        "revocation",
        "crl-extension",
        "crl-number",
        // A request has no issuer and no dates.
        "profile-issuer",
        "profile-lifetime",
    ];
    check_all(
        "request",
        &found,
        &[fuzz::DECODE_KINDS, fuzz::PROFILE_KINDS],
        &never,
    );

    let found = reached(seeds::crls(), crl);
    let never = [
        "unique-id",
        "key",
        "extensions",
        "duplicate-extension",
        "subtree",
        "attribute",
    ];
    check_all("CRL", &found, &[fuzz::DECODE_KINDS], &never);
    let profile = [
        "profile-issuer",
        "profile-authority-key-id",
        "profile-signature",
    ];
    check_all("CRL", &found, &[&profile], &[]);

    let found = reached(seeds::bundles(), bundle);
    let expected = [
        "accepted",
        "too-long",
        "too-many",
        "too-deep",
        "truncated",
        "length",
        "tag",
        "object-identifier",
        "trailing",
        "syntax",
        "empty",
        "order",
    ];
    assert_eq!(found, expected.into_iter().collect());
}

fn world() -> World {
    World::new(
        [
            (golden("root.cer"), "realm.test"),
            (golden("partner-root.cer"), PARTNER),
        ],
        golden("root.crl"),
        public("genesis").clone(),
    )
    .unwrap()
}

#[test]
fn the_path_entry_reaches_every_refusal() {
    let world = world();
    let mut found = BTreeSet::from([fuzz::path(&[], &world)]);
    for (name, octets, expected) in seeds::framed() {
        let kind = fuzz::path(&octets, &world);
        match expected {
            Err(error) => assert_eq!(kind, fuzz::path_kind(error), "{name}"),
            Ok(()) => assert!(fuzz::PATH_KINDS[1..6].contains(&kind), "{name}: {kind}"),
        }
        assert!(fuzz::PATH_KINDS.contains(&kind), "{kind}");
        found.insert(kind);
    }
    let missing: Vec<_> = fuzz::PATH_KINDS
        .iter()
        .filter(|k| !found.contains(*k))
        .collect();
    assert!(missing.is_empty(), "no seed reaches {missing:?}");
}

/// The world refuses files that aren't what it asks for.
#[test]
fn a_world_is_checked() {
    let genesis = || public("genesis").clone();
    let roots = [
        (golden("root.cer"), "realm.test"),
        (golden("partner-root.cer"), PARTNER),
    ];
    let crl = golden("root.crl");
    assert!(World::new(roots, crl, genesis()).is_some());
    let [own, partner] = roots;
    assert!(World::new([partner, own], crl, genesis()).is_none());
    assert!(World::new([own, (own.0, PARTNER)], crl, genesis()).is_none());
    assert!(World::new(roots, golden("rpc.p7c"), genesis()).is_none());
}

/// Every answer to the signature checks, and every question and choice, of
/// two paths: only two good signatures make one, and only what was asked
/// for.
#[test]
fn the_answers_decide() {
    let world = world();
    let (leaf, ca) = (golden("node.cer"), golden("rpc-ca.cer"));
    let now = u32::try_from(NOW).unwrap();
    for answers in 0..=u16::MAX {
        // The rest of the bits are about candidates that aren't there.
        if answers & 0x7ffc != 0 {
            continue;
        }
        let input = fuzz::frame(0, 0, answers, now, &[leaf, golden("cross.cer"), ca]);
        let expected = match (answers & 0x8000 != 0, answers & 2 != 0) {
            (true, true) => "node",
            (false, true) => "leaf-signature",
            (_, false) => "ca-signature",
        };
        assert_eq!(fuzz::path(&input, &world), expected, "{answers:04x}");
    }
    for question in 0..10 {
        // The CA's certificate must be listed too: bits 6 and 7.
        for choices in 0..=u8::MAX {
            let input = fuzz::frame(question, choices, 0xffff, now, &[leaf, ca]);
            let both = matches!(choices >> 6, 0 | 3) && matches!(choices >> 2 & 3, 0 | 3);
            let is_node = question % 5 == 0 && choices & 3 == 0 && both;
            assert_eq!(
                fuzz::path(&input, &world) == "node",
                is_node,
                "{question} {choices}"
            );
        }
    }
}

/// Octets changed one at a time, outside the keys and signatures, whose
/// octets nothing here reads.
#[test]
fn changed_octets_break_no_property() {
    let world = world();
    let now = u32::try_from(NOW).unwrap();
    let chain = |leaf: &str, ca: &str, question| {
        let (leaf, ca) = (golden(leaf), golden(ca));
        fuzz::frame(question, 0x10, 0x8001, now, &[leaf, ca])
    };
    let anchor: &TrustAnchor = &PKI.anchor;
    let mut accepted = 0;
    let mut run = |octets: &[u8], entry: &dyn Fn(&[u8]) -> bool| {
        for at in 0..octets.len() {
            // Inside a run of random octets: a key's, or a signature's.
            let from = at.saturating_sub(40);
            let around = &octets[from..(at + 40).min(octets.len())];
            let distinct = around.iter().collect::<BTreeSet<_>>().len();
            if distinct > 60 && at % 97 != 0 {
                continue;
            }
            for octet in [octets[at] ^ 1, octets[at] ^ 0x80] {
                let mut changed = octets.to_vec();
                changed[at] = octet;
                accepted += usize::from(entry(&changed));
            }
        }
    };
    run(golden("node.cer"), &|o| fuzz::certificate(o).is_ok());
    run(golden("https-ca.csr"), &|o| {
        fuzz::request(o, &pki::realm(), &pki::policy()).is_ok()
    });
    run(golden("root.crl"), &|o| fuzz::crl(o, anchor).is_ok());
    run(golden("rpc.p7c"), &|o| fuzz::bundle(o).is_ok());
    for (leaf, ca, question) in [
        ("node.cer", "rpc-ca.cer", 0),
        ("workload.cer", "rpc-ca.cer", 1),
        ("server.cer", "https-ca.cer", 2),
        ("tree.cer", "rpc-ca.cer", 3),
        ("genesis.cer", "rpc-ca.cer", 4),
    ] {
        run(&chain(leaf, ca, question), &|o| {
            fuzz::PATH_KINDS[1..6].contains(&fuzz::path(o, &world))
        });
    }
    assert!(accepted > 1_000, "{accepted}");
}
