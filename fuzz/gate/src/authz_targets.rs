// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service's target (C30a; record 0091, not written yet;
//! ADR 0068, rules 4 and 5), `authz-state`, over `aspis-authz`: the header of
//! its state, and the links, entries and segments of its audit log.
//!
//! They come from a disk that anybody may have written to. So every input
//! ends with an answer or a refusal, never a panic, and it is the right one:
//!
//! - what each octet string is, is [`crate::authz_model`]'s to say;
//! - what was read is written again as the same octets;
//! - a link follows the one before it, and an entry has the hashes, that
//!   [`crate::tree_model`] works out.
//!
//! Each check takes what the library gave, so `tests/oracles.rs` can hand it
//! a wrong result and show that it fails.

use aspis_authz::{
    log::{Entry, Link, LogError, Segment},
    state::{Header, StateError},
};
use aspis_tree::Hash;

use crate::{
    authz_model::{self as model, HEAD, HEADER, LINK, ROW},
    idl_repo, oracle, seeds,
    tree_model::{self, Digest},
};

type Seeds = Vec<(String, Vec<u8>)>;

/// The longest input: the mode and an entry. A part may be longer in the log,
/// up to a segment, but then it is only more of the same changes, and the
/// interfaces' own targets read those.
pub const STATE_MAX: usize = 1 + 8 * 1024;

/// What a life of the service stored (`crates/authz/tests/format.rs`).
const GOLDEN: &str = include_str!("../../../crates/authz/tests/data/golden.txt");

/// The octets of a line of the golden file.
pub fn golden(name: &str) -> Vec<u8> {
    let mut lines = GOLDEN.lines().filter_map(|line| line.split_once(' '));
    let (_, text) = lines.find(|(n, _)| *n == name).expect(name);
    let octet = |i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(octet).collect()
}

/// Whether the tree's grammar, or the audit log's, takes `octets` as `rule`.
fn takes(rule: &str, octets: &[u8]) -> bool {
    if rule == "root-body" {
        return oracle::grammar_accepts("authorization-tree", rule, octets);
    }
    let audit = idl_repo::interface("aspis.audit", 1).expect("the audit log's");
    let grammar = audit.wire_grammar(0).expect("its first minor");
    let named = grammar.rule(rule).expect(rule);
    grammar
        .matches_constrained(named, octets, &abnf::Context::default())
        .unwrap_or_else(|e| panic!("{rule}: no verdict ({e:?}) on {}", octets.len()))
}

kinds! {
    /// What `authz-state` reaches: each thing that a header, a link, an entry
    /// and a row can be, and each refusal.
    pub const STATE_KINDS = [
        "no-realm", "realm", "restored", "link", "follows", "row", "free-row",
        "change-set", "removed", "new-key", "new-crl", "erased",
    ];
    pub fn state_error(e: StateError) {
        StateError::Format(_) => "format",
        StateError::Damaged(_) => "damaged",
    }
    pub fn log_error(e: LogError) {
        LogError::Version => "version",
        LogError::Kind => "kind",
        LogError::Field => "field",
        LogError::Length => "length",
        LogError::Part => "part",
    }
}

/// A header is what the model says. `got` is the kind of it that was read,
/// with the header written again.
pub fn check_header(octets: &[u8; HEADER], got: Result<(&'static str, [u8; HEADER]), StateError>) {
    let want = model::header(octets, &takes);
    match got {
        Ok((kind, again)) => {
            assert_eq!(kind, want, "a header that was read");
            assert!(again == *octets, "a header writes back");
        }
        Err(e) => assert_eq!(state_error(e), want, "a header that was refused"),
    }
    if let Err(StateError::Format(format)) = got {
        assert_eq!(format.to_be_bytes(), octets[8..10], "the format's number");
    }
}

/// Something of the log is read if nothing is wrong with it, and refused for
/// one of its faults. `again` is what was read, written again.
pub fn check_log(octets: &[u8], faults: &[&'static str], got: Result<&[u8], LogError>) {
    match got {
        Ok(again) => {
            assert!(faults.is_empty(), "it was read in spite of {faults:?}");
            assert!(again == octets, "it writes back");
        }
        Err(e) => assert!(faults.contains(&log_error(e)), "{e:?}, not {faults:?}"),
    }
}

/// A link follows the one before it exactly when it has the model's hash.
pub fn check_follows(link: &[u8; LINK], previous: &Digest, follows: bool) {
    let want = model::link_hash(link, previous) == link[96..];
    assert_eq!(follows, want, "whether a link follows");
}

/// The hashes of an entry's parts, each under its own salt.
pub fn check_hashes(entry: &[u8], what: &Digest, who: &Digest) {
    let salt = |at: usize| entry[at..at + 16].try_into().expect("16 octets");
    let parts = model::parts(entry).expect("an entry that was read");
    let want = [
        tree_model::audit_part(1, &salt(16), parts.0),
        tree_model::audit_part(2, &salt(32), parts.1),
    ];
    assert_eq!([*what, *who], want, "an entry's hashes");
}

/// The first `N` octets, with zeros for those that are missing.
fn fixed<const N: usize>(octets: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let len = octets.len().min(N);
    out[..len].copy_from_slice(&octets[..len]);
    out
}

/// `authz-state`'s entry: the mode, and octets. The mode, below 6:
///
/// - 0 reads a header;
/// - 1 reads one after its hash was made right, so that a change gets past
///   it;
/// - 2 reads a link, after the hash of the one before it;
/// - 3 is 2, for a link whose own hash was made right;
/// - 4 reads an entry;
/// - 5 reads a row of the table of segments.
pub fn state(data: &[u8]) {
    state_kinds(data);
}

pub fn state_kinds(data: &[u8]) -> Vec<&'static str> {
    let (mode, octets) = data.split_first().map_or((0, data), |(m, o)| (m % 6, o));
    match mode {
        0 | 1 => {
            let mut header = fixed(octets);
            if mode == 1 {
                let hash = model::header_hash(&header);
                header[808..].copy_from_slice(&hash);
            }
            header_run(&header)
        }
        2 | 3 => {
            let previous: Digest = fixed(octets);
            let mut link = fixed(octets.get(32..).unwrap_or_default());
            if mode == 3 {
                let hash = model::link_hash(&link, &previous);
                link[96..].copy_from_slice(&hash);
            }
            link_run(&link, &previous)
        }
        4 => entry_run(octets),
        _ => row_run(&fixed(octets)),
    }
}

fn header_run(octets: &[u8; HEADER]) -> Vec<&'static str> {
    let got = Header::decode(octets).map(|header| {
        let kind = match &header.realm {
            None => "no-realm",
            Some(realm) if realm.restored => "restored",
            Some(_) => "realm",
        };
        (kind, header.encode())
    });
    check_header(octets, got);
    vec![got.map_or_else(state_error, |(kind, _)| kind)]
}

fn link_run(octets: &[u8; LINK], previous: &Digest) -> Vec<&'static str> {
    let got = Link::decode(octets);
    let again = got.as_ref().map(Link::encode).map_err(|e| *e);
    let faults = model::link_faults(octets);
    check_log(
        octets,
        &faults,
        again.as_ref().map(|a| &a[..]).map_err(|e| *e),
    );
    match got {
        Ok(link) => {
            let follows = link.follows(&Hash::from_octets(*previous));
            check_follows(octets, previous, follows);
            vec!["link", if follows { "follows" } else { "link" }]
        }
        Err(e) => vec![log_error(e)],
    }
}

fn entry_run(octets: &[u8]) -> Vec<&'static str> {
    let got = Entry::decode(octets);
    let again = |e: &Entry<'_>| [&e.head.encode()[..], e.what_octets, e.who_octets].concat();
    let again = got.as_ref().map(again).map_err(|e| *e);
    let faults = model::entry_faults(octets, &takes);
    check_log(
        octets,
        &faults,
        again.as_ref().map(|a| &a[..]).map_err(|e| *e),
    );
    match got {
        Ok(entry) => {
            let (what, who) = (entry.what_hash(), entry.who_hash());
            check_hashes(octets, &what.octets(), &who.octets());
            let names = ["change-set", "removed", "new-key", "new-crl", "erased"];
            vec![names[usize::from(entry.head.kind) - 1]]
        }
        Err(e) => vec![log_error(e)],
    }
}

fn row_run(octets: &[u8; ROW]) -> Vec<&'static str> {
    let got = Segment::decode(octets);
    let Some(faults) = model::row_faults(octets) else {
        assert_eq!(got, Ok(None), "a free row");
        return vec!["free-row"];
    };
    let again = got.map(|row| row.expect("a row that isn't free").encode());
    check_log(
        octets,
        &faults,
        again.as_ref().map(|a| &a[..]).map_err(|e| *e),
    );
    vec![again.map_or_else(log_error, |_| "row")]
}

/// One seed's octets.
fn input(mode: u8, octets: &[u8]) -> Vec<u8> {
    [&[mode], octets].concat()
}

/// `octets` with those from `at` replaced.
fn put(octets: &[u8], at: usize, with: &[u8]) -> Vec<u8> {
    let mut out = octets.to_vec();
    out[at..at + with.len()].copy_from_slice(with);
    out
}

/// An entry with these parts.
fn entry(kind: u8, what: &[u8], who: &[u8]) -> Vec<u8> {
    let mut out = vec![1, kind];
    out.extend((who.len() as u16).to_be_bytes());
    out.extend((what.len() as u32).to_be_bytes());
    out.extend(7u64.to_be_bytes());
    out.extend([0x5a; 16]);
    out.extend([0xa5; 16]);
    [&out, what, who].concat()
}

/// `authz-state`'s seeds: what a life of the service stored, one change to
/// each field of it, and an entry for each vector of *what* and *who*.
pub fn state_seeds() -> Seeds {
    let mut out: Seeds = vec![("empty".into(), Vec::new())];
    let mut push = |name: &str, octets| out.push((name.into(), octets));
    let (none, realm) = (golden("header-none"), golden("header-realm"));
    push("header-none", input(0, &none));
    push("header-realm", input(0, &realm));
    push("header-later", input(0, &golden("header-later")));
    push("header-moved-disk", input(0, &golden("header-restored")));
    push("header-cut", input(0, &realm[..700]));
    push("header-hash", input(0, &put(&realm, 808, &[0; 32])));
    push("header-magic", input(1, &put(&realm, 0, b"B")));
    push("header-none-field", input(1, &put(&none, 280, &[1])));
    push("header-none-share", input(1, &put(&none, 807, &[1])));
    for (name, at, with) in [
        ("format", 9, &[2][..]),
        ("restored", 10, &[3]),
        ("kind", 10, &[4]),
        ("reserved", 11, &[1]),
        ("sweeps", 272, &[0, 0, 4, 0]),
        ("sweeps-over", 272, &[0, 0, 4, 1]),
        ("realm-id", 280, &[9]),
        ("crl", 319, &[9]),
        ("no-top", 352, &[0]),
        ("top", 360, &[9]),
        ("slot-last", 392, &[0, 0, 0, 0, 0, 0, 0x7f, 0xff]),
        ("slot-over", 392, &[0, 0, 0, 0, 0, 0, 0x80, 0]),
        ("made-before", 407, &[1]),
        ("made-after", 407, &[9]),
        ("newest", 416, &[9]),
        ("folded", 448, &[0; 40]),
        ("folded-hash", 456, &[9]),
        ("file", 488, &[0, 0, 0, 0, 0, 4, 0, 0]),
        ("file-over", 488, &[0, 0, 0, 1, 0, 4, 0, 0]),
        ("file-empty", 488, &[0, 0, 0, 1, 0, 0, 0, 0]),
        ("file-wraps", 488, &[0xff; 8]),
        ("body-long", 552, &[1, 0]),
        ("body-cut", 552, &[0, 192]),
        ("body", 554, &[0]),
        ("last", 759, &[1]),
        // Any use of a share is one.
        ("share", 760, &[0xff; 4]),
        ("share-last", 807, &[1]),
    ] {
        push(&format!("header-{name}"), input(1, &put(&realm, at, with)));
    }
    // A tree of nothing, which has the hash of one.
    let nothing = tree_model::Tree::new(Vec::new()).root();
    let empty = put(
        &put(&realm, 352, &[0; 48]),
        554 + 20 + 32 + 4 + 32 + 8 + 32,
        &nothing,
    );
    push("header-empty-tree", input(1, &empty));

    // A link after the hash of the one before it.
    let (first, second) = (golden("link-1"), golden("link-2"));
    let link = |octets: &[u8]| [&first[96..], octets].concat();
    push("link", input(2, &link(&second)));
    push("link-first", input(2, &[&[0; 32], &first[..]].concat()));
    push(
        "link-elsewhere",
        input(2, &[&[1; 32], &second[..]].concat()),
    );
    push("link-cut", input(2, &link(&second[..100])));
    let last = (512 * 1024 - 48 - 2) as u32;
    let small = put(&put(&second, 2, &[0, 1]), 4, &[0, 0, 0, 1]);
    for (name, at, with) in [
        ("version", 0, &[2][..]),
        ("kind-0", 1, &[0]),
        ("kind-5", 1, &[5]),
        ("kind-6", 1, &[6]),
        ("who", 2, &[0, 0]),
        ("what", 4, &[0, 0, 0, 0]),
        ("what-over", 4, &[0, 8, 0, 1]),
        ("at-last", 8, &last.to_be_bytes()),
        ("at-over", 8, &(last + 1).to_be_bytes()),
        ("reserved", 15, &[1]),
        ("number", 16, &[0; 8]),
        ("epoch", 24, &[0; 8]),
        ("hash", 32, &[9]),
    ] {
        push(
            &format!("link-{name}"),
            input(3, &link(&put(&small, at, with))),
        );
    }

    for n in 3..=6 {
        let links = [n, n + 1].map(|n| golden(&format!("link-{n}")));
        let two = [&links[0][96..], &links[1]].concat();
        push(&format!("link-after-{n}"), input(2, &two));
    }
    for n in 1..=7 {
        push(
            &format!("entry-{n}"),
            input(4, &golden(&format!("entry-{n}"))),
        );
    }
    let whole = golden("entry-2");
    push("entry-short", input(4, &whole[..47]));
    push("entry-cut", input(4, &whole[..whole.len() - 1]));
    push("entry-long", input(4, &[&whole[..], &[0]].concat()));
    for (name, at, with) in [
        ("version", 0, 2),
        ("kind", 1, 2),
        ("kind-6", 1, 6),
        ("number", 15, 0),
        ("salt", 16, 9),
        ("part", 48, 9),
    ] {
        push(
            &format!("entry-{name}"),
            input(4, &put(&whole, at, &[with])),
        );
    }
    let row = golden("row");
    push("row", input(5, &row));
    push("row-free", input(5, &[0; ROW]));
    for (name, at, with) in [
        ("version", 0, &[2][..]),
        ("undated", 1, &[3]),
        ("no-dates", 1, &[2]),
        ("flags", 1, &[4]),
        ("reserved", 2, &[1]),
        ("octets", 4, &[0; 4]),
        ("octets-over", 4, &[0, 8, 0, 1]),
        ("first", 8, &[0; 8]),
        ("last", 16, &[0; 8]),
        ("end", 79, &[1]),
    ] {
        push(&format!("row-{name}"), input(5, &put(&row, at, with)));
    }
    let dates = put(&put(&row, 1, &[2]), 24, &[0; 16]);
    push("row-never-dated", input(5, &dates));

    let audit = idl_repo::interface("aspis.audit", 1).expect("the audit log's");
    let (what, who) = model::parts(&whole).expect("an entry");
    for v in seeds::wire_vectors(&audit.repo.wire[0]) {
        let octets = match v.rule.as_str() {
            "r-what" | "t-what" => entry(v.octets.get(1).copied().unwrap_or(1), &v.octets, who),
            "r-who" | "t-who" => entry(1, what, &v.octets),
            _ => continue,
        };
        if octets.len() < STATE_MAX {
            push(&format!("vectors-{}", v.line), input(4, &octets));
        }
    }
    out
}

const _: () = assert!(HEAD == aspis_authz::log::HEAD);
