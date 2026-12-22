// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz support (ADR 0068, rules 2 and 5; docs/design/call-language.md,
//! "Fuzz entry points").
//!
//! The fuzz target `startup-block` wraps [`decode`] in libFuzzer inside
//! `fuzz/`, its own workspace; nothing here depends on a fuzz crate. The
//! function is plain and public, so this crate's tests run it over every
//! block they build.
//!
//! [`decode`] runs [`Block::decode`] and, for an accepted block, checks
//! with `assert!`, so a broken property is a panic:
//!
//! - **the round trip:** [`Block::encode`] writes back exactly the block's
//!   octets, and every octet past it is zero;
//! - **the values:** the block's known records, written by a fresh
//!   [`Writer`](crate::Writer), decode to the same values;
//! - **the bounds:** at most [`MAX_CAPS`] capabilities, each name a
//!   `label` of 1 to [`MAX_NAME`] octets and unique, at most
//!   [`MAX_PIECES`] pieces, each in range; SELF's first free slot is a
//!   slot of the root; 1 to [`MAX_RANGES`] ranges, each whole pages, RAM
//!   before device memory, ascending and disjoint within each; 1 to
//!   [`MAX_PREFIXES`] namespace prefixes, each clean by a second reading,
//!   ascending, and with a capability of CAPS; the request-ID prefix and
//!   the feature word 8-aligned in the block, for one-word loads and
//!   stores.
//!
//! It allocates nothing.

// A broken property is a panic, which the fuzz target reports.
#![allow(clippy::indexing_slicing, clippy::expect_used, clippy::panic)]

use crate::{
    Block, Error, MAX_CAPS, MAX_NAME, MAX_PIECE_BITS, MAX_PIECES, MAX_PREFIX, MAX_PREFIXES,
    MAX_RANGES, MIN_PIECE_BITS, PAGE, RANGE_LIMIT, Writer, is_name,
};

/// Decodes `data` and, if it is accepted, checks it (module docs).
/// Returns the refusal the input met, for the gate's kinds.
pub fn decode(data: &[u8]) -> Result<(), Error> {
    let b = Block::decode(data)?;

    // The round trip, octet for octet.
    let mut out = [0u8; PAGE];
    let w = b.encode(&mut out).expect("a decoded block re-encodes");
    assert!(w.len <= data.len(), "re-encoded past the input");
    assert_eq!(
        &out[..w.len],
        &data[..w.len],
        "the round trip changed octets"
    );
    assert!(
        data[w.len..].iter().all(|&o| o == 0),
        "the block's total length isn't its end"
    );
    assert_eq!(w.id_offset, b.id_offset(), "the ID record moved");
    assert_eq!(
        (w.request_prefix_offset, w.cpu_features_offset),
        (b.request_prefix_offset(), b.cpu_features_offset()),
        "a word written again moved"
    );

    // The values, through a fresh writer.
    let mut again = [0u8; PAGE];
    let mut fresh = Writer::new(&mut again);
    b.write_known(&mut fresh)
        .expect("a decoded block's values write");
    let n = fresh.finish().expect("and finish").len;
    let b2 = Block::decode(&again[..n]).expect("a written block decodes");
    assert_eq!(b2, b.known(), "the values changed");

    // The bounds.
    if let Some(c) = b.caps {
        assert!(c.len() <= MAX_CAPS);
        for (i, x) in c.iter().enumerate() {
            assert!(!x.name.is_empty() && x.name.len() <= MAX_NAME);
            assert!(is_name(x.name), "a name isn't a label");
            assert_ne!(x.address, 0);
            assert!(
                c.iter().skip(i + 1).all(|y| y.name != x.name),
                "a repeated name"
            );
        }
    }
    if let Some(u) = b.untyped {
        assert!(u.len() <= MAX_PIECES);
        for (_, p) in u.iter() {
            assert!((MIN_PIECE_BITS..=MAX_PIECE_BITS).contains(&p.bits));
        }
    }
    if let Some(r) = b.ranges {
        assert!((1..=MAX_RANGES).contains(&r.len()));
        for (i, x) in r.iter().enumerate() {
            assert!(x.size > 0 && (x.base | x.size).is_multiple_of(PAGE as u64));
            assert!(x.end() <= RANGE_LIMIT);
            for y in r.iter().skip(i + 1) {
                assert!(x.device <= y.device, "RAM after device memory");
                assert!(x.device != y.device || x.end() <= y.base, "out of order");
            }
        }
    }
    if let Some(n) = b.namespace {
        assert!((1..=MAX_PREFIXES).contains(&n.len()));
        for p in n.iter() {
            assert!(p.path.len() <= MAX_PREFIX && clean(p.path), "not clean");
        }
        assert!(n.iter().is_sorted_by(|x, y| x.path < y.path), "the order");
        // Each prefix has its capability, by a second way to it.
        let c = b.caps.expect("a prefix names one of CAPS");
        assert_eq!(b.prefixes().count(), n.len());
        for (p, address) in b.prefixes() {
            let at = c.iter().position(|x| x.address == address);
            assert!(at.is_some_and(|at| at <= p.cap.into()));
        }
    } else {
        assert_eq!(b.prefixes().count(), 0);
    }
    // Where the words lie, against the record itself.
    let words = [
        (b.request_prefix_offset(), b.request_prefix),
        (
            b.cpu_features_offset(),
            b.cpu_features.map(u64::to_le_bytes),
        ),
    ];
    for (at, want) in words {
        assert_eq!(at.is_some(), want.is_some());
        if let (Some(at), Some(want)) = (at, want) {
            assert!(at.is_multiple_of(8));
            assert_eq!(data[at..at + 8], want, "not the word's place");
        }
    }
    let s = b.self_;
    assert!(s.is_slot(s.first_free), "the first free slot isn't a slot");
    assert!(s.index(s.first_free).is_some_and(|i| i < s.slots()));
    Ok(())
}

/// Whether a path is in its one clean form, octet by octet: a second reading
/// of what [`is_clean_path`](crate::namespace::is_clean_path) says.
fn clean(path: &[u8]) -> bool {
    let root = path.iter().take_while(|c| **c == b'/').count();
    let mut name = 0; // the octets of the name so far
    let mut dots = 0; // how many of them are dots
    for (i, c) in path.iter().enumerate().skip(root) {
        match c {
            0 => return false,
            b'/' if name == 0 || (dots == name && dots <= 2) => return false,
            b'/' => (name, dots) = (0, 0),
            c => (name, dots) = (name + 1, dots + usize::from(*c == b'.')),
        }
        if i + 1 == path.len() && (name == 0 || (dots == name && dots <= 2)) {
            return false;
        }
    }
    matches!(root, 1 | 2)
}
