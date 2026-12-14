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
//!   slot of the root.
//!
//! It allocates nothing.

// A broken property is a panic, which the fuzz target reports.
#![allow(clippy::indexing_slicing, clippy::expect_used, clippy::panic)]

use crate::{
    Block, Error, MAX_CAPS, MAX_NAME, MAX_PIECE_BITS, MAX_PIECES, MIN_PIECE_BITS, PAGE, Writer,
    is_name,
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
    let s = b.self_;
    assert!(s.is_slot(s.first_free), "the first free slot isn't a slot");
    assert!(s.index(s.first_free).is_some_and(|i| i < s.slots()));
    Ok(())
}
