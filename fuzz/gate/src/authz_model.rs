// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service's stored forms: a second reader (C30a), which
//! [`crate::authz_targets`] holds `aspis-authz` to.
//!
//! It is written from the tables at the start of `crates/authz/src/state.rs`
//! and `log.rs`, slow and plain. It takes nothing from any ASPIS crate. What
//! an octet string of another record is, a root's body or a part of an entry,
//! is a grammar's to say, and the tree's hashes are [`crate::tree_model`]'s,
//! which is written from ADR 0084 alone.

use crate::tree_model::{self, Body, Digest};

/// The lengths of the state's header, a link, an entry's fields and a row.
pub const HEADER: usize = 840;
/// Where its hash is, and what the log's shares have used.
const HASH: usize = 808;
const SHARES: usize = 760;
pub const LINK: usize = 128;
pub const HEAD: usize = 48;
pub const ROW: usize = 80;

/// The slots of nodes, the octets of a segment, those of the public files,
/// and the branches that may wait.
const NODES: u64 = 32_768;
const SEGMENT: u64 = 512 * 1024;
const PUBLIC: u64 = 256 * 1024;
const SWEEPS: u64 = 1_024;

/// Whether a grammar takes octets as this rule.
pub type Takes<'a> = &'a dyn Fn(&str, &[u8]) -> bool;

/// The `len` octets at `at`, as a number.
fn number(octets: &[u8], at: usize, len: usize) -> u64 {
    octets[at..at + len]
        .iter()
        .fold(0, |n, o| n << 8 | u64::from(*o))
}

fn zeros(octets: &[u8]) -> bool {
    octets.iter().all(|o| *o == 0)
}

/// The hash that a header with these fields has.
pub fn header_hash(header: &[u8; HEADER]) -> Digest {
    let covered = [b"aspis.authz.state/1", &[0][..], &header[..HASH]].concat();
    libcrux_sha3::sha256(&covered)
}

/// What a header is: one of a node without a realm, with one, or with one on
/// a restored disk; or of another format; or damaged.
pub fn header(h: &[u8; HEADER], takes: Takes<'_>) -> &'static str {
    if h[..8] != *b"ASPISAZS" {
        return "damaged";
    }
    if h[8..10] != [0, 1] {
        return "format";
    }
    let whole = h[HASH..] == header_hash(h) && zeros(&h[11..16]);
    match h[10] {
        1 if whole && zeros(&h[272..HASH]) => "no-realm",
        2 if whole && is_realm(h, takes) => "realm",
        3 if whole && is_realm(h, takes) => "restored",
        _ => "damaged",
    }
}

fn is_realm(h: &[u8; HEADER], takes: Takes<'_>) -> bool {
    let length = number(h, 552, 2) as usize;
    if length > 205 || !zeros(&h[554 + length..SHARES]) {
        return false;
    }
    let octets = &h[554..554 + length];
    if !takes("root-body", octets) {
        return false;
    }
    let (body, _) = Body::read(octets);
    let tree = match h[352] {
        0 if zeros(&h[360..400]) => tree_model::Tree::new(Vec::new()).root(),
        1 => h[360..392].try_into().expect("32 octets"),
        _ => return false,
    };
    let (made, newest, folded) = (number(h, 400, 8), number(h, 408, 8), number(h, 448, 8));
    let files = (488..552).step_by(8).all(|at| {
        let (first, length) = (number(h, at, 4), number(h, at + 4, 4));
        first + length <= PUBLIC && (length > 0 || first == 0)
    });
    number(h, 272, 4) <= SWEEPS
        && zeros(&h[276..280])
        && body.realm == h[280..312]
        && zeros(&h[353..360])
        && body.tree == tree
        && number(h, 392, 8) < NODES
        && folded < made
        && made <= newest
        && (folded == 0) == zeros(&h[456..488])
        && !zeros(&h[416..448])
        && (made < newest || body.audit == h[416..448])
        && files
}

/// Everything that is wrong with the octets before an entry's parts, or with
/// the same fields of a link. `number` is where its number is.
fn faults(octets: &[u8], at: usize) -> Vec<&'static str> {
    let mut out = Vec::new();
    if octets[0] != 1 {
        out.push("version");
    }
    if !(1..=5).contains(&octets[1]) {
        out.push("kind");
    }
    let (who, what) = (number(octets, 2, 2), number(octets, 4, 4));
    if who == 0 || what == 0 || what > SEGMENT || number(octets, at, 8) == 0 {
        out.push("field");
    }
    out
}

/// Everything that is wrong with a stored link.
pub fn link_faults(link: &[u8; LINK]) -> Vec<&'static str> {
    let mut out = faults(link, 16);
    let (who, what) = (number(link, 2, 2), number(link, 4, 4));
    let end = number(link, 8, 4) + HEAD as u64 + what + who;
    if end > SEGMENT || number(link, 24, 8) == 0 || !zeros(&link[12..16]) {
        out.push("field");
    }
    out
}

/// The hash that a link has after the one before it.
pub fn link_hash(link: &[u8; LINK], previous: &Digest) -> Digest {
    let part = |at: usize| -> Digest { link[at..at + 32].try_into().expect("32 octets") };
    let parts = [&part(32), &part(64)];
    tree_model::audit_link(link[1], number(link, 16, 8), previous, parts)
}

/// Everything that is wrong with an entry of the log.
pub fn entry_faults(entry: &[u8], takes: Takes<'_>) -> Vec<&'static str> {
    if entry.len() < HEAD {
        return vec!["length"];
    }
    let mut out = faults(entry, 8);
    let Some((what, who)) = parts(entry) else {
        out.push("length");
        return out;
    };
    // The kind is the number of *what*'s arm.
    if !takes("t-what", what) || !takes("t-who", who) || number(what, 0, 2) != u64::from(entry[1]) {
        out.push("part");
    }
    out
}

/// The two parts of an entry, if they use up its octets.
pub fn parts(entry: &[u8]) -> Option<(&[u8], &[u8])> {
    let (who, what) = (number(entry, 2, 2), number(entry, 4, 4));
    let parts = &entry[HEAD..];
    (parts.len() as u64 == what + who).then(|| parts.split_at(what as usize))
}

/// Everything that is wrong with a row of the table of segments, or `None` if
/// it is a free one.
pub fn row_faults(row: &[u8; ROW]) -> Option<Vec<&'static str>> {
    if zeros(row) {
        return None;
    }
    let mut out = Vec::new();
    if row[0] != 1 {
        out.push("version");
    }
    let dates = match row[1] {
        1 | 3 => true,
        2 => zeros(&row[24..40]),
        _ => false,
    };
    let (octets, first, last) = (number(row, 4, 4), number(row, 8, 8), number(row, 16, 8));
    let sound = dates
        && zeros(&row[2..4])
        && zeros(&row[72..])
        && (1..=SEGMENT).contains(&octets)
        && first > 0
        && first <= last;
    if !sound {
        out.push("field");
    }
    Some(out)
}
