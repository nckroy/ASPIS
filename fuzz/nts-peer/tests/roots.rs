// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The three roots of the boot tests' time servers, whose files are in
//! `programs/network-time/roots`.
//!
//! `ASPIS_WRITE_ROOTS=1 cargo test --manifest-path fuzz/Cargo.toml -p nts-peer
//! --test roots` writes them again.

use std::collections::BTreeMap;
use std::fs;

use aspis_public_cert::servers::AGREE_ROOTS;
use nts_peer::list::{self, SERVERS};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../programs/network-time/roots"
);

/// They are what `issue::root` makes with the test key.
#[test]
fn the_files_are_ours() {
    let write = std::env::var_os("ASPIS_WRITE_ROOTS").is_some();
    let made = list::roots();
    for (file, octets) in &made {
        let path = format!("{DIR}/{file}");
        if write {
            fs::write(&path, octets).unwrap();
        }
        let there = fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert!(there == *octets, "{file} isn't what issue::root makes");
    }
    // The list has each of them, and nothing else.
    for s in &SERVERS {
        let root = s.root.certificate();
        assert!(made.iter().any(|m| m.1 == root), "{}", s.name);
    }
}

/// Whichever two servers are missing, the other three have two roots.
#[test]
fn any_two_may_be_missing() {
    let mut roots = BTreeMap::new();
    for s in &SERVERS {
        *roots.entry(s.root.name()).or_insert(0) += 1;
    }
    let mut each: Vec<i32> = roots.into_values().collect();
    each.sort_unstable();
    assert_eq!(each, [1, 2, 2]);
    assert_eq!(AGREE_ROOTS, 2);
}
