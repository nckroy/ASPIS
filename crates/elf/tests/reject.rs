// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each refusal of the policy, from a hand-changed program
//! ([`aspis_elf::refusals`], which the fuzz gate also takes as seeds),
//! and every [`Error`] reached (kernel specification K79, K66).

use std::collections::BTreeSet;

use aspis_elf::writer::{Writer, layout};
use aspis_elf::*;

#[test]
fn every_refusal() {
    let mut seen = BTreeSet::new();
    for r in refusals::refusals() {
        assert_eq!(plan(&r.file).err(), Some(r.want), "{}", r.what);
        assert_eq!(fuzz::load_plan(&r.file).err(), Some(r.want), "{}", r.what);
        seen.insert(r.want.name());
    }

    // Every refusal of plan is reached; place's own refusals are the
    // other test file's.
    let all: BTreeSet<&str> = Error::ALL.iter().map(|e| e.name()).collect();
    let missing: Vec<_> = all
        .difference(&seen)
        .filter(|n| **n != Error::Destination.name())
        .collect();
    assert!(missing.is_empty(), "never reached: {missing:?}");
}

/// Every variant has its own name, and `ALL` lists each once.
#[test]
fn error_names() {
    let names: BTreeSet<&str> = Error::ALL.iter().map(|e| e.name()).collect();
    assert_eq!(names.len(), Error::ALL.len());
    for e in Error::ALL {
        assert_eq!(e.to_string(), e.name());
        assert!(
            e.name()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        );
    }
}

/// Mutating every octet of the canonical program's headers, dynamic
/// table and relocation table never panics, and every accepted mutant
/// passes the fuzz entry's checks.
#[test]
fn single_octet_mutations() {
    let w = Writer::program();
    let good = w.build();
    let headers = 0..(layout::PHOFF + 8 * 56) as usize;
    let rela = layout::RELA as usize..layout::RELA as usize + 4 * 24;
    let dynamic = layout::DYNAMIC as usize..layout::DYNAMIC as usize + 7 * 16;
    for i in headers.chain(rela).chain(dynamic) {
        for v in [0u8, 1, 0x7f, 0x80, 0xff, good[i] ^ 0x10] {
            let mut f = good.clone();
            f[i] = v;
            let _ = fuzz::load_plan(&f);
        }
    }
}
