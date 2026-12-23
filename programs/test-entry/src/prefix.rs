// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Looks at the prefix of its own request IDs (C21; ADR 0071, rule 3): a
//! process that starts before the entropy service's gate is open has the tag
//! and a number, and any other has random octets. `PREFIX` says which this
//! one should have.

use aspis_startup_block::SPAWN_TAG;

use crate::{Process, stay};

/// Whether the process's prefix is one with a number.
pub fn is_tagged() -> bool {
    match aspis_rt::id::request_prefix() {
        Some(prefix) => prefix.starts_with(&SPAWN_TAG),
        None => panic!("no prefix"),
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let is = if is_tagged() { "tagged" } else { "random" };
    assert_eq!(is, p.text("PREFIX"), "the request IDs' prefix");
    say!(p, "its request prefix is {is}");
    p.ready();
    stay()
}
