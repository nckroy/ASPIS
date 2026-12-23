// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The secret key of hash maps, which the program draws at its start. There
//! are no other random octets here: a program gets those from
//! `aspis-random` (ADR 0076, rule 8).

use crate::sys::pal::glue::__aspis_std_hash_key;

pub fn fill_bytes(_: &mut [u8]) {
    panic!("ASPIS's std gives no random octets: aspis-random does");
}

/// The process's one key. `RandomState` counts it up for each map.
pub fn hashmap_random_keys() -> (u64, u64) {
    (__aspis_std_hash_key(0), __aspis_std_hash_key(1))
}
