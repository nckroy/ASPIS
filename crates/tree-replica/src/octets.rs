// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The bindings' arrays as arrays, and the realm's record.

use aspis_object_id::ObjectId;
use aspis_tree::{
    Key,
    record::{self, Entry},
};
use idl_rt::view::Array;

/// The octets of an `array<u8, N>`.
pub(crate) fn from_array<const M: usize, const N: u32>(array: &Array<'_, u8, N>) -> [u8; M] {
    const { assert!(M == N as usize) };
    let mut out = [0; M];
    for (to, from) in out.iter_mut().zip(array.iter()) {
        *to = from;
    }
    out
}

/// How long the realm lets a node go on without a confirmation, in seconds,
/// by the octets of its own record. `None` if they aren't this realm's record.
pub(crate) fn staleness_s(octets: &[u8], realm: &ObjectId, domain: &str) -> Option<u32> {
    match record::check(&Key::Realm.path(), octets) {
        Ok(Entry::Realm(r)) if r.realm == realm.octets() && *r.domain == *domain => {
            Some(r.staleness_s)
        }
        _ => None,
    }
}
