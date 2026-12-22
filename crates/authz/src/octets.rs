// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fixed layouts, read and written without an index.

use aspis_crypto::hash::Sha3_256;
use aspis_tree::Hash;
use idl_rt::view::{Array, Seq};

/// Takes the next `N` octets of `rest`, or gives `None` if it is shorter.
pub(crate) fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*head)
}

pub(crate) fn take_u32(rest: &mut &[u8]) -> Option<u32> {
    take(rest).map(u32::from_be_bytes)
}

pub(crate) fn take_u64(rest: &mut &[u8]) -> Option<u64> {
    take(rest).map(u64::from_be_bytes)
}

pub(crate) fn take_hash(rest: &mut &[u8]) -> Option<Hash> {
    take(rest).map(Hash::from_octets)
}

/// Takes `N` octets that must be 0.
pub(crate) fn take_zeros<const N: usize>(rest: &mut &[u8]) -> Option<()> {
    (take::<N>(rest)? == [0; N]).then_some(())
}

/// The octets at the start of `N`, with zeros after them. What doesn't fit is
/// left out, and every caller's octets fit.
pub(crate) fn padded<const N: usize>(octets: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    for (to, from) in out.iter_mut().zip(octets) {
        *to = *from;
    }
    out
}

/// The hash of a part of the state. The label keeps it apart from every other
/// use of SHA3-256 in ASPIS.
pub(crate) fn state_hash(part: u8, octets: &[&[u8]]) -> Hash {
    let mut hash = Sha3_256::new();
    hash.update(b"aspis.authz.state/1");
    hash.update(&[part]);
    for octets in octets {
        hash.update(octets);
    }
    Hash::from_octets(hash.finalize())
}

/// Octets as the bindings' `array<u8, N>`.
pub(crate) fn array<const N: u32>(octets: &[u8]) -> Array<'_, u8, N> {
    Array(Seq::from(octets))
}

/// The octets of an `array<u8, N>`.
pub(crate) fn from_array<const M: usize, const N: u32>(array: &Array<'_, u8, N>) -> [u8; M] {
    const { assert!(M == N as usize) };
    let mut out = [0; M];
    for (to, from) in out.iter_mut().zip(array.iter()) {
        *to = from;
    }
    out
}
