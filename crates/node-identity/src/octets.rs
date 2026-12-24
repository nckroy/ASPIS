// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Arrays on the wire, and encoding.

use alloc::vec::Vec;

use idl_rt::{
    view::{Array, Bytes, Seq},
    wire::{EncodeError, Writer},
};

/// The octets of an `array<u8, N>`.
pub(crate) fn from_array<const M: usize, const N: u32>(array: &Array<'_, u8, N>) -> [u8; M] {
    const { assert!(M == N as usize) };
    let mut out = [0; M];
    for (to, from) in out.iter_mut().zip(array.iter()) {
        *to = from;
    }
    out
}

/// An array to encode.
pub(crate) fn array<const N: u32>(octets: &[u8]) -> Array<'_, u8, N> {
    Array(Seq::from(octets))
}

/// Octets to encode.
pub(crate) fn bytes(octets: &[u8]) -> Bytes<'_> {
    Bytes::from(octets)
}

/// What `f` writes, or None if a value is out of its bounds.
pub(crate) fn encode(f: impl Fn(&mut Writer<'_>) -> Result<(), EncodeError>) -> Option<Vec<u8>> {
    let mut measured = Writer::measure();
    f(&mut measured).ok()?;
    let mut out = alloc::vec![0; measured.len()];
    f(&mut Writer::new(&mut out)).ok()?;
    Some(out)
}
