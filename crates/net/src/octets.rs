// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reading and writing fields without indexing.

use core::net::Ipv6Addr;

/// The `N` octets at `at`.
pub(crate) fn array<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..)?.first_chunk().copied()
}

/// The octet at `at`.
pub(crate) fn u8_at(b: &[u8], at: usize) -> Option<u8> {
    b.get(at).copied()
}

/// The big-endian integer at `at`.
pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    array(b, at).map(u16::from_be_bytes)
}

/// The big-endian integer at `at`.
pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    array(b, at).map(u32::from_be_bytes)
}

/// The IPv6 address at `at`.
pub(crate) fn ip_at(b: &[u8], at: usize) -> Option<Ipv6Addr> {
    array::<16>(b, at).map(Ipv6Addr::from)
}

/// Writes octets one after the other, and stops at the buffer's end.
pub(crate) struct Writer<'b> {
    /// What isn't written yet.
    pub(crate) rest: &'b mut [u8],
}

impl Writer<'_> {
    pub(crate) fn put(&mut self, octets: &[u8]) -> Option<()> {
        let rest = core::mem::take(&mut self.rest);
        let (place, rest) = rest.split_at_mut_checked(octets.len())?;
        place.copy_from_slice(octets);
        self.rest = rest;
        Some(())
    }
}
