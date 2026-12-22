// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fixed layouts, read and written without an index.

/// The parts one after another in `N` octets, with zeros after them. Every
/// caller's parts fit; octets past `N` would be left out.
pub(crate) fn join<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut out = [0; N];
    for (to, from) in out.iter_mut().zip(parts.iter().copied().flatten()) {
        *to = *from;
    }
    out
}

/// Takes the next `N` octets of `rest`, or gives `None` if it is shorter.
pub(crate) fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>()?;
    *rest = tail;
    Some(*head)
}

/// Whether every octet is 0.
pub(crate) fn zeros(octets: &[u8]) -> bool {
    octets.iter().all(|&o| o == 0)
}
