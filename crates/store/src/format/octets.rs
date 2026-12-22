// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fields at fixed places in a block, without a way to panic.
//!
//! Reading past the end gives zeros and writing past it does nothing. No
//! caller does either: each checks its bounds, or uses a constant offset
//! into an array it fits. The rule is there so that a mistake can't stop
//! the storage server.

/// `N` octets at `at`.
pub fn array<const N: usize>(from: &[u8], at: usize) -> [u8; N] {
    from.get(at..)
        .and_then(<[u8]>::first_chunk)
        .copied()
        .unwrap_or([0; N])
}

/// The octet at `at`.
pub fn u8_at(from: &[u8], at: usize) -> u8 {
    from.get(at).copied().unwrap_or(0)
}

/// The big-endian integer at `at`.
pub fn u16_at(from: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(array(from, at))
}

/// The big-endian integer at `at`.
pub fn u32_at(from: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(array(from, at))
}

/// The big-endian integer at `at`.
pub fn u64_at(from: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(array(from, at))
}

/// The octets `start..end`, or none if they aren't all there.
pub fn part(from: &[u8], start: usize, end: usize) -> &[u8] {
    from.get(start..end).unwrap_or(&[])
}

/// Whether the octets `start..end` are all there and all zero.
pub fn is_zero(from: &[u8], start: usize, end: usize) -> bool {
    from.get(start..end)
        .is_some_and(|o| o.iter().all(|&o| o == 0))
}

/// Writes `what` at `at`.
pub fn put(into: &mut [u8], at: usize, what: &[u8]) {
    if let Some(place) = at
        .checked_add(what.len())
        .and_then(|end| into.get_mut(at..end))
    {
        place.copy_from_slice(what);
    }
}

/// Makes the octets `start..end` zero.
pub fn clear(into: &mut [u8], start: usize, end: usize) {
    if let Some(place) = into.get_mut(start..end) {
        place.fill(0);
    }
}

/// Moves the octets `start..end` to `to`, over whatever is there.
pub fn shift(within: &mut [u8], start: usize, end: usize, to: usize) {
    let fits = start <= end
        && end <= within.len()
        && to
            .checked_add(end - start)
            .is_some_and(|e| e <= within.len());
    if fits {
        within.copy_within(start..end, to);
    }
}
