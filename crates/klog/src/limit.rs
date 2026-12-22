// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much a holder of the log ring's write right may write (C19a; ADR
//! 0042, rule 3; kernel specification, "The log ring"): [`BURST`] octets of
//! the ring at once, and then [`RATE`] octets a second, so a noisy server
//! can't flood out the kernel's own records.
//!
//! **One time a bucket.** A token bucket is kept as one time, in counts of
//! the kernel's clock, as the generic cell rate algorithm does: the time at
//! which the bucket is full again. A bucket whose time has passed is full.
//! A record moves the time on by what its octets take at [`RATE`], and is
//! refused if that would put it more than a whole [`BURST`] ahead of now.
//! So the kernel holds one word for each bucket, and nothing runs to refill
//! them.
//!
//! **Buckets.** A capability's badge picks its bucket ([`bucket`]), so
//! every copy of a badged capability draws on one: copying gives no more
//! room. Two badges [`BUCKETS`] apart share one too.
//!
//! No input overflows: the sums are 128 bits wide, and a time past the
//! clock's end is the clock's end.

/// The octets of the ring a full bucket holds.
pub const BURST: u64 = 8 * 1024;
/// The octets a second that refill it.
pub const RATE: u64 = 1024;
/// How many buckets there are.
pub const BUCKETS: usize = 128;

/// A record over the limit, which isn't written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Busy;

/// The bucket of a capability with this badge.
pub const fn bucket(badge: u64) -> usize {
    (badge % BUCKETS as u64) as usize
}

/// How many counts `octets` take at [`RATE`], of a clock of `frequency`
/// counts a second, rounded up, so a holder never gets more than its rate.
const fn counts(octets: u64, frequency: u64) -> u128 {
    // A clock that doesn't count would refuse nothing.
    let f = if frequency == 0 { 1 } else { frequency };
    (octets as u128 * f as u128).div_ceil(RATE as u128)
}

/// Takes `octets` at the time `now` from the bucket that is full again at
/// `full_at`, 0 for one never used: the time it is then full again, or
/// [`Busy`] with nothing taken.
pub fn take(full_at: u64, now: u64, frequency: u64, octets: u64) -> Result<u64, Busy> {
    let from = if full_at > now { full_at } else { now };
    let next = u128::from(from) + counts(octets, frequency);
    if next - u128::from(now) > counts(BURST, frequency) {
        return Err(Busy);
    }
    Ok(u64::try_from(next).unwrap_or(u64::MAX))
}
