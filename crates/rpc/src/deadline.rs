// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A call's time between two nodes, in nanoseconds (ADR 0071, rule 7;
//! docs/design/call-language.md, "What network servers translate").
//!
//! The caller's node sends how long the server's node has, and takes the way
//! there and back off first. A deadline as an absolute count means nothing on
//! another node.
//!
//! The numbers here are Claude's defaults. The first of them departs from
//! rule 7, which takes the whole round trip off: an edit is proposed.

use core::num::NonZeroU64;

const SECOND: u64 = 1_000_000_000;

/// What a call without a deadline gets (ADR 0071, rule 7).
pub const DEFAULT: u64 = 30 * SECOND;

/// The longest that the server's node runs a call, whatever its caller asks.
/// Past it, the answer is `indeterminate`.
pub const LONGEST: u64 = 60 * SECOND;

/// What the caller's node sends of the `left` nanoseconds that a call has,
/// over a connection whose smoothed round trip takes `round_trip`: what is
/// left without the round trip, **which counts for at most half of it.** A
/// round trip that was measured while a node was busy could otherwise refuse
/// a call that would have worked.
///
/// None if the deadline has passed. Otherwise something is always left.
pub fn to_send(left: u64, round_trip: u64) -> Option<NonZeroU64> {
    NonZeroU64::new(left.saturating_sub(round_trip.min(left / 2)))
}

/// How long the server's node runs a call that came with `remaining`
/// nanoseconds: that, but at most [`LONGEST`]. It takes nothing off, since
/// the caller's node has.
pub fn to_run(remaining: NonZeroU64) -> u64 {
    remaining.get().min(LONGEST)
}
