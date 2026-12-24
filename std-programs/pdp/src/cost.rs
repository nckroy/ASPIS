// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a call and a caller may cost (ADR 0092, proposed, rule 12), all in one
//! place.
//!
//! One thread decides for everybody, and Cedar can't be stopped inside one
//! policy. So the clock is looked at between two pieces of work
//! ([`Piece`](crate::look::Piece)), and whatever is over its time ends there.
//! **What a caller then hears is an error, which means no,** and never a permit
//! or a shortened answer.
//!
//! These are the wall clock's times. A slow machine decides less in the same
//! time, and says "too much" more often. It never says yes for it.

use core::time::Duration;

/// One question alone: a call of `evaluate`, or a batch with one question. A
/// page of a search has it too, if not even one of its places was looked at.
pub const QUESTION: Duration = Duration::from_secs(4);

/// A batch of two or more questions, all together. **After this its caller asks
/// half as many at once,** down to one, which then has [`QUESTION`]. So the
/// halving ends, after at most six times.
pub const BATCH: Duration = Duration::from_secs(2);

/// A page of a search ends after this, with what it has. Its token goes on from
/// there.
pub const PAGE: Duration = Duration::from_secs(2);

/// Principals, or actions, that one page of a search decides about.
pub const PAGE_PLACES: usize = 64;

/// Records of principals and groups that one piece of a subject search reads.
pub const SEARCHED: usize = 256;

/// Pairs of templates whose comparison is kept. Then all are forgotten.
pub const PAIRS: usize = 256;

/// What a caller may use at once. **A caller is one bind grant,** with all of
/// its sessions.
pub const ACCOUNT: Duration = Duration::from_secs(8);

/// A caller's account gets back one part in this many of the time that passes,
/// up to [`ACCOUNT`]. So a caller that asks without end has half of the time,
/// and the others have the rest.
pub const SHARE: u32 = 2;
