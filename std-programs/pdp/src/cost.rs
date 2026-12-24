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

/// What all callers together may use at once. **A caller is one bind grant,**
/// with all of its sessions. Past this, only those are let in that used less
/// than an equal part of it.
pub const ACCOUNT: Duration = Duration::from_secs(8);

/// All callers that used something get back one part in this many of the time
/// that passes, together and in equal parts. So those that ask the slowest
/// questions without end have half of the time, **however many they are,** and
/// the others have the rest.
pub const SHARE: u32 = 2;

/// What a caller is told to wait while the policies are read. Each of its tries
/// lets the server read one text more.
pub const READING: Duration = Duration::from_millis(100);

/// The most often that callers which have seen a newer tree (`min_epoch`) have
/// the replica look for a new root at once. A caller that was wrong is heard
/// again after this, and then each time after twice as long. Else its number
/// alone could keep the replica asking.
pub const NEWER: Duration = Duration::from_secs(1);

/// The longest that such a caller isn't heard.
pub const NEWER_MOST: Duration = Duration::from_secs(30);

/// How often the date is asked for. In between, the node's count goes on from
/// it.
pub const DATE: Duration = Duration::from_secs(10);

/// When it is asked for again, if there was none.
pub const DATE_AGAIN: Duration = Duration::from_secs(5);

/// How old a date may be. Then nobody knows the date, and a grant that ends
/// some day gives nothing.
pub const DATE_KEPT: Duration = Duration::from_secs(30);

/// How much faster than the node's count the true time may go: one part in this
/// many, as `aspis-time` has it.
pub const DRIFT: u32 = 10_000;
