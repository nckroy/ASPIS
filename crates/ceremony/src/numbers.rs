// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The numbers that must rise: a revocation list's (CRL's), and the generation
//! of a certificate authority or of the key that signs the tree.
//!
//! **They must rise even if the newest are lost with a disk.** Whoever saw a
//! higher one refuses a lower one, and two keys of one generation are a fork.
//! A realm that is repaired from an old copy knows neither the lists since
//! then nor an earlier repair. So the date counts too: it is there before
//! anything is signed, and needs nothing that may be lost.

use aspis_x509::UnixTime;

/// 2026-01-01. A clock that says less was never set.
const EARLIEST: i64 = 1_767_225_600;

/// The next number of a session that comes after the founding, whose own
/// numbers are 1. It is the highest of:
///
/// - one more than each number that is `known`, wherever it was found;
/// - one more than `epoch`, so that numbers and epochs rise together;
/// - the minutes since 1970, if the date is known and not before 2026;
/// - what a person `typed`, who may know of a number that nothing here shows.
///
/// It fits the 32 bits of a generation for 8,000 years, if what is given does.
pub fn next(known: &[u64], epoch: u64, date: Option<UnixTime>, typed: Option<u64>) -> u64 {
    let minutes = date
        .map(UnixTime::seconds)
        .filter(|seconds| *seconds >= EARLIEST)
        .and_then(|seconds| u64::try_from(seconds / 60).ok());
    let known = known.iter().chain([&epoch]);
    known
        .map(|number| number.saturating_add(1))
        .chain(minutes)
        .chain(typed)
        .max()
        .unwrap_or(1)
}
