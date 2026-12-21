// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The initial image's `fuzz-plan` entry: what a run does. The host writes
//! it and `fuzz-root` reads it. So a new seed, a program to replay or a
//! step of a shrink costs one new `initfs.img` and no build.
//!
//! The octets are [`HEADER_BYTES`] of little-endian words, then the
//! shrink's history, then the programs listed. This is an internal format
//! of test builds, so it has no grammar (ADR 0013).
//!
//! | Word | Holds |
//! |---|---|
//! | 0 | [`MAGIC`] |
//! | 1 | The seed |
//! | 2 | The first program's index |
//! | 3 | The most programs to run; 0 for no limit |
//! | 4 | How long to run, in seconds; 0 for no limit |
//! | 5 | The audit spacing ([`crate::exec::Audit`]) |
//! | 6 | How many programs pass between two full audits |
//! | 7 | Flags: bit 0, check the fuzzer itself first ([`Plan::checks`]); bit 1, shrink ([`Plan::shrink`]) |
//! | 8 | 0 |
//! | 9 | The history's length, in entries of 4 octets |
//! | 10 | How many programs are listed |
//! | 11 | 0 |
//!
//! **Which programs run** ([`Plan::source`]):
//!
//! - none listed: program `i` of the run is the one [`crate::generate`]
//!   makes from the seed and index `first + i`;
//! - some listed: they run in turn, again and again, as indices `first`,
//!   `first + 1` and on: a replay, or a run of regressions;
//! - a shrink: one is listed, the program that failed. Program `i` of the
//!   run is the shrinker's proposal number `first + i` ([`Shrinking`]).
//!
//! A listed program is 4 octets of length, then its octets.

use crate::program::{MAX_BYTES, Program};
use crate::shrink::Shrinker;

/// The entry's name in the initial image.
pub const ENTRY: &str = "fuzz-plan";
/// "FUZZPLN" and the format's version.
pub const MAGIC: u64 = u64::from_le_bytes(*b"FUZZPLN2");
/// The octets before the history.
pub const HEADER_BYTES: usize = 96;
/// The most entries of a shrink's history: how many proposals it has kept.
pub const MAX_KEPT: usize = 512;
/// The most programs a plan lists.
pub const MAX_LISTED: usize = 8;
/// The most octets of a plan.
pub const MAX_PLAN: usize = HEADER_BYTES + 4 * MAX_KEPT + MAX_LISTED * (4 + MAX_BYTES);

/// An executor has every 8th of its calls audited: ADR 0068, rule 11's
/// spacing for three of a night's four seeds. Changing it needs an edit to
/// that rule.
pub const SPACING: u64 = 8;
/// Every 16th program ends with a full audit. An estimate until a CI
/// runner has measured what a full audit costs there.
pub const FULL_EVERY: u64 = 16;
/// The index the supervisor reports for a program that is none of the
/// run's: its self-checks and its warm-up program. A finding there names no
/// program, and the host files it as one outside the run's programs.
pub const OUTSIDE: u64 = u64::MAX;

const CHECKS: u64 = 1;
const SHRINK: u64 = 2;

/// A run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan<'a> {
    pub seed: u64,
    pub first: u64,
    /// 0 for no limit.
    pub programs: u64,
    /// 0 for no limit.
    pub seconds: u64,
    pub spacing: u64,
    pub full_every: u64,
    /// Whether the supervisor first checks the fuzzer itself: the sandbox
    /// holds against every CNode call, and a worker's panic is heard.
    pub checks: bool,
    /// Whether the run tries a shrinker's proposals for the one program
    /// listed.
    pub shrink: bool,
    /// The shrink's history: for each proposal it kept, how many it passed
    /// over first. 4 octets each.
    pub kept: &'a [u8],
    /// The programs listed, each 4 octets of length and then its octets.
    pub listed: &'a [u8],
}

impl Default for Plan<'_> {
    fn default() -> Self {
        Plan {
            seed: 0,
            first: 0,
            programs: 0,
            seconds: 0,
            spacing: SPACING,
            full_every: FULL_EVERY,
            checks: false,
            shrink: false,
            kept: &[],
            listed: &[],
        }
    }
}

/// Why octets aren't a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// They are too few, too many, or another version's.
    Format,
    /// The run would never end.
    Endless,
}

/// Where a run's programs come from (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Generated,
    Listed,
    Shrink,
}

fn words<const N: usize>(b: &[u8]) -> impl Iterator<Item = u64> + '_ {
    b.as_chunks::<N>()
        .0
        .iter()
        .map(|w| w.iter().rev().fold(0, |a, o| a << 8 | u64::from(*o)))
}

impl<'a> Plan<'a> {
    pub fn header(&self) -> [u8; HEADER_BYTES] {
        let flags = if self.checks { CHECKS } else { 0 } | if self.shrink { SHRINK } else { 0 };
        let words = [
            MAGIC,
            self.seed,
            self.first,
            self.programs,
            self.seconds,
            self.spacing,
            self.full_every,
            flags,
            0,
            (self.kept.len() / 4) as u64,
            self.listed_count() as u64,
            0,
        ];
        let mut b = [0; HEADER_BYTES];
        for (to, w) in b.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *to = w.to_le_bytes();
        }
        b
    }

    pub fn decode(b: &'a [u8]) -> Result<Plan<'a>, Bad> {
        let (h, rest) = b.split_first_chunk::<HEADER_BYTES>().ok_or(Bad::Format)?;
        let mut w = words::<8>(h);
        let mut next = || w.next().unwrap_or(0);
        if next() != MAGIC || b.len() > MAX_PLAN {
            return Err(Bad::Format);
        }
        let (seed, first, programs, seconds, spacing, full_every) =
            (next(), next(), next(), next(), next(), next());
        let flags = next();
        let zero = next();
        let kept = usize::try_from(next()).map_err(|_| Bad::Format)?;
        let count = next();
        if flags & !(CHECKS | SHRINK) != 0 || kept > MAX_KEPT || zero | next() != 0 {
            return Err(Bad::Format);
        }
        let (kept, listed) = rest.split_at_checked(4 * kept).ok_or(Bad::Format)?;
        let p = Plan {
            seed,
            first,
            programs,
            seconds,
            spacing,
            full_every,
            checks: flags & CHECKS != 0,
            shrink: flags & SHRINK != 0,
            kept,
            listed,
        };
        if p.listed_count() as u64 != count || p.lengths().any(|n| n.is_none()) {
            return Err(Bad::Format);
        }
        if p.shrink && count != 1 {
            return Err(Bad::Format);
        }
        if p.programs == 0 && p.seconds == 0 {
            return Err(Bad::Endless);
        }
        Ok(p)
    }

    /// Each listed program's length, None for one that runs past the end
    /// or is too long.
    fn lengths(&self) -> impl Iterator<Item = Option<usize>> + '_ {
        let mut rest = self.listed;
        core::iter::from_fn(move || {
            let (n, after) = rest.split_first_chunk::<4>()?;
            let n = u32::from_le_bytes(*n) as usize;
            match after.get(..n).filter(|_| n <= MAX_BYTES) {
                Some(_) => {
                    rest = after.get(n..).unwrap_or(&[]);
                    Some(Some(n))
                }
                None => {
                    rest = &[];
                    Some(None)
                }
            }
        })
    }

    /// How many programs are listed.
    pub fn listed_count(&self) -> usize {
        self.lengths().count()
    }

    /// Listed program `i`'s octets.
    pub fn listed(&self, i: usize) -> Option<&'a [u8]> {
        let mut rest = self.listed;
        for _ in 0..i {
            let (n, after) = rest.split_first_chunk::<4>()?;
            rest = after.get(u32::from_le_bytes(*n) as usize..)?;
        }
        let (n, after) = rest.split_first_chunk::<4>()?;
        after.get(..u32::from_le_bytes(*n) as usize)
    }

    /// Where the run's programs come from (module docs).
    pub fn source(&self) -> Source {
        match (self.shrink, self.listed.is_empty()) {
            (true, _) => Source::Shrink,
            (false, true) => Source::Generated,
            (false, false) => Source::Listed,
        }
    }

    /// The history's entries.
    pub fn kept(&self) -> impl Iterator<Item = u64> + 'a {
        words::<4>(self.kept)
    }
}

/// Appends `p`'s octets to `listed`, as a plan lists them.
pub fn list(listed: &mut [u8], at: usize, p: &Program) -> Option<usize> {
    let n = p.encoded_len();
    let to = listed.get_mut(at..at + 4 + n)?;
    let (len, octets) = to.split_at_mut(4);
    len.copy_from_slice(&(n as u32).to_le_bytes());
    p.encode(octets)?;
    Some(at + 4 + n)
}

/// A shrink's proposals as a plan names them: a shrinker from the program
/// that failed, moved through the history; then the run passes over
/// `first` proposals (module docs). The host's and the guest's agree, proposal for
/// proposal.
pub struct Shrinking {
    pub shrinker: Shrinker,
}

impl Shrinking {
    /// The shrinker that `kept` leaves, from `failed`.
    pub fn new(failed: Program, kept: impl Iterator<Item = u64>) -> Shrinking {
        let mut s = Shrinker::new(failed);
        for n in kept {
            for _ in 0..=n {
                let _ = s.propose();
            }
            s.keep();
        }
        Shrinking { shrinker: s }
    }

    /// Passes over `n` proposals; false if there were fewer.
    pub fn pass_over(&mut self, n: u64) -> bool {
        (0..n).all(|_| self.shrinker.propose().is_some())
    }
}
