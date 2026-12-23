// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the servers agree on (ADR 0088, rule 11).
//!
//! Each answer is a span: the time at one moment was no earlier than this and
//! no later than that. **They agree on the times that lie in the answers of
//! [`AGREE`] servers at least, which [`AGREE_ROOTS`] roots at least vouch
//! for.** That is three of the five on the list, and never most of those
//! that answered, so whoever blocks the honest ones gains nothing.
//!
//! All answers are moved to the moment of the oldest one. So if the machine
//! stood still in the middle of a round, the time service sees that and
//! refuses (`clock_moved`).
//!
//! **If two groups agree on different times, the result covers both.** Two
//! groups of three of five share a server, whose answer has both. So the
//! result is no wider than that answer, and the true time is in it as long
//! as three honest servers are among those asked.
//!
//! **What two servers that lie can do:** agree with each other inside the
//! answer of one honest server, before the others are asked. That moves the
//! result by less than that answer's width, [`WIDEST`].

use aspis_public_cert::servers::{AGREE, AGREE_ROOTS, COUNT, Server};
use aspis_time::clock::{OLDEST_AGREED, WIDEST_AGREED};

use crate::drift;
use crate::ntp::MAX_DISTANCE;
use crate::round::{MAX_TRIP, ROUND};

/// What each answer is widened by on both sides, for what a program loses
/// between a packet's arrival and its look at the count.
pub const MARGIN: u64 = 50_000_000;

/// The widest that a result can be, in nanoseconds: one answer's way there
/// and back, the server's own distance and the margin on both sides, and the
/// count's drift in a round.
pub const WIDEST: u64 = MAX_TRIP + 2 * (MAX_DISTANCE + MARGIN + drift(ROUND));

// The time service takes an uncertainty of a second, so half of the width
// has to fit, with a nanosecond of rounding. And a round is over before its
// oldest answer is too old.
const _: () = assert!(WIDEST.div_ceil(2) < WIDEST_AGREED && ROUND < OLDEST_AGREED);
// Two groups that agree share a server.
const _: () = assert!(2 * AGREE > COUNT);

/// What one server says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Its place in the list.
    pub server: usize,
    /// The time at `at` was no earlier than this, and no later than
    /// `latest`.
    pub earliest: i128,
    pub latest: i128,
    pub at: u64,
}

impl Answer {
    /// What it says of an earlier moment, with the margin and the drift.
    fn back(self, at: u64) -> (i128, i128) {
        let time = self.at.saturating_sub(at);
        let wider = i128::from(MARGIN.saturating_add(drift(time)));
        let moved = |end: i128| end.saturating_sub(time.into());
        (
            moved(self.earliest).saturating_sub(wider),
            moved(self.latest).saturating_add(wider),
        )
    }
}

/// What the servers agree on: the time at `at` was between the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agreed {
    pub earliest: i128,
    pub latest: i128,
    pub at: u64,
}

impl Agreed {
    pub fn middle(&self) -> i128 {
        self.earliest
            .saturating_add(self.width().div_euclid(2).into())
    }

    /// How far the middle may be from either end.
    pub fn uncertainty(&self) -> u64 {
        self.width().div_ceil(2)
    }

    fn width(&self) -> u64 {
        u64::try_from(self.latest.saturating_sub(self.earliest)).unwrap_or(0)
    }

    /// Whether an answer has any of it. One that doesn't is wrong, or this
    /// is.
    pub fn meets(&self, answer: &Answer) -> bool {
        let (earliest, latest) = answer.back(self.at);
        earliest <= self.latest && latest >= self.earliest
    }
}

/// How many of the servers, and how many roots that vouch for them.
fn count<'a>(
    who: impl Iterator<Item = usize> + Clone,
    servers: &'a [Server<'a>],
) -> (usize, usize) {
    let named = |i: usize| servers.get(i);
    let several = who.clone().filter_map(named).count();
    // Those before which no other has the same root.
    let roots = who
        .clone()
        .enumerate()
        .filter(|(n, i)| {
            let root = named(*i).map(|s| s.root);
            root.is_some()
                && who
                    .clone()
                    .take(*n)
                    .all(|j| named(j).map(|s| s.root) != root)
        })
        .count();
    (several, roots)
}

/// Whether these servers, each named once, are enough to agree.
pub fn enough<'a>(who: impl Iterator<Item = usize> + Clone, servers: &'a [Server<'a>]) -> bool {
    let (several, roots) = count(who, servers);
    several >= AGREE && roots >= AGREE_ROOTS
}

/// What the servers agree on, if they do. There is at most one answer of
/// each.
pub fn choose(answers: &[Answer], servers: &[Server<'_>]) -> Option<Agreed> {
    common(answers, servers, AGREE_ROOTS)
}

/// Whether as many as are needed agree, whoever vouches for them.
pub fn without_roots(answers: &[Answer], servers: &[Server<'_>]) -> bool {
    common(answers, servers, 1).is_some()
}

/// The first and the last moment that [`AGREE`] of the answers have in
/// common, from this many roots.
fn common(answers: &[Answer], servers: &[Server<'_>], roots: usize) -> Option<Agreed> {
    let at = answers.iter().map(|a| a.at).min()?;
    let spans = || answers.iter().map(|a| (a.server, a.back(at)));
    let agreed = |time: i128| {
        let who = spans().filter(|(_, (earliest, latest))| (*earliest..=*latest).contains(&time));
        let (several, vouched) = count(who.map(|(server, _)| server), servers);
        several >= AGREE && vouched >= roots
    };
    // Each stretch of agreed times begins where an answer does, and ends
    // where one does.
    let earliest = spans().map(|(_, (e, _))| e).filter(|t| agreed(*t)).min()?;
    let latest = spans().map(|(_, (_, l))| l).filter(|t| agreed(*t)).max()?;
    Some(Agreed {
        earliest,
        latest,
        at,
    })
}
