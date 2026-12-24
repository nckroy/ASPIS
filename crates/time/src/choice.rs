// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What several sources of the time agree on (ADR 0088, rules 6 and 11).
//!
//! Each answer is a span: the time at one moment was no earlier than this and
//! no later than that. **They agree on the times that enough of the answers
//! share.** What is enough is the caller's to say ([`common`]): the public
//! servers' rule is `aspis-nts`'s, and a realm's is [`majority`].
//!
//! All answers are moved to the moment of the oldest one, and widened by the
//! count's drift since. So if the machine stood still between two of them,
//! the time service sees that and refuses (`clock_moved`).
//!
//! **If two groups agree on different times, the result covers both.** Where
//! enough is more than half of the sources, two groups share a source, whose
//! answer has both. So the result is no wider than that answer.

use crate::clock::drift;

/// What one source says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Its place in the list of sources.
    pub server: usize,
    /// The time at `at` was no earlier than this, and no later than
    /// `latest`.
    pub earliest: i128,
    pub latest: i128,
    pub at: u64,
}

impl Answer {
    /// What it says of an earlier moment, with the margin and the drift.
    fn back(self, at: u64, margin: u64) -> (i128, i128) {
        let time = self.at.saturating_sub(at);
        let wider = i128::from(margin).saturating_add(drift(time));
        let moved = |end: i128| end.saturating_sub(time.into());
        (
            moved(self.earliest).saturating_sub(wider),
            moved(self.latest).saturating_add(wider),
        )
    }
}

/// What the sources agree on: the time at `at` was between the two.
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

    /// Whether an answer has any of it, with the margin that the choice was
    /// made with. One that doesn't was outvoted: it is wrong, or this is.
    pub fn meets(&self, answer: &Answer, margin: u64) -> bool {
        let (earliest, latest) = answer.back(self.at, margin);
        earliest <= self.latest && latest >= self.earliest
    }
}

/// The sources whose answers have one time: their places in the list, one
/// for each answer.
#[derive(Clone, Debug)]
pub struct Sharing<I> {
    answers: I,
    time: i128,
    at: u64,
    margin: u64,
}

impl<I: Iterator<Item = Answer>> Iterator for Sharing<I> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let (time, at, margin) = (self.time, self.at, self.margin);
        let has = |a: &Answer| {
            let (earliest, latest) = a.back(at, margin);
            (earliest..=latest).contains(&time)
        };
        self.answers.find(has).map(|a| a.server)
    }
}

/// The first and the last time that enough of the answers share, if any do.
/// Each answer is widened by `margin` on both sides. `enough` gets the
/// sources that share a time, in the order of the answers. More of them must
/// never be less than enough.
pub fn common<I: Iterator<Item = Answer> + Clone>(
    answers: I,
    margin: u64,
    enough: impl Fn(Sharing<I>) -> bool,
) -> Option<Agreed> {
    let at = answers.clone().map(|a| a.at).min()?;
    let spans = || answers.clone().map(|a| a.back(at, margin));
    let agreed = |time: &i128| {
        enough(Sharing {
            answers: answers.clone(),
            time: *time,
            at,
            margin,
        })
    };
    // Each stretch of agreed times begins where an answer does, and ends
    // where one does.
    let earliest = spans().map(|(earliest, _)| earliest).filter(agreed).min()?;
    let latest = spans().map(|(_, latest)| latest).filter(agreed).max()?;
    Some(Agreed {
        earliest,
        latest,
        at,
    })
}

/// How many sources a realm's list may have. A second or a fourth would add
/// a way to fail and no safety: two of two, and three of four, must agree.
pub const LISTS: [usize; 3] = [1, 3, 5];

/// The list of a realm's sources isn't as long as one may be ([`LISTS`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadList;

/// What more than half of a realm's list of so many sources agree on, if they
/// do (ADR 0088, rule 6).
///
/// **It is more than half of the list, never of those that answered,** so
/// whoever silences the honest ones gains nothing. Each source counts once,
/// however many answers it gave, and one that isn't on the list never does.
///
/// [`Agreed::meets`], without a margin, tells which answers were outvoted.
pub fn majority(answers: &[Answer], list: usize) -> Result<Option<Agreed>, BadList> {
    if !LISTS.contains(&list) {
        return Err(BadList);
    }
    // One that isn't on the list doesn't even move the moment.
    let listed = answers.iter().copied().filter(|a| a.server < list);
    Ok(common(listed, 0, |who| {
        let votes = (0..list).filter(|i| who.clone().any(|w| w == *i)).count();
        votes > list / 2
    }))
}
