// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The numbers that name each encryption of a block (ADR 0077, rule 10).
//!
//! A number is 16 octets: a random prefix of 12, and a count, u32
//! big-endian. Each number gives a key of its own, and that key is used
//! once. **So no number may ever be given twice,** whatever crashes,
//! restarts, copies or restores come between. A number that was given twice
//! would show nothing: the volume would work, and leak.
//!
//! Three things see to it:
//!
//! - **[`Numbers`] is the one place that gives them.** It is neither `Copy`
//!   nor `Clone`. [`format`](crate::mount::format()) borrows it, and the
//!   [`mount`](crate::mount::mount()) after it takes the same one, so the
//!   count goes on. A mount that fails uses it up.
//! - **Each run of the store has a prefix of its own.** A new `Numbers`
//!   draws one before the first write, so nothing has to be remembered.
//! - **The count goes up before the block goes out,** whatever becomes of
//!   the write.
//!
//! Its [`Source`] says when a prefix must be replaced. Since the source is
//! asked before each block, it can also stop the volume at once, when the
//! computer was restored from a copy and another one may be using the same
//! prefix and count.

use core::fmt;

use crate::Error;

/// A prefix's length in octets.
pub const PREFIX_LEN: usize = 12;
/// A number's length in octets.
pub const NUMBER_LEN: usize = 16;

/// What a [`Source`] says before a block is sealed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Go on with the prefix in use.
    Keep,
    /// Use this one from now on, and begin the count again. It is 12 octets
    /// from the entropy service, drawn for this answer and used nowhere
    /// else.
    New([u8; PREFIX_LEN]),
    /// Seal nothing now. The prefix in use is never used again.
    Stop,
}

/// It prints no prefix: the disk doesn't show any either.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keep => "Keep",
            Self::New(_) => "New(..)",
            Self::Stop => "Stop",
        })
    }
}

/// Where prefixes come from. The storage server implements it over the
/// entropy service.
pub trait Source {
    /// Says what the next block is sealed under. The store asks before
    /// every one.
    ///
    /// `sealed` is how many blocks were sealed under the prefix in use, so
    /// that the source can replace it before the count ends, at 2^32 − 1. It
    /// is `None` if there is no prefix in use: at the start, and after a
    /// [`Answer::Stop`]. Then only a new prefix lets the store go on.
    fn ask(&mut self, sealed: Option<u32>) -> Answer;
}

/// The one giver of numbers. Its `Debug` prints none.
pub struct Numbers<S: Source> {
    source: S,
    /// The prefix that was used last, or zeros.
    prefix: [u8; PREFIX_LEN],
    /// How many numbers it gave, or `None` if it may give no more.
    count: Option<u32>,
}

impl<S: Source> Numbers<S> {
    /// Numbers with a new prefix from `source`. `NoNumber` if it gives none,
    /// or one of zeros.
    pub fn new(source: S) -> Result<Self, Error> {
        let mut numbers = Self {
            source,
            prefix: [0; PREFIX_LEN],
            count: None,
        };
        numbers.renew()?;
        Ok(numbers)
    }

    /// Asks the source, and takes the prefix that it gives, if it gives one.
    fn renew(&mut self) -> Result<u32, Error> {
        let sealed = self.count;
        let count = match self.source.ask(sealed) {
            Answer::Keep => sealed,
            // A source that repeats itself is broken. One that gives zeros
            // is too.
            Answer::New(prefix) if prefix == self.prefix || prefix == [0; PREFIX_LEN] => None,
            Answer::New(prefix) => {
                self.prefix = prefix;
                Some(0)
            }
            Answer::Stop => None,
        };
        self.count = count;
        count.ok_or(Error::NoNumber)
    }

    /// The number for the next block, which is then never given again.
    ///
    /// `NoNumber` if the source says to stop, if it gives a prefix that
    /// can't be used, or if the prefix in use has given its 2^32 − 1
    /// numbers.
    pub(super) fn next(&mut self) -> Result<[u8; NUMBER_LEN], Error> {
        let count = self.renew()?;
        let after = count.checked_add(1).ok_or(Error::NoNumber)?;
        self.count = Some(after);
        let mut number = [0; NUMBER_LEN];
        let octets = self.prefix.iter().copied().chain(count.to_be_bytes());
        for (to, from) in number.iter_mut().zip(octets) {
            *to = from;
        }
        Ok(number)
    }
}

/// For tests alone: what no program may do.
#[cfg(feature = "testing")]
impl<S: Source> Numbers<S> {
    /// Numbers that start with this one, whatever gave it before.
    pub fn at(source: S, number: &[u8; NUMBER_LEN]) -> Self {
        let prefix = super::array(number, 0);
        crate::testing::ledger::allow(&prefix);
        Self {
            source,
            prefix,
            count: Some(u32::from_be_bytes(super::array(number, PREFIX_LEN))),
        }
    }

    /// The same numbers once more, as a computer that was copied while it
    /// ran has them.
    pub fn twin(&self) -> Self
    where
        S: Clone,
    {
        crate::testing::ledger::allow(&self.prefix);
        Self {
            source: self.source.clone(),
            prefix: self.prefix,
            count: self.count,
        }
    }

    /// Where the numbers come from.
    pub fn source(&mut self) -> &mut S {
        &mut self.source
    }
}

impl<S: Source> fmt::Debug for Numbers<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Numbers { .. }")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    extern crate std;

    use std::{collections::VecDeque, format, vec::Vec};

    use super::*;

    /// Gives these answers in turn, then `Keep`, and notes what it was
    /// asked.
    struct Script<'a> {
        answers: VecDeque<Answer>,
        asked: &'a mut Vec<Option<u32>>,
    }

    impl Source for Script<'_> {
        fn ask(&mut self, sealed: Option<u32>) -> Answer {
            self.asked.push(sealed);
            self.answers.pop_front().unwrap_or(Answer::Keep)
        }
    }

    fn numbers<'a>(
        asked: &'a mut Vec<Option<u32>>,
        answers: &[Answer],
    ) -> Result<Numbers<Script<'a>>, Error> {
        Numbers::new(Script {
            answers: answers.iter().copied().collect(),
            asked,
        })
    }

    const A: [u8; 12] = [0xa1; 12];
    const B: [u8; 12] = [0xb2; 12];

    fn number(prefix: [u8; 12], count: u32) -> Result<[u8; 16], Error> {
        let mut out = [0; 16];
        out[..12].copy_from_slice(&prefix);
        out[12..].copy_from_slice(&count.to_be_bytes());
        Ok(out)
    }

    /// A number is the prefix and the count, which begins at 0, and the
    /// source sees each count before the block that has it.
    #[test]
    fn a_number_is_the_prefix_and_the_count() {
        let mut asked = Vec::new();
        let mut n = numbers(&mut asked, &[Answer::New(A)]).unwrap();
        for count in 0..300 {
            assert_eq!(n.next(), number(A, count));
        }
        let expected: Vec<_> = [None].into_iter().chain((0..300).map(Some)).collect();
        assert_eq!(asked, expected);
    }

    /// A new prefix begins the count again, before the block it is for.
    #[test]
    fn a_new_prefix_begins_again() {
        let mut asked = Vec::new();
        let answers = [Answer::New(A), Answer::Keep, Answer::Keep, Answer::New(B)];
        let mut n = numbers(&mut asked, &answers).unwrap();
        assert_eq!(n.next(), number(A, 0));
        assert_eq!(n.next(), number(A, 1));
        assert_eq!(n.next(), number(B, 0));
        assert_eq!(n.next(), number(B, 1));
        assert_eq!(asked, [None, Some(0), Some(1), Some(2), Some(1)]);
    }

    /// Without a first prefix there are no numbers at all.
    #[test]
    fn a_first_prefix_is_needed() {
        for answer in [Answer::Keep, Answer::Stop, Answer::New([0; 12])] {
            let mut asked = Vec::new();
            assert_eq!(numbers(&mut asked, &[answer]).err(), Some(Error::NoNumber));
            assert_eq!(asked, [None]);
        }
    }

    /// Zeros and the prefix in use are refused, and then only another new
    /// prefix helps: the old one isn't used once more.
    #[test]
    fn a_prefix_that_cant_be_new_is_refused() {
        for bad in [[0; 12], A] {
            let mut asked = Vec::new();
            let answers = [
                Answer::New(A),
                Answer::Keep,
                Answer::New(bad),
                Answer::Keep,
                Answer::New(A),
                Answer::New(B),
            ];
            let mut n = numbers(&mut asked, &answers).unwrap();
            assert_eq!(n.next(), number(A, 0));
            for _ in 0..3 {
                assert_eq!(n.next(), Err(Error::NoNumber));
            }
            assert_eq!(n.next(), number(B, 0));
            assert_eq!(asked, [None, Some(0), Some(1), None, None, None]);
        }
    }

    /// After a stop the prefix in use is gone, whatever the source says.
    #[test]
    fn a_stop_ends_the_prefix() {
        let mut asked = Vec::new();
        let answers = [Answer::New(A), Answer::Keep, Answer::Stop];
        let mut n = numbers(&mut asked, &answers).unwrap();
        assert_eq!(n.next(), number(A, 0));
        for _ in 0..4 {
            assert_eq!(n.next(), Err(Error::NoNumber));
        }
        n.source.answers.push_back(Answer::New(B));
        assert_eq!(n.next(), number(B, 0));
    }

    /// A prefix gives 2^32 − 1 numbers, whose last count is 2^32 − 2. A
    /// source that sees the end coming renews it in time.
    #[test]
    fn the_count_ends() {
        let mut asked = Vec::new();
        let mut n = numbers(&mut asked, &[Answer::New(A)]).unwrap();
        n.count = Some(u32::MAX - 2);
        assert_eq!(n.next(), number(A, u32::MAX - 2));
        assert_eq!(n.next(), number(A, u32::MAX - 1));
        assert_eq!(n.next(), Err(Error::NoNumber));
        assert_eq!(n.next(), Err(Error::NoNumber));
        n.source.answers.push_back(Answer::New(B));
        assert_eq!(n.next(), number(B, 0));
        let end = u32::MAX;
        assert_eq!(asked[1..4], [Some(end - 2), Some(end - 1), Some(end)]);
    }

    /// Nothing prints a prefix or a number.
    #[test]
    fn debug_prints_nothing() {
        let mut asked = Vec::new();
        let n = numbers(&mut asked, &[Answer::New(A)]).unwrap();
        assert_eq!(format!("{n:?}"), "Numbers { .. }");
        assert_eq!(format!("{:?}", Answer::New(A)), "New(..)");
    }
}
