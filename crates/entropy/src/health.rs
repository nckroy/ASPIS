// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The health tests of one source (ADR 0076, rule 3), modeled on NIST SP
//! 800-90B's.
//!
//! They run on what a device already conditioned, so they aren't SP
//! 800-90B's health tests, which run on raw noise. They find gross failures:
//! a stuck output, one that repeats, and a stream that starts over.
//!
//! | Test | Alarm |
//! |---|---|
//! | Repetition count | So many equal octets in a row |
//! | Adaptive proportion | So many octets in a window equal the first one |
//! | Repeated word | A 64-bit word is one of the last 128. Not for jitter, whose words hold too little |
//! | Stream that starts over | In a start-up test, a word is one of the first 16 that the source gave in this boot. Not for jitter |
//!
//! **Words** begin anew with each submission of eight octets or more, so
//! that a buffer handed in twice gives the same words twice, whatever its
//! length. Shorter submissions are joined. The last few octets of a
//! submission are in no word if the next one is long.
//!
//! What isn't found: output from further back than the last 1,024 octets,
//! handed in once more. Only a full history would show it.
//!
//! Every octet costs the same. Nothing here branches on one, and a verdict
//! is given at a submission's end.

use aspis_crypto::Zeroizing;

use crate::limits::{Cutoffs, FIRST_WORDS, LOOK_BACK, START_UP, WINDOW};

/// What the tests say of a submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No alarm.
    Fine,
    /// A test failed.
    Alarm,
    /// The start-up test met the beginning of the source's own stream.
    StartsOver,
}

/// The tests' state for one source.
pub struct Health {
    cutoffs: Cutoffs,
    /// The last octet, and the window's first.
    octets: Zeroizing<[u8; 2]>,
    /// How many equal octets came last. 0: none came yet.
    run: u32,
    /// The octets of the window that came, and those equal to its first.
    seen: u32,
    equal: u32,
    /// None for a source whose words aren't compared.
    words: Option<Words>,
    /// The octets that the start-up test still needs.
    left: u32,
}

/// The words that new ones are compared with.
struct Words {
    /// The word being joined, and how many octets of it there are.
    part: Zeroizing<u64>,
    octets: u32,
    /// The last words, in a ring: how many there are, and the next's place.
    recent: Zeroizing<[u64; LOOK_BACK]>,
    held: usize,
    next: usize,
    /// The first words of the boot, and how many there are.
    first: Zeroizing<[u64; FIRST_WORDS]>,
    kept: usize,
    /// How many of those are from before this start-up test.
    before: usize,
}

/// 1 if they are equal, and 0 if not, without a branch.
fn same(a: u64, b: u64) -> u64 {
    let x = a ^ b;
    1 ^ ((x | x.wrapping_neg()) >> 63)
}

/// Whether `word` is among `words`. It looks at each of them.
fn among(words: &[u64], word: u64) -> bool {
    words.iter().fold(0, |found, &w| found | same(w, word)) != 0
}

impl Health {
    /// The tests of a source that gave nothing yet. `words`: its words are
    /// compared too.
    pub fn new(cutoffs: Cutoffs, words: bool) -> Self {
        Self {
            cutoffs,
            octets: Zeroizing::new([0; 2]),
            run: 0,
            seen: 0,
            equal: 0,
            words: words.then(|| Words {
                part: Zeroizing::new(0),
                octets: 0,
                recent: Zeroizing::new([0; LOOK_BACK]),
                held: 0,
                next: 0,
                first: Zeroizing::new([0; FIRST_WORDS]),
                kept: 0,
                before: 0,
            }),
            left: START_UP,
        }
    }

    /// Begins the start-up test anew. The last words and the first ones
    /// stay, so that what came before is still known when it comes again.
    pub fn restart(&mut self) {
        self.run = 0;
        self.seen = 0;
        self.equal = 0;
        self.left = START_UP;
        if let Some(w) = &mut self.words {
            w.octets = 0;
            w.before = w.kept;
        }
    }

    /// Whether the start-up test runs.
    pub fn starting(&self) -> bool {
        self.left > 0
    }

    /// Tests a submission. After anything but [`Verdict::Fine`] the caller
    /// begins the start-up test anew, or stops the source.
    pub fn test(&mut self, samples: &[u8]) -> Verdict {
        let mut alarm = false;
        for &x in samples {
            let equal = same(x.into(), self.octets[0].into()) as u32;
            self.octets[0] = x;
            // The first octet of all is equal to none.
            self.run = self.run * equal + 1;
            alarm |= self.run >= self.cutoffs.repetition;
            if self.seen == 0 {
                self.octets[1] = x;
                self.equal = 0;
            }
            self.equal += same(x.into(), self.octets[1].into()) as u32;
            alarm |= self.equal >= self.cutoffs.proportion;
            self.seen = (self.seen + 1) % WINDOW;
        }
        let mut starts_over = false;
        let starting = self.starting();
        if let Some(w) = &mut self.words {
            let (repeats, from_the_start) = w.test(samples);
            alarm |= repeats;
            starts_over = starting && from_the_start;
        }
        self.left = self
            .left
            .saturating_sub(u32::try_from(samples.len()).unwrap_or(u32::MAX));
        match (starts_over, alarm) {
            (true, _) => Verdict::StartsOver,
            (false, true) => Verdict::Alarm,
            (false, false) => Verdict::Fine,
        }
    }

    /// For tests: whether nothing of any sample is left, nor a count of them,
    /// as before the first one. It names every field, so that a new one isn't
    /// forgotten.
    #[cfg(test)]
    pub(crate) fn holds_nothing(&self) -> bool {
        let Self {
            cutoffs: _,
            octets,
            run,
            seen,
            equal,
            words,
            left,
        } = self;
        let no_words = words.as_ref().is_none_or(|w| {
            let Words {
                part,
                octets,
                recent,
                held,
                next,
                first,
                kept,
                before,
            } = w;
            let clear = **part == 0 && **recent == [0; LOOK_BACK] && **first == [0; FIRST_WORDS];
            clear && *octets == 0 && [held, next, kept, before] == [&0; 4]
        });
        **octets == [0; 2] && [run, seen, equal] == [&0; 3] && no_words && *left == START_UP
    }
}

impl Words {
    /// Takes a submission. Whether a word is one of the last ones, and
    /// whether one is among the first ones of an earlier test.
    fn test(&mut self, samples: &[u8]) -> (bool, bool) {
        let (mut repeats, mut from_the_start) = (false, false);
        if samples.len() >= 8 {
            self.octets = 0;
        }
        for &x in samples {
            *self.part = *self.part << 8 | u64::from(x);
            self.octets += 1;
            if self.octets < 8 {
                continue;
            }
            self.octets = 0;
            let word = *self.part;
            repeats |= among(&self.recent[..self.held], word);
            from_the_start |= among(&self.first[..self.before], word);
            self.recent[self.next] = word;
            self.next = (self.next + 1) % LOOK_BACK;
            self.held = LOOK_BACK.min(self.held + 1);
            if self.kept < FIRST_WORDS {
                self.first[self.kept] = word;
                self.kept += 1;
            }
        }
        (repeats, from_the_start)
    }
}
