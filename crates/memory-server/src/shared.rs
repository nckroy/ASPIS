// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the server's threads share, and how they ask each other.
//!
//! - **C asks S**, one call of a job's at a time ([`Shared::calls`]).
//! - **S asks W**, one task at a time ([`Shared::work`]).
//! - **S and C** share a word for each job's row ([`crate::rows::Words`]).
//! - **C gives E** the badges to release: that ring is `aspis-session`'s.
//! - **C tells W** which jobs it cut off ([`CutOffs`]).
//! - **C shows S** that it goes on, when S asks ([`Pulse`]).
//!
//! **Every change is followed by an advance** of the eventcount that the
//! other thread waits for. That thread reads the count first, then looks at
//! everything that it is told of, and then waits for the count to pass what
//! it read. So a change that it just missed ends its wait at once, and it
//! needs no second try.
//!
//! **Nobody waits in a circle.** C waits for S, and nobody else waits at
//! all: S and W go on with other work, or sleep, until they are woken.
//!
//! `tests/threads.rs` runs S, C, W and E through every order of their steps,
//! over two jobs of one row.

use core::sync::atomic::{AtomicU32, Ordering};

use aspis_rt::handoff::Handoff;

use crate::pieces::{Ended, Task};
use crate::rows::{Number, Words};
use crate::server::{Call, Reply};
use crate::settings::{HANGS_MS, ROWS};

/// Questions from one thread to another, one at a time, each with its answer.
///
/// The asker puts no second question before it has taken the answer to the
/// first. So a place is never taken when it is to be filled, and `Err` is a
/// bug.
#[derive(Debug)]
pub struct Exchange<Q, A> {
    question: Handoff<Q>,
    answer: Handoff<A>,
}

impl<Q, A> Default for Exchange<Q, A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Q, A> Exchange<Q, A> {
    pub const fn new() -> Exchange<Q, A> {
        Exchange {
            question: Handoff::new(),
            answer: Handoff::new(),
        }
    }

    /// The asker: leaves a question, and then advances the other's
    /// eventcount.
    pub fn ask(&self, question: Q) -> Result<(), Q> {
        self.question.put(question)
    }

    /// The other: takes the question. None when there is none yet.
    pub fn asked(&self) -> Option<Q> {
        self.question.take()
    }

    /// The other: leaves the answer, and then advances the asker's
    /// eventcount.
    pub fn answer(&self, answer: A) -> Result<(), A> {
        self.answer.put(answer)
    }

    /// The asker: takes the answer. None when there is none yet.
    pub fn answered(&self) -> Option<A> {
        self.answer.take()
    }
}

/// S's answer to C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answered {
    pub reply: Reply,
    /// What S's part took of its processor time, in counts of the clock. C
    /// charges the job for it.
    pub took: u64,
}

/// The jobs that C cut off, until W has reported them to the root server.
///
/// W may be at a task for a while, and more jobs may be cut off meanwhile. So
/// each row has a place of its own. A row is cut off a second time only for
/// its next job, whose number then takes the place of one that has ended.
#[derive(Debug)]
pub struct CutOffs([AtomicU32; ROWS]);

impl Default for CutOffs {
    fn default() -> Self {
        Self::new()
    }
}

impl CutOffs {
    pub const fn new() -> CutOffs {
        CutOffs([const { AtomicU32::new(0) }; ROWS])
    }

    /// C: leaves the number of a job, and then advances W's eventcount.
    pub fn put(&self, job: Number) {
        if let Some(at) = self.0.get(job.row()) {
            // One more, so that no number is 0. None is the largest: its row
            // would be past the last.
            at.store(job.0.wrapping_add(1), Ordering::Relaxed);
        }
    }

    /// W: takes a job that wasn't reported yet.
    pub fn take(&self) -> Option<Number> {
        let mut all = self.0.iter().map(|at| at.swap(0, Ordering::Relaxed));
        all.find(|&n| n != 0).map(|n| Number(n - 1))
    }
}

/// Whether C still ends its turns, which S must know before it tells the root
/// server that the server takes calls (ADR 0082, rule 7).
///
/// C may sleep for hours when no job calls. So S leaves a mark and advances
/// C's eventcount, and C takes the mark after its next turn, whichever that
/// is. S goes on meanwhile, and looks when it is asked again.
#[derive(Debug)]
pub struct Pulse {
    left: AtomicU32,
    taken: AtomicU32,
}

impl Default for Pulse {
    fn default() -> Self {
        Self::new()
    }
}

impl Pulse {
    pub const fn new() -> Pulse {
        Pulse {
            left: AtomicU32::new(0),
            taken: AtomicU32::new(0),
        }
    }

    /// C, after every turn.
    pub fn take(&self) {
        // It guards no other memory: S reads only this.
        self.taken
            .store(self.left.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

/// S's side of a [`Pulse`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Watch {
    /// When S left the last mark, in milliseconds.
    since: u64,
}

impl Watch {
    /// Whether C goes on, at `now`. S then advances C's eventcount.
    ///
    /// A mark that C hasn't taken stays as it is, so its age is how long C
    /// has been in one turn, or has waited for a processor.
    pub fn goes_on(&mut self, pulse: &Pulse, now: u64) -> bool {
        let left = pulse.left.load(Ordering::Relaxed);
        if pulse.taken.load(Ordering::Relaxed) == left {
            pulse.left.store(left.wrapping_add(1), Ordering::Relaxed);
            self.since = now;
        }
        now.saturating_sub(self.since) < u64::from(HANGS_MS)
    }
}

/// What S, C and W share, such as in a `static`.
#[derive(Debug)]
pub struct Shared {
    pub words: Words,
    pub calls: Exchange<(Number, Call), Answered>,
    pub work: Exchange<Task, Ended>,
    pub cut_off: CutOffs,
    pub pulse: Pulse,
}

impl Default for Shared {
    fn default() -> Self {
        Self::new()
    }
}

impl Shared {
    pub const fn new() -> Shared {
        Shared {
            words: Words::new(),
            calls: Exchange::new(),
            work: Exchange::new(),
            cut_off: CutOffs::new(),
            pulse: Pulse::new(),
        }
    }
}

/// Which ends of rows S has told C of, so that it tells each once.
#[derive(Clone, Copy, Debug, Default)]
pub struct News {
    /// Of each row, one more than the generation whose end it told, or 0.
    told: [u32; ROWS],
}

impl News {
    /// Whether S should advance C's eventcount: the end of a row waits for
    /// new sessions, and this never said so before. S asks after each round.
    ///
    /// It goes by the generation, not by the row: one round may see a row's
    /// end, its next job and the end of that.
    pub fn is_there(&mut self, words: &Words) -> bool {
        let mut new = false;
        for row in words.to_renew() {
            let ended = words.get(row).map_or(0, |w| w.read().1 + 1);
            if let Some(told) = self.told.get_mut(row)
                && *told != ended
            {
                *told = ended;
                new = true;
            }
        }
        new
    }
}
