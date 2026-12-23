// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where the prefixes of the store's numbers come from: the entropy service,
//! while the store runs (ADR 0077, rule 10; ADR 0076, rules 7 and 9).
//!
//! Each block is sealed under a number of its own, a random prefix and a
//! count. Two computers that go on from one saved state have the same prefix
//! *and* the same count, and would seal different data under one number. So
//! [`Prefixes`] is asked before every block, and does this:
//!
//! | What it finds | What it does |
//! |---|---|
//! | The computer was restored since the prefix was drawn | **Seals nothing** until it has a new one: the wait, below |
//! | The generation page's word changed, [`RENEW_MS`] have passed, or the count is near its end | Asks for a new prefix, and goes on with the old one if none comes |
//! | Nothing of that | Goes on |
//!
//! - **An idle volume asks for nothing,** since nothing is sealed.
//! - **A question has the turn's time** ([`ENTROPY_MS`]). After a failure
//!   there is none in the same turn, and none for [`RETRY_MS`].
//! - **The restore count and the word are read before the service is asked,**
//!   and the answer counts only if the count is still the same. So a signal
//!   that comes while the answer is on its way isn't missed.
//!
//! **The wait** takes at most [`HOLD_MS`], once in a turn. The service
//! answers once it has reseeded. If it doesn't in that time, or if a second
//! signal comes in the same turn, the source says [`Answer::Stop`] and never
//! anything else again: the volume is offline, and the next run of the
//! server mounts it. **The old prefix is never used after a signal.**
//!
//! Nothing here loops without a count and a limit of time.

use core::fmt;

use aspis_store::{Answer, Source, numbers::PREFIX_LEN};

use crate::{
    calls::{ENTROPY_MS, HOLD_MS},
    disk::Line,
    start::{Process, Random, Unanswered, Waits},
};

/// How long a prefix is used while blocks are sealed.
pub const RENEW_MS: u64 = 60_000;
/// How long after a failure the service isn't asked again.
pub const RETRY_MS: u64 = 5_000;
/// The count from which on each block asks for a new prefix. What is left
/// is 4 GiB of blocks.
pub const NEAR_END: u32 = u32::MAX - (1 << 20);
/// The most questions in one wait, whatever the time says.
pub const HOLD_TRIES: u32 = 20;
/// How long the wait pauses after an answer that names nothing to wait for.
const PAUSE_MS: u64 = 1_000;

/// The entropy service's signs (`aspis.entropy`, `watch_points` and
/// `wait_points`).
pub trait Watch {
    /// The generation page's word, which changes when the service wants
    /// everybody to draw again. It is only a hint.
    fn generation(&mut self) -> u64;

    /// How often the computer was restored from a saved state, as far as
    /// anybody told it. None if that can't be read.
    fn restores(&mut self) -> Option<u64>;

    /// How often the service has reseeded.
    fn reseeds(&mut self) -> u64;

    /// Waits until the service has reseeded more often than `past`, or until
    /// the time is over.
    fn await_reseed(&mut self, past: u64, within_ms: u64);
}

/// What the signs said before a question.
#[derive(Clone, Copy)]
struct Signs {
    generation: u64,
    restores: u64,
}

/// A prefix that no other run and no other computer has, and what the signs
/// said before it was drawn.
pub(crate) struct Drawn {
    prefix: [u8; PREFIX_LEN],
    signs: Signs,
}

/// Why a question gave no prefix.
enum Not {
    /// The service gave none.
    Unanswered(Unanswered),
    /// The computer was restored in the meantime, or nobody can say.
    Restored,
}

/// What this turn of the server has used up.
#[derive(Clone, Copy, Default)]
struct Turn {
    number: u64,
    spent_ms: u64,
    failed: bool,
    held: bool,
}

/// The source of a store's prefixes (module docs). `E` is the entropy
/// service, and `P` the process.
pub struct Prefixes<'l, E, P> {
    entropy: E,
    process: P,
    line: &'l Line,
    /// The first prefix, until it is given.
    first: Option<[u8; PREFIX_LEN]>,
    signs: Signs,
    drawn_ms: u64,
    failed_ms: Option<u64>,
    turn: Turn,
    stopped: bool,
}

/// It prints no prefix.
impl<E, P> fmt::Debug for Prefixes<'_, E, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prefixes")
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}

/// One question.
fn ask(entropy: &mut (impl Random + Watch), within_ms: u64) -> Result<Drawn, Not> {
    let restores = entropy.restores().ok_or(Not::Restored)?;
    let signs = Signs {
        generation: entropy.generation(),
        restores,
    };
    let mut prefix = [0; PREFIX_LEN];
    let answer = entropy.generate(&mut prefix, within_ms);
    if entropy.restores() != Some(restores) {
        return Err(Not::Restored);
    }
    answer.map_err(Not::Unanswered)?;
    // Zeros are what a broken service gives.
    if prefix == [0; PREFIX_LEN] {
        return Err(Not::Unanswered(Unanswered::Gone));
    }
    Ok(Drawn { prefix, signs })
}

/// The start's question, for the first prefix. It asks again by itself, so a
/// signal is one more reason to.
pub(crate) fn first(
    entropy: &mut (impl Random + Watch),
    within_ms: u64,
) -> Result<Drawn, Unanswered> {
    ask(entropy, within_ms).map_err(|not| match not {
        Not::Unanswered(why) => why,
        Not::Restored => Unanswered::NotYet(Waits::Reseed),
    })
}

impl<'l, E: Random + Watch, P: Process> Prefixes<'l, E, P> {
    /// A source that gives `drawn` first, and then asks this service.
    /// `line` is the one that the server says its turns on.
    pub(crate) fn new(entropy: E, mut process: P, line: &'l Line, drawn: &Drawn) -> Self {
        Self {
            entropy,
            line,
            first: Some(drawn.prefix),
            signs: drawn.signs,
            drawn_ms: process.now_ms(),
            failed_ms: None,
            turn: Turn::default(),
            stopped: false,
            process,
        }
    }

    fn take(&mut self, drawn: &Drawn) -> Answer {
        self.signs = drawn.signs;
        self.drawn_ms = self.process.now_ms();
        self.failed_ms = None;
        self.first = None;
        Answer::New(drawn.prefix)
    }

    fn stop(&mut self, why: &str) -> Answer {
        self.stopped = true;
        self.first = None;
        self.process.log(format_args!(
            "the computer was restored from a copy, and {why}: the volume stops"
        ));
        Answer::Stop
    }

    /// A new prefix, if one comes in the time that this turn has left.
    fn renew(&mut self, now: u64) -> Answer {
        let left = ENTROPY_MS.saturating_sub(self.turn.spent_ms);
        let waits = self
            .failed_ms
            .is_some_and(|at| now.saturating_sub(at) < RETRY_MS);
        if left == 0 || self.turn.failed || waits {
            return Answer::Keep;
        }
        let answer = ask(&mut self.entropy, left);
        let after = self.process.now_ms();
        self.turn.spent_ms = self.turn.spent_ms.saturating_add(after.saturating_sub(now));
        match answer {
            Ok(drawn) => self.take(&drawn),
            Err(Not::Restored) => self.hold(None),
            // It knows of a restore that nobody has counted here yet.
            Err(Not::Unanswered(Unanswered::NotYet(Waits::Reseed))) => {
                self.hold(Some(self.signs.restores))
            }
            Err(Not::Unanswered(_)) => {
                self.turn.failed = true;
                self.failed_ms = Some(after);
                Answer::Keep
            }
        }
    }

    /// The wait after a restore. `uncounted` is the restore count if it
    /// hasn't moved yet: then its first move belongs to this restore.
    fn hold(&mut self, uncounted: Option<u64>) -> Answer {
        if self.turn.held {
            return self.stop("a second time in one turn");
        }
        self.turn.held = true;
        let until = self.process.now_ms().saturating_add(HOLD_MS);
        // The count of the restore that this waits for.
        let mut counted = None;
        for _ in 0..HOLD_TRIES {
            let Some(restores) = self.entropy.restores() else {
                return self.stop("how often can't be read");
            };
            if uncounted != Some(restores) {
                if counted.is_some_and(|counted| counted != restores) {
                    return self.stop("a second time in one turn");
                }
                counted = Some(restores);
            }
            let reseeds = self.entropy.reseeds();
            let left = until.saturating_sub(self.process.now_ms());
            if left == 0 {
                break;
            }
            let answer = ask(&mut self.entropy, left);
            let left = until.saturating_sub(self.process.now_ms());
            match answer {
                Ok(drawn) => return self.take(&drawn),
                // The count says which it is.
                Err(Not::Restored) => {}
                Err(Not::Unanswered(Unanswered::NotYet(Waits::Reseed))) if left > 0 => {
                    self.entropy.await_reseed(reseeds, left);
                }
                Err(Not::Unanswered(_)) => self.process.sleep_ms(left.min(PAUSE_MS)),
            }
        }
        self.stop("no new numbers came in time")
    }
}

/// For tests alone.
#[cfg(feature = "testing")]
impl<'l, E: Random + Watch, P: Process> Prefixes<'l, E, P> {
    /// A source as a start makes it, without a volume. None if the service
    /// doesn't answer at once.
    pub fn begun(mut entropy: E, process: P, line: &'l Line) -> Option<Self> {
        let drawn = first(&mut entropy, ENTROPY_MS).ok()?;
        Some(Self::new(entropy, process, line, &drawn))
    }
}

impl<E: Random + Watch, P: Process> Source for Prefixes<'_, E, P> {
    fn ask(&mut self, sealed: Option<u32>) -> Answer {
        if self.stopped {
            return Answer::Stop;
        }
        let number = self.line.turns();
        if self.turn.number != number {
            self.turn = Turn {
                number,
                ..Turn::default()
            };
        }
        if self.entropy.restores() != Some(self.signs.restores) {
            return self.hold(None);
        }
        let Some(sealed) = sealed else {
            // Once it was given, it never may be again.
            return self.first.take().map_or(Answer::Stop, Answer::New);
        };
        let now = self.process.now_ms();
        let due = now.saturating_sub(self.drawn_ms) >= RENEW_MS
            || sealed >= NEAR_END
            || self.entropy.generation() != self.signs.generation;
        if due { self.renew(now) } else { Answer::Keep }
    }
}
