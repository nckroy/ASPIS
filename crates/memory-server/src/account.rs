// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What each job's calls may take of the server's processor time.
//!
//! C owns this. A job may use [`CALLS_BURST_US`] at once, and gets
//! [`CALLS_US_PER_S`] back each second. After each message C takes off what
//! it took, by its own scheduling context's count, S's part and the deletion
//! of what the message brought included. Time that C only waited isn't in it,
//! so a slow machine is as fair.
//!
//! **Below zero** a call is told when to come again, and nothing is done for
//! it. Every method of `aspis.memory/1` and `aspis.memory.pager/1` declares
//! `exhausted` for that. A call that comes when it was told, or later, is
//! served, though the refusal has cost something too: the job pays for that
//! with its next wait. The call protocol's own methods, such as closing a
//! session, have no such error, so C lets the runtime answer them. They are
//! charged, and count as calls, all the same.
//!
//! **A call that comes before that time is early.** After [`EARLY_CALLS`] of
//! them in a row the job is cut off: C ends its sessions for that run. A
//! *job* whose calls wait as it was told is never early, so it is never cut
//! off, whatever its calls cost.
//!
//! **The time is the job's, not the process's.** Only the process that got
//! the answer knows it, and the first call of any other counts as early. So
//! a job of 64 processes or more that all run short at once can be cut off
//! though each does as it is told. In M3 each job of the boot manifest is
//! one process, whose helper sends one call at a time. C49, which starts
//! jobs of many processes, must have them share the time, or count a call as
//! early only on a badge that was told one.

use crate::rows::Number;
use crate::settings::{CALLS_BURST_US, CALLS_US_PER_S, EARLY_CALLS, ROWS};

/// Milliseconds since boot.
pub type Ms = u64;

/// C's clock: the time that its processor time is charged by.
///
/// Each reading takes what was used since the one before. So what C does
/// between two messages must be read too, or the next message's job pays for
/// it. C does such work through [`Meter::for_nobody`]: it ends the sessions of
/// jobs that are gone, and makes new ones.
#[derive(Clone, Debug)]
pub struct Meter<F>(F);

impl<F: FnMut() -> u64> Meter<F> {
    /// `used` gives the processor time since it was last called.
    pub fn new(used: F) -> Meter<F> {
        Meter(used)
    }

    /// What the message that C is done with took, for its job's account.
    pub fn message(&mut self) -> u64 {
        (self.0)()
    }

    /// Does what no job pays for.
    pub fn for_nobody<R>(&mut self, work: impl FnOnce() -> R) -> R {
        let r = work();
        let _ = (self.0)();
        r
    }
}

/// What becomes of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// C serves it.
    Serve,
    /// C answers `exhausted` with this time, and does nothing for it (module
    /// docs).
    Exhausted { retry_after_ms: u32 },
    /// This was one early call too many. C ends the job's sessions, logs
    /// its number, and reports it to the root server.
    CutOff,
    /// The job was cut off before. What still comes is dropped.
    Gone,
}

#[derive(Clone, Copy, Debug)]
struct Account {
    job: Option<Number>,
    /// In microseconds. Below zero after a call that took more than was
    /// there.
    left: i64,
    /// Up to when `left` was filled up.
    at: Ms,
    /// The job was told to come again now, or later, and hasn't been served
    /// since.
    told: Option<Ms>,
    /// How many calls in a row came before that.
    early: u8,
    cut: bool,
}

const NEW: Account = Account {
    job: None,
    left: CALLS_BURST_US as i64,
    at: 0,
    told: None,
    early: 0,
    cut: false,
};

impl Account {
    fn fill(&mut self, now: Ms) {
        let back = now.saturating_sub(self.at).saturating_mul(PER_MS);
        self.left = self
            .left
            .saturating_add_unsigned(back)
            .min(CALLS_BURST_US.into());
        self.at = self.at.max(now);
    }
}

/// Microseconds that come back each millisecond.
const PER_MS: u64 = CALLS_US_PER_S as u64 / 1_000;
const _: () = assert!(PER_MS * 1_000 == CALLS_US_PER_S as u64 && PER_MS > 0);

/// The jobs' accounts, by row.
#[derive(Clone, Debug)]
pub struct Calls([Account; ROWS]);

impl Default for Calls {
    fn default() -> Calls {
        Calls::new()
    }
}

impl Calls {
    pub const fn new() -> Calls {
        Calls([NEW; ROWS])
    }

    /// The account of this job. A row's new job begins with a new one.
    fn of(&mut self, job: Number, now: Ms) -> Option<&mut Account> {
        let a = self.0.get_mut(job.row())?;
        if a.job != Some(job) {
            *a = Account {
                job: Some(job),
                at: now,
                ..NEW
            };
        }
        a.fill(now);
        Some(a)
    }

    /// A message of this job came. C asks before it does anything for it.
    pub fn arrives(&mut self, job: Number, now: Ms) -> Verdict {
        let Some(a) = self.of(job, now) else {
            return Verdict::Gone;
        };
        if a.cut {
            return Verdict::Gone;
        }
        let waited = a.told.is_some_and(|told| now >= told);
        if a.left >= 0 || waited {
            (a.early, a.told) = (0, None);
            return Verdict::Serve;
        }
        let told = match a.told {
            // It is early.
            Some(told) => {
                a.early = a.early.saturating_add(1);
                if a.early >= EARLY_CALLS {
                    a.cut = true;
                    return Verdict::CutOff;
                }
                told
            }
            None => {
                let back = a.left.unsigned_abs().div_ceil(PER_MS);
                *a.told.insert(now.saturating_add(back))
            }
        };
        let wait = told.saturating_sub(now).max(1);
        Verdict::Exhausted {
            retry_after_ms: u32::try_from(wait).unwrap_or(u32::MAX),
        }
    }

    /// The message took this much processor time, whatever the verdict was.
    pub fn took(&mut self, job: Number, us: u64, now: Ms) {
        if let Some(a) = self.of(job, now) {
            a.left = a.left.saturating_sub_unsigned(us);
        }
    }
}
