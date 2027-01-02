// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long the root server waits before it starts an entry again that it never
//! gives up (ADR 0082, rule 1; C46a). That is the process manager's exception
//! alone: a person at the screen can do nothing without a shell, and it starts them.
//! It waits by the same rule before it starts a shell again.
//!
//! **The waits follow the ends that came in a row,** and not those in a window:
//! 0.1 s, then twice as long each time, and at most a minute. A run that worked
//! for a minute ends the row. With a window alone, ends that lie a minute apart
//! would be forgotten, and the wait would fall back to 0.1 s.
//!
//! **A run that ended because it was done is no failure.** A shell exits with
//! status 0 once its pad is closed, which a person does. Eight of these within a
//! minute wait 0.1 s, and whatever the row says stays. One more within that minute
//! counts like any other end, so a program that is always done at once is no loop
//! without a wait either.
//!
//! **dm says these waits on the screen,** and works them out with this same
//! [`Again`], from the ends that it sees itself. So nothing here depends on the
//! manifest or on the deadline scale.

/// The first wait.
pub const FIRST_MS: u64 = 100;
/// The longest one.
pub const LONGEST_MS: u64 = 60_000;
/// A run that worked for so long ends the row.
pub const WORKED_MS: u64 = 60_000;
/// How many runs may be done, within [`DONE_WITHIN_MS`] of the first of them,
/// before one more counts as a failure.
pub const DONE: u16 = 8;
pub const DONE_WITHIN_MS: u64 = 60_000;

/// What is remembered of the ends of one entry (module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Again {
    /// How many ends came in a row.
    row: u16,
    /// How many runs were done since the time `since`.
    done: u16,
    since: u64,
}

impl Again {
    pub const fn new() -> Again {
        Again {
            row: 0,
            done: 0,
            since: 0,
        }
    }

    /// A run has ended that had worked for so long. The wait before the next
    /// one, in milliseconds.
    pub fn failed(&mut self, worked_ms: u64) -> u64 {
        if worked_ms >= WORKED_MS {
            self.row = 0;
        }
        self.row = self.row.saturating_add(1);
        wait_ms(self.row)
    }

    /// A run has ended at `now_ms` that was done, after it had worked for so
    /// long. The same.
    pub fn done(&mut self, now_ms: u64, worked_ms: u64) -> u64 {
        if self.done == 0 || now_ms.saturating_sub(self.since) >= DONE_WITHIN_MS {
            self.since = now_ms;
            self.done = 0;
        }
        self.done = self.done.saturating_add(1);
        match self.done {
            ..=DONE => FIRST_MS,
            _ => self.failed(worked_ms),
        }
    }
}

/// The wait after the `row`th end in a row, from 1.
pub fn wait_ms(row: u16) -> u64 {
    let twice = 1u64.checked_shl(row.saturating_sub(1).into());
    FIRST_MS
        .saturating_mul(twice.unwrap_or(u64::MAX))
        .min(LONGEST_MS)
}
