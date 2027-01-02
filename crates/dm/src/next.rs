// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In how long the next shell starts, for the person in front of a pad that has
//! none (ADR 0082, rule 1; C46a).
//!
//! This is about a shell that the root server starts, as an entry of the boot
//! manifest. Two tables of the boot test alone still have one (`shell` and
//! `shell-node`), and the last paragraph is about all others. The root server waits
//! longer after each end in a row. **dm works the same wait out with the same function,**
//! [`aspis_boot::again`], from the ends that it sees itself, and nobody has to tell
//! it. So what it says is a time that the next run starts in **at most**:
//!
//! - The root server counts how long a shell answered its questions, dm how long
//!   it had a session. dm's is the longer one, by a few questions. So dm takes
//!   [`QUESTIONS_MS`] off, and never thinks too early that a row is over.
//! - A run whose pad was closed was done, for both.
//! - A run takes a moment to start: [`START_MS`].
//!
//! The two may see an end at times that lie a little apart. So when the ninth run
//! that was done ends just as a minute is over, dm may count it as one of the next
//! minute where the root server doesn't.
//!
//! When dm ends, so do all shells, and both counts begin anew.
//!
//! **Of its own programs the process manager says the time** ([`Shells::told`]),
//! and dm works nothing out (ADR 0113, proposed). It never gives a shell up.

use alloc::{format, string::String};

use aspis_boot::{
    again::{Again, LONGEST_MS},
    env::MAX_RUN,
};

use crate::{limits::PROGRAMS, pads::Program};

/// A shell must say that it lives in this time (`aspis_shell::shares`), and what
/// the root server knows of it is a few answers old at most.
pub const QUESTIONS_MS: u64 = 80_000;
/// What a run takes from its start until it asks for a pad, at most, on a node
/// that has other things to do as well.
pub const START_MS: u64 = 1_000;

const MS: u64 = 1_000_000;

/// One shell.
#[derive(Clone, Copy, Debug)]
struct Shell {
    program: Program,
    again: Again,
    /// When its run began.
    began: u64,
    /// By when the next one starts, if none runs.
    by: Option<u64>,
    /// Its last wait was the longest there is.
    longest: bool,
}

/// What dm knows of the shells' ends.
#[derive(Debug, Default)]
pub struct Shells([Option<Shell>; PROGRAMS]);

impl Shells {
    fn of(&mut self, program: Program) -> Option<&mut Shell> {
        let mut all = self.0.iter_mut().flatten();
        all.find(|s| s.program == program)
    }

    /// A run of this shell has asked for a pad.
    pub fn began(&mut self, now: u64, program: Program) {
        if let Some(shell) = self.of(program) {
            shell.began = now;
            shell.by = None;
            return;
        }
        // The manifest gives no more shells than there may be programs. For one
        // more, dm would say no time.
        if let Some(free) = self.0.iter_mut().find(|s| s.is_none()) {
            *free = Some(Shell {
                program,
                again: Again::new(),
                began: now,
                by: None,
                longest: false,
            });
        }
    }

    /// Its run has ended. `done`: since its pad was closed.
    pub fn ended(&mut self, now: u64, program: Program, done: bool) {
        let Some(shell) = self.of(program) else {
            return;
        };
        let up = now.saturating_sub(shell.began) / MS;
        let worked = up.saturating_sub(QUESTIONS_MS);
        let wait = match done {
            true => shell.again.done(now / MS, worked),
            false => shell.again.failed(worked),
        };
        shell.longest = wait >= LONGEST_MS;
        shell.by = Some(now.saturating_add((wait + START_MS) * MS));
    }

    /// The process manager says in how long the next run of this program starts at
    /// most, or that it doesn't say. It is the one that starts it, so nothing is
    /// worked out here.
    pub fn told(&mut self, now: u64, program: Program, next: Option<u64>) {
        if self.of(program).is_none() {
            // It never asked for a pad.
            self.began(now, program);
        }
        if let Some(shell) = self.of(program) {
            shell.again = Again::new();
            shell.longest = false;
            shell.by = next.map(|next| now.saturating_add(next).saturating_add(START_MS * MS));
        }
    }

    /// Nothing is to be said of this program's ends any more.
    pub fn forget(&mut self, program: Program) {
        for shell in &mut self.0 {
            if shell.is_some_and(|s| s.program == program) {
                *shell = None;
            }
        }
    }

    /// dm's words on when the next shell starts. None if none is to start that dm
    /// knows of, or if it hasn't come in its time.
    pub fn says(&self, now: u64) -> Option<String> {
        let waits = self.0.iter().flatten();
        let next = waits
            .filter(|s| s.by.is_some_and(|by| by >= now))
            .min_by_key(|s| s.by)?;
        let seconds = next.by?.saturating_sub(now).div_ceil(1_000 * MS).max(1);
        let s = if seconds == 1 { "" } else { "s" };
        let limit = match next.longest {
            true => format!(
                " After {MAX_RUN} starts a shell stays stopped until the node starts again."
            ),
            false => String::new(),
        };
        Some(format!(
            "The next shell starts in at most {seconds} second{s}.{limit}"
        ))
    }
}
