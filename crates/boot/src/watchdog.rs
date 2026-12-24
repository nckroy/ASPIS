// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The watchdog, as the boot thread keeps it (ADR 0082, rule 7; C73): when it
//! arms it, when it pets it, and what an answer comes to. The plan
//! ([`crate::plan`]) has one if the manifest names a driver.
//!
//! - **Each new run of the driver is armed anew,** once it is up. The
//!   hardware runs on while its driver is away, so the next run finds it as it
//!   was.
//! - **A pet comes every quarter of the timeout.** So of the two timeouts that
//!   the hardware waits, one and three quarters are left for whatever the boot
//!   thread does in between.
//! - **A driver that doesn't answer** is one that failed, by the rule for the
//!   asks whether a server still answers, with [`SILENT_MS`]. Its next run
//!   finds the watchdog as it is, and is armed again. That goes for each call,
//!   `arm` too: one that nobody answered may have armed it all the same.
//! - **A driver that refuses to arm it** has it disarmed, and the node goes on
//!   without one, for as long as that run lasts.
//! - **A boot that may not restart the node** ([`crate::reboots`]) has each
//!   run of the driver disarm it: the last boot may have armed it. It goes on
//!   without a driver that can't be kept running, which no other boot does.

use crate::plan::Outcome;
use crate::silence::{Call, Unanswered};

/// How long the driver may leave the pets unanswered, before the deadline
/// scale.
pub const SILENT_MS: u64 = 15_000;
/// How many pets come in one timeout.
pub const PETS: u64 = 4;

/// The next call to the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    Arm,
    Pet,
    Disarm,
    /// It isn't armed, and stays so.
    Nothing,
}

/// What an answer comes to, for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum News {
    Armed,
    Disarmed,
    /// It wasn't armed when it was petted.
    WasOff,
    /// The driver refused, with this error of its own.
    Refused(u32),
    /// The driver has failed, and is to end.
    Unanswering,
}

/// What the plan keeps of the watchdog. Times are scaled.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Watch {
    /// The driver's place in the manifest.
    pub entry: usize,
    pub timeout: u64,
    /// The longest that a call may take.
    within: u64,
    silent: u64,
    /// This boot may restart the node.
    may_arm: bool,
    /// The driver's run that the rest is about, or 0.
    run: u16,
    next: Next,
    /// When it is due.
    at: u64,
    unanswered: Option<Unanswered>,
    /// A run of the driver has disarmed it, and none was to arm it since.
    off: bool,
}

impl Watch {
    /// Of the driver at `entry`, each of whose calls may take `within`. It
    /// isn't to be armed before [`Watch::may_arm`] says so.
    pub fn new(entry: usize, timeout: u64, within: u64, silent: u64) -> Watch {
        Watch {
            entry,
            timeout,
            within,
            silent,
            may_arm: false,
            run: 0,
            next: Next::Nothing,
            at: 0,
            unanswered: None,
            off: false,
        }
    }

    /// Whether this boot may restart the node, and so wants it armed.
    pub fn is_wanted(&self) -> bool {
        self.may_arm
    }

    /// Whether the entry is the driver, and it may be armed for all that the
    /// driver's runs have said.
    pub fn may_reset(&self, entry: usize) -> bool {
        self.entry == entry && !self.off
    }

    /// Whether this run of the driver is one that it doesn't know yet.
    pub fn is_new(&self, run: u16) -> bool {
        self.run != run
    }

    /// The driver has a new run, which is up.
    pub fn begins(&mut self, run: u16, now: u64) {
        self.run = run;
        self.unanswered = None;
        self.anew(now);
    }

    fn anew(&mut self, now: u64) {
        self.next = if self.may_arm {
            Next::Arm
        } else {
            Next::Disarm
        };
        self.at = now;
    }

    /// Whether this boot may restart the node, from here on.
    pub fn may_arm(&mut self, may: bool, now: u64) {
        if core::mem::replace(&mut self.may_arm, may) != may && self.run != 0 {
            self.anew(now);
        }
    }

    /// The next call, and when it is due. None if there is none.
    pub fn next(&self) -> Option<(Next, u64)> {
        (self.next != Next::Nothing).then_some((self.next, self.at))
    }

    /// The call given at `given` went so.
    pub fn went(&mut self, now: u64, given: u64, outcome: Outcome) -> Option<News> {
        let call = Call {
            at: given,
            held: given.saturating_sub(self.at),
            within: self.within,
        };
        let answered = !matches!(outcome, Outcome::NoAnswer | Outcome::Failed(_));
        match self.next {
            Next::Arm => self.off = false,
            Next::Disarm if answered => self.off = true,
            _ => {}
        }
        let (next, at, news) = match (self.next, outcome) {
            (Next::Nothing, _) => return None,
            _ if !answered => {
                let silence = Unanswered::and(self.unanswered, call);
                self.unanswered = Some(silence);
                self.at = given.saturating_add(self.within);
                let failed = silence.has_failed(now, self.silent, self.within);
                return failed.then_some(News::Unanswering);
            }
            (Next::Arm, Outcome::Refused(e)) => (Next::Disarm, now, News::Refused(e)),
            (Next::Pet, Outcome::Refused(_)) => (Next::Arm, now, News::WasOff),
            (Next::Disarm, _) => (Next::Nothing, now, News::Disarmed),
            (Next::Arm | Next::Pet, _) => {
                // The hardware counts from a moment in the call.
                let at = given.saturating_add(self.timeout / PETS);
                let first = self.next == Next::Arm;
                (self.next, self.at) = (Next::Pet, at);
                self.unanswered = None;
                return first.then_some(News::Armed);
            }
        };
        (self.next, self.at) = (next, at);
        self.unanswered = None;
        Some(news)
    }
}
