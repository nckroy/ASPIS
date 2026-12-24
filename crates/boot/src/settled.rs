// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When a boot has settled (ADR 0082, rule 8; C73). The panic region has the
//! count of the boots in a row that didn't, and a boot that settles sets it
//! to 0 ([`crate::reboots`]).
//!
//! A boot has settled when no reboot was decided, and one of these holds:
//!
//! - It is complete, and so much time has passed since.
//! - It isn't complete, and for so long nothing has started, got ready or
//!   ended. **A boot that is held is as settled as it will get:** one without
//!   a disk waits for good for a driver that nobody asks for. Nothing about
//!   it fails, so it is no failed boot.
//!
//! "So long" is [`SETTLES_MS`], and at least [`TIMES`] times the longest that
//! an entry may stay quiet and still be on its way to a failure: the time it
//! has to be ready, after which it is ended at [`GIVE_UP_TIMES`] times that,
//! the time it may go without an answer, and the longest wait before one of
//! its restarts. All of it is multiplied by the deadline scale.
//!
//! **A critical entry that isn't up yet puts it off** ([`Settling::tries`]).
//! Its time begins anew when it says that it doesn't wait any more, of which
//! there is no line, and it may be late in a boot that went on without it. So
//! a boot that fails slowly never looks settled. The same goes for each run of
//! a critical entry that is asked whether it still answers, from when it is up:
//! one that hangs in every run takes a while to be past its bound.

use crate::manifest::types::{Class, Entry, Manifest};
use crate::plan::{GIVE_UP_TIMES, Line};
use crate::supervise::{DEFAULT_BOUND, longest_wait_ms};

/// How long a boot must go well, or stay as it is.
pub const SETTLES_MS: u64 = 5 * 60_000;
/// How many times the longest quiet time of an entry that must be, at least.
pub const TIMES: u64 = 5;

const _: () = assert!(TIMES > GIVE_UP_TIMES);

/// The rule (module docs). Whoever runs the plan tells it each line.
#[derive(Clone, Copy, Debug)]
pub struct Settling {
    quiet_ms: u64,
    /// When something last started, got ready or ended. None once it has
    /// settled, or never will.
    since: Option<u64>,
    complete: bool,
}

impl Settling {
    /// The rule for a boot of `m` that begins `now`.
    pub fn new(m: &Manifest<'_>, scale: u32, now: u64) -> Settling {
        let of = |e: Entry<'_>| {
            let wait = match e.class {
                Class::Restart => {
                    longest_wait_ms(e.restart_bound.as_ref().unwrap_or(&DEFAULT_BOUND))
                }
                _ => 0,
            };
            let answers = e.liveness_ms.unwrap_or(0);
            u64::from(e.ready_within_ms.max(answers)).max(wait)
        };
        let longest = m.entries.iter().map(of).max().unwrap_or(0);
        let quiet_ms = SETTLES_MS.max(longest.saturating_mul(TIMES));
        Settling {
            quiet_ms: quiet_ms.saturating_mul(scale.max(1).into()),
            since: Some(now),
            complete: false,
        }
    }

    /// The plan says this, at `now`.
    pub fn line(&mut self, now: u64, line: &Line) {
        match line {
            // The node is to reboot, or would if it could.
            Line::Halted { .. } => self.since = None,
            Line::Complete { .. } => {
                self.complete = true;
                self.since = self.since.map(|_| now);
            }
            // What comes after a complete boot is that of a node that runs.
            Line::Started { .. } | Line::Ready { .. } | Line::Ended { .. } if !self.complete => {
                self.since = self.since.map(|_| now);
            }
            _ => {}
        }
    }

    /// When a critical entry that may still fail last began to try, if there is
    /// one ([`crate::plan::Plan::tries_since`]). Tell it before each
    /// [`Settling::at`] and [`Settling::settles`].
    pub fn tries(&mut self, since: Option<u64>) {
        if let (Some(at), Some(since)) = (&mut self.since, since) {
            *at = since.max(*at);
        }
    }

    /// When it settles, if nothing else happens. None if it has, or never
    /// will.
    pub fn at(&self) -> Option<u64> {
        Some(self.since?.saturating_add(self.quiet_ms))
    }

    /// Whether it has settled by `now`. It says so once.
    pub fn settles(&mut self, now: u64) -> bool {
        let settles = self.at().is_some_and(|at| now >= at);
        if settles {
            self.since = None;
        }
        settles
    }
}
