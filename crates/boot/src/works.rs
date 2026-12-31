// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! When a node works, so that somebody may keep the system that it runs (ADR
//! 0111, rule 7). All of these hold:
//!
//! - the start is complete;
//! - nothing has ended since, but for a task that ran to its end;
//! - each critical entry that has a run is ready, and has answered since if it is
//!   asked ([`Plan::answers_since`]);
//! - [`WORKS_MS`] have passed since, multiplied by the deadline scale.
//!
//! **One end after that settles it:** this start never counts as one that works.
//! It costs another start, and a system that ends its servers isn't kept.
//!
//! It isn't whether the boot has settled ([`crate::settled`]), which takes
//! minutes and says whether a node may go on restarting itself. Neither changes
//! the other. **Only a table that gives [`Resource::NodeWorks`] to an entry has
//! this at all.**

use crate::manifest::types::{Class, Entry, Manifest, Resource};
use crate::plan::{How, Line, Plan};

/// How long a complete start goes well. An entry is asked four times in its
/// `liveness_ms`, so this is longer than the wait for an answer of any with less
/// than two minutes.
pub const WORKS_MS: u64 = 30_000;

/// The rule (module docs). Whoever runs the plan tells it each line.
#[derive(Clone, Copy, Debug)]
pub struct Works {
    quiet_ms: u64,
    /// When the start was complete.
    since: Option<u64>,
    /// It was said, or never will be.
    over: bool,
}

impl Works {
    /// The rule for a boot of `m`, if somebody is to hear of it.
    pub fn new(m: &Manifest<'_>, scale: u32) -> Option<Works> {
        let hears = |e: Entry<'_>| e.routes.iter().any(|r| r.resource == Resource::NodeWorks);
        m.entries.iter().any(hears).then_some(Works {
            quiet_ms: WORKS_MS.saturating_mul(scale.max(1).into()),
            since: None,
            over: false,
        })
    }

    /// The plan says this, at `now`. True if from this line on the start doesn't
    /// count as one that works.
    pub fn line(&mut self, now: u64, m: &Manifest<'_>, line: &Line) -> bool {
        let fails = match *line {
            Line::Complete { .. } => {
                self.since = Some(now);
                false
            }
            // The node is to reboot, or would if it could.
            Line::Halted { .. } => true,
            Line::Ended { run, how } => {
                let entry = m.entries.iter().nth(run.entry);
                let ran = how == How::Exit(0) && entry.is_some_and(|e| e.class == Class::Once);
                self.since.is_some() && !ran
            }
            // An end may be among them.
            Line::Lost { .. } => self.since.is_some(),
            _ => false,
        };
        fails && !core::mem::replace(&mut self.over, true)
    }

    /// When to look next, if nothing else happens until then. After that time an
    /// answer is still to come, which the plan waits for itself.
    pub fn at(&self, now: u64) -> Option<u64> {
        let at = self.since.filter(|_| !self.over)?;
        Some(at.saturating_add(self.quiet_ms)).filter(|&at| now < at)
    }

    /// Whether the node works, by `now`. It says so once.
    pub fn works(&mut self, now: u64, plan: &Plan) -> bool {
        let Some(since) = self.since.filter(|_| !self.over) else {
            return false;
        };
        self.over = now >= since.saturating_add(self.quiet_ms) && plan.answers_since(since);
        self.over
    }
}
