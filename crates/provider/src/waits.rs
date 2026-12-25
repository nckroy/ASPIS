// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long somebody waits after wrong tries (ADR 0099, rule 18, proposed).
//!
//! **Only time lowers a count.** A good login does not, or the seconds in the
//! next answer would tell whether somebody has the name: an unknown name has no
//! good login. So this count isn't the one that a person hears of.
//!
//! The counts are on the disk. When the last wrong try was isn't: a wait is
//! measured by the node's running count, and begins again when the provider
//! starts. **It never ends in a lock:** the longest wait is the longest.
//!
//! The numbers are in [`numbers`](crate::numbers).

use aspis_tree_replica::Time;

use crate::numbers::{FALLS_S, SECOND, Waits};

impl Waits {
    /// The wait after so many wrong tries, in nanoseconds.
    pub const fn after(&self, wrong: u32) -> u64 {
        let Some(over) = wrong.checked_sub(self.free + 1) else {
            return 0;
        };
        // More doublings than that pass every longest wait.
        let doubled = self.first_s << if over > 16 { 16 } else { over };
        let wait_s = if doubled > self.longest_s {
            self.longest_s
        } else {
            doubled
        };
        wait_s * SECOND
    }

    /// What is left of the wait after so many wrong tries, the last at
    /// `since`.
    pub const fn left(&self, wrong: u32, since: Time, now: Time) -> u64 {
        self.after(wrong).saturating_sub(now.since(since))
    }
}

/// Nanoseconds as whole seconds, rounded up, as an answer has them.
pub fn seconds(nanos: u64) -> u32 {
    u32::try_from(nanos.div_ceil(SECOND)).unwrap_or(u32::MAX)
}

/// Wrong tries that make somebody wait: those with one name, or those at the
/// pad as a whole. **Only time lowers it.**
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Count {
    wrong: u32,
    /// When the last of them was.
    since: Time,
    /// From when on the next fall is measured.
    falls: Time,
}

impl Count {
    /// So many, read from the disk now: the last wait begins again.
    pub const fn stored(wrong: u32, now: Time) -> Self {
        Self {
            wrong,
            since: now,
            falls: now,
        }
    }

    /// How many count.
    pub const fn wrong(&self) -> u32 {
        self.wrong
    }

    /// What time has left of it.
    #[must_use]
    pub fn fallen(self, now: Time) -> Self {
        let step = FALLS_S * SECOND;
        let falls = now.since(self.falls) / step;
        Self {
            wrong: self
                .wrong
                .saturating_sub(u32::try_from(falls).unwrap_or(u32::MAX)),
            falls: self.falls.after(falls * step),
            ..self
        }
    }

    /// With one wrong try more, now.
    #[must_use]
    pub fn and_one(self, now: Time) -> Self {
        let fallen = self.fallen(now);
        Self {
            wrong: fallen.wrong.saturating_add(1),
            since: now,
            // The first one has its whole time.
            falls: if fallen.wrong == 0 { now } else { fallen.falls },
        }
    }

    /// The same count, whose wait begins now.
    #[must_use]
    pub const fn from_now(self, now: Time) -> Self {
        Self { since: now, ..self }
    }

    /// What is left of the wait, by these waits.
    pub fn left(&self, waits: &Waits, now: Time) -> u64 {
        waits.left(self.fallen(now).wrong, self.since, now)
    }

    /// When the count falls next. None if it is 0.
    pub const fn falls_at(&self) -> Option<Time> {
        if self.wrong == 0 {
            return None;
        }
        Some(self.falls.after(FALLS_S * SECOND))
    }
}
