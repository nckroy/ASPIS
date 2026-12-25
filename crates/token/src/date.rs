// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Dates and lifetimes (ADR 0099, rule 7). A date is whole seconds since
//! 1970, from 0 to [`MAX_DATE`], so a date and a leeway or a life never
//! overflow 64 bits.

use crate::{Kind, Reason};

/// The latest date that a token can have.
pub const MAX_DATE: u64 = i64::MAX as u64;
/// The least leeway, in seconds: what a clock that is sure gets.
pub const MIN_LEEWAY: u64 = 5;
/// The most leeway, in seconds. A clock that is less sure has no date.
pub const MAX_LEEWAY: u64 = 60;

impl Kind {
    /// The longest life of a token of this kind, in seconds. A proof has no
    /// date of issue, so its life is counted from when it is checked.
    pub const fn max_life(self) -> u64 {
        match self {
            Self::Access => 600,
            Self::Workload => 3_600,
            Self::Proof => 60,
        }
    }
}

/// The date at which a token is checked, and how far it may be off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    seconds: u64,
    leeway: u64,
}

impl Now {
    /// The date `seconds`, from a clock that may be off by `uncertainty`
    /// seconds, rounded up. The leeway is that uncertainty, but at least
    /// [`MIN_LEEWAY`]. Over [`MAX_LEEWAY`] there is no date to check with,
    /// and past [`MAX_DATE`] neither.
    pub const fn new(seconds: u64, uncertainty: u64) -> Option<Self> {
        if seconds > MAX_DATE || uncertainty > MAX_LEEWAY {
            return None;
        }
        let leeway = if uncertainty < MIN_LEEWAY {
            MIN_LEEWAY
        } else {
            uncertainty
        };
        Some(Self { seconds, leeway })
    }

    /// The latest that the date may be.
    pub(crate) const fn latest(self) -> u64 {
        // At most MAX_DATE + 60.
        self.seconds + self.leeway
    }

    /// Refuses a token that ends at `end`, if that is over.
    pub(crate) const fn before(self, end: u64) -> Result<(), Reason> {
        // Both are at most MAX_DATE + 60.
        if self.seconds < end + self.leeway {
            Ok(())
        } else {
            Err(Reason::Expired)
        }
    }

    /// Refuses a token that starts at `start`, if that is still to come.
    const fn after(self, start: u64) -> Result<(), Reason> {
        if start <= self.latest() {
            Ok(())
        } else {
            Err(Reason::NotYet)
        }
    }

    /// Refuses a proof whose `end` is further away than any proof made by
    /// now could have it.
    pub(crate) const fn near(self, end: u64) -> Result<(), Reason> {
        if end <= self.latest() + Kind::Proof.max_life() {
            Ok(())
        } else {
            Err(Reason::Dates)
        }
    }
}

/// The three dates that the realm's tokens have.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Dates {
    pub(crate) issued: u64,
    pub(crate) start: u64,
    pub(crate) end: u64,
}

impl Dates {
    /// The dates of a token that is issued now and lives this long.
    pub(crate) const fn from(issued: u64, life: u64) -> Self {
        Self {
            issued,
            start: issued,
            end: issued.saturating_add(life),
        }
    }

    /// Whether the dates are in order, and the life is one that a token of
    /// this kind may have.
    pub(crate) const fn sound(&self, kind: Kind) -> Result<(), Reason> {
        if self.issued <= self.start
            && self.start < self.end
            && self.end - self.issued <= kind.max_life()
        {
            Ok(())
        } else {
            Err(Reason::Dates)
        }
    }

    /// Whether a token with these dates holds at `now`.
    pub(crate) fn hold(&self, now: Now) -> Result<(), Reason> {
        now.before(self.end)?;
        now.after(self.start)
    }
}
