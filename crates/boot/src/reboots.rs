// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether this boot may restart the node by itself (ADR 0082, rules 7 and
//! 8; C73). A node whose cause of failure is still there after a reboot must
//! not reboot for ever.
//!
//! The panic region has two counts ([`Counts`]), which go up by one at each
//! start:
//!
//! | Count | Back to 0 | Limit |
//! |---|---|---|
//! | Boots in a row that didn't settle | The boot settles ([`crate::settled`]), or a shutdown begins whose reason isn't a failure | [`MOST_FAILED`] |
//! | Boots in a row that weren't up for a day | The boot has been up for [`DAY_MS`], or a shutdown begins that a person asked for | [`MOST_SHORT`] |
//!
//! The first stops a node that fails in its boot. The second stops one that
//! fails some minutes after each, and so settles every time.
//!
//! **A boot is limited** if a count was at its limit when it began, or if
//! there is no region, or if the counts don't read back as they were
//! written ([`Limit`]). It never has the node reset by itself: it doesn't arm
//! the watchdog, disarms one that it finds armed, and halts instead of
//! rebooting. A shutdown that somebody asks for goes on as ever.
//!
//! **It is free again** once the count that limits it is back at 0, unless it
//! would have rebooted meanwhile. Then it waits for a person, since the cause
//! is there.
//!
//! What this leaves is a node that fails once in more than a day, and starts
//! again each time.

use core::fmt;

use aspis_panic_record::{Counts, Memory, Owner, Writer, clear, counts, set_counts};

use crate::shutdown::Reason;

/// How many boots in a row may fail to settle before the next is limited.
pub const MOST_FAILED: u16 = 3;
/// How many boots in a row may each end within a day before the next is
/// limited.
pub const MOST_SHORT: u16 = 10;
/// After so long up, a boot isn't one of a row of short ones.
pub const DAY_MS: u64 = 24 * 60 * 60_000;
/// How often a node that waits for a person says so.
pub const AGAIN_MS: u64 = 10 * 60_000;

/// Why a boot may not restart the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// There is no region, or it can't be used.
    NoRegion,
    /// The counts don't read back as they were written.
    NotKept,
    /// So many boots in a row before this one didn't settle.
    Failed(u16),
    /// So many boots in a row before this one didn't last a day.
    Short(u16),
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Limit::NoRegion => {
                f.write_str("this node has no memory that keeps a count of its boots")
            }
            Limit::NotKept => f.write_str("the count of this node's boots can't be kept"),
            Limit::Failed(n) => write!(f, "{n} boots in a row didn't settle"),
            Limit::Short(n) => write!(f, "{n} boots in a row didn't last a day"),
        }
    }
}

/// Which boot of a row this one is, for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// It hasn't settled, and has this number in a row of such boots.
    Failed(u16),
    /// It settled, and has this number in a row of boots of under a day.
    Short(u16),
    /// It settled, and lasted longer than a day.
    None,
}

impl fmt::Display for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Row::Failed(n) => write!(
                f,
                "this is boot {n} of {MOST_FAILED} in a row that didn't settle"
            ),
            Row::Short(n) => write!(
                f,
                "this is boot {n} of {MOST_SHORT} in a row that didn't last a day"
            ),
            Row::None => f.write_str("this boot had settled, and was up for more than a day"),
        }
    }
}

/// What is due ([`Reboots::due`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    /// The boot has been up for a day, and the count of short ones is 0.
    Day,
    /// The node waits for a person, and says so again.
    Waits,
}

/// Whether this boot may restart the node (module docs). The boot thread has
/// it, and the region.
#[derive(Clone, Copy, Debug)]
pub struct Reboots {
    /// The counts as this boot found them, each 0 once this boot has set it
    /// back.
    found: Counts,
    /// Why the counts can't be trusted. It stays so for the whole boot.
    broken: Option<Limit>,
    settled: bool,
    /// When it has been up for a day. None after that.
    day_at: Option<u64>,
    /// It would have rebooted, and says next at this time that it waits.
    waits_at: Option<u64>,
}

impl Reboots {
    /// Counts this boot, which begins `now`. **Call it before anything that
    /// may fail,** and before the last boot's report is said. `region` is None
    /// if there is none that can be used.
    pub fn begin(region: Option<&mut impl Memory>, now: u64) -> Reboots {
        let mut this = Reboots {
            found: Counts::default(),
            broken: Some(Limit::NoRegion),
            settled: false,
            day_at: Some(now.saturating_add(DAY_MS)),
            waits_at: None,
        };
        if let Some(mem) = region {
            this.found = counts(mem).unwrap_or_default();
            this.broken = None;
            this.keep(mem, this.found.one_more());
        }
        this
    }

    /// Writes the counts, and looks whether they are there.
    fn keep(&mut self, mem: &mut impl Memory, new: Counts) {
        set_counts(mem, new);
        if counts(mem) != Some(new) {
            self.broken = Some(Limit::NotKept);
        }
    }

    /// The counts as this boot found them.
    pub fn found(&self) -> Counts {
        self.found
    }

    /// Why this boot may not restart the node. None if it may.
    pub fn limit(&self) -> Option<Limit> {
        let Counts { failed, short } = self.found;
        self.broken
            .or((failed >= MOST_FAILED).then_some(Limit::Failed(failed)))
            .or((short >= MOST_SHORT).then_some(Limit::Short(short)))
    }

    /// Whether the node waits for a person: a limited boot would have
    /// rebooted.
    pub fn waits(&self) -> bool {
        self.waits_at.is_some()
    }

    /// Which boot of a row this one is.
    pub fn row(&self) -> Row {
        let Counts { failed, short } = self.found.one_more();
        if !self.settled {
            Row::Failed(failed)
        } else if self.day_at.is_some() {
            Row::Short(short)
        } else {
            Row::None
        }
    }

    /// The boot has settled.
    pub fn settled(&mut self, region: Option<&mut impl Memory>) {
        if self.waits() {
            return;
        }
        self.settled = true;
        self.found.failed = 0;
        if let Some(mem) = region {
            let new = Counts {
                failed: 0,
                ..counts(mem).unwrap_or_default()
            };
            self.keep(mem, new);
        }
    }

    /// The plan wants a reboot, `now`. None if it is to be done, else why not:
    /// the node stays as it is.
    pub fn reboot(&mut self, now: u64) -> Option<Limit> {
        let limit = self.limit();
        if limit.is_some() {
            self.waits_at = Some(now.saturating_add(AGAIN_MS));
        }
        limit
    }

    /// When something is next due.
    pub fn at(&self) -> Option<u64> {
        self.day_at.into_iter().chain(self.waits_at).min()
    }

    /// What is due `now`, if anything is. Ask again until nothing is.
    pub fn due(&mut self, now: u64, region: Option<&mut impl Memory>) -> Option<Due> {
        if self.waits_at.is_some_and(|at| now >= at) {
            self.waits_at = Some(now.saturating_add(AGAIN_MS));
            return Some(Due::Waits);
        }
        if self.day_at.is_none_or(|at| now < at) {
            return None;
        }
        self.day_at = None;
        // The cause of a reboot that wasn't done is still there.
        if self.waits() {
            return None;
        }
        self.found.short = 0;
        if let Some(mem) = region {
            let new = Counts {
                short: 0,
                ..counts(mem).unwrap_or_default()
            };
            self.keep(mem, new);
            // With both counts at 0 the next boot couldn't tell that this one
            // ended without a word.
            why(mem, format_args!("{SILENT}"));
        }
        Some(Due::Day)
    }
}

/// What a boot of more than a day leaves for the next one, in case that it
/// ends without a word.
pub const SILENT: &str = "it was up for more than a day, and the root server didn't end it";

/// Writes why the node reboots, for the next boot to say.
pub fn why(mem: &mut impl Memory, line: fmt::Arguments<'_>) {
    let mut w = Writer::begin(mem, Owner::RootServer);
    w.text(line);
    w.commit();
}

/// A shutdown begins, for `reason`. One that a person asked for forgets both
/// counts, and one that isn't for a failure the count of the boots that didn't
/// settle.
pub fn ends(mem: &mut impl Memory, reason: Reason) {
    let old = counts(mem).unwrap_or_default();
    let new = match reason {
        Reason::FAILURE => return,
        Reason::OPERATOR | Reason::POWER_KEY => Counts::default(),
        _ => Counts { failed: 0, ..old },
    };
    set_counts(mem, new);
    // It ends in order.
    clear(mem, Owner::RootServer);
}
