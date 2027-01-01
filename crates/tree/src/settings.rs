// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the realm's administrators may set (ADR 0112, proposed): the bounds and
//! the start value of each setting, and what a record of settings means.
//!
//! **This is the one place with these numbers.** The records' check
//! ([`record::check`](crate::record::check)) holds the bounds, so no value
//! outside them is ever stored, whoever sends it. Whoever reads a record gets
//! whole settings here, with the start values where it says nothing. A realm
//! or a node without a record has [`OfRealm::START`] or [`OfNode::START`].
//!
//! | Setting | Of | Start | Bounds |
//! |---|---|---|---|
//! | How long a login lasts | the realm | 24 hours | 1 hour to 30 days |
//! | Time without a key until the lock | the realm, and a person may have a shorter one | 15 minutes | 1 to 60 minutes |
//! | Days of logs, crash records and boot records | the realm | 30 | 7 to 3,650 |
//! | Days of crashed servers' copies | the realm | 30 | 7 to 3,650 |
//! | Windows at a time | a node | 256 | 1 to 384 |
//! | Shells at a time | a node | 256 | 1 to 384 |

use core::ops::RangeInclusive;

use crate::record::{NodeSettings, PrincipalRecord, RealmSettings};

/// A setting's start value and its bounds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Setting {
    /// What holds until somebody sets another.
    pub start: u32,
    /// The values that it may have.
    pub bounds: RangeInclusive<u32>,
}

impl Setting {
    const fn new(start: u32, bounds: RangeInclusive<u32>) -> Self {
        assert!(*bounds.start() <= start && start <= *bounds.end());
        Self { start, bounds }
    }

    /// Whether it may have this value.
    pub fn allows(&self, value: u32) -> bool {
        self.bounds.contains(&value)
    }

    /// The value that holds where a record says `value`. `None` if that is
    /// outside the bounds.
    fn holds(&self, value: Option<u32>) -> Option<u32> {
        let value = value.unwrap_or(self.start);
        self.allows(value).then_some(value)
    }
}

/// How long a login lasts, in seconds.
pub const LOGIN_S: Setting = Setting::new(86_400, 3_600..=2_592_000);
/// After how many seconds without a key or the pointer a screen locks. A
/// person's own time has these bounds too.
pub const LOCK_S: Setting = Setting::new(900, 60..=3_600);
/// For how many days a node keeps its logs, crash records and boot records.
pub const KEEP_DAYS: Setting = Setting::new(30, 7..=3_650);
/// The same for the encrypted copies of crashed servers' memory.
pub const KEEP_COPIES_DAYS: Setting = Setting::new(30, 7..=3_650);
/// How many windows a node allows at a time.
pub const WINDOWS: Setting = Setting::new(256, 1..=384);
/// How many shells.
pub const SHELLS: Setting = Setting::new(256, 1..=384);

/// All settings of a realm, each with the value that holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OfRealm {
    /// [`LOGIN_S`].
    pub login_s: u32,
    /// [`LOCK_S`]: the longest time for everybody. See [`lock_s`].
    pub lock_s: u32,
    /// [`KEEP_DAYS`].
    pub keep_days: u32,
    /// [`KEEP_COPIES_DAYS`].
    pub keep_copies_days: u32,
}

impl OfRealm {
    /// Those of a realm in which nobody has set any.
    pub const START: Self = Self {
        login_s: LOGIN_S.start,
        lock_s: LOCK_S.start,
        keep_days: KEEP_DAYS.start,
        keep_copies_days: KEEP_COPIES_DAYS.start,
    };

    /// What a record says. `None` if a value is outside its bounds, which a
    /// stored record never has.
    pub fn of(record: &RealmSettings<'_>) -> Option<Self> {
        Some(Self {
            login_s: LOGIN_S.holds(record.login_s)?,
            lock_s: LOCK_S.holds(record.lock_s)?,
            keep_days: KEEP_DAYS.holds(record.keep_days)?,
            keep_copies_days: KEEP_COPIES_DAYS.holds(record.keep_copies_days)?,
        })
    }
}

/// All settings of a node, each with the value that holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OfNode {
    /// [`WINDOWS`].
    pub windows: u32,
    /// [`SHELLS`].
    pub shells: u32,
}

impl OfNode {
    /// Those of a node for which nobody has set any.
    pub const START: Self = Self {
        windows: WINDOWS.start,
        shells: SHELLS.start,
    };

    /// What a record says, **as a whole:** a rule that joins two settings of a
    /// node belongs here, where the start values are filled in. There is none
    /// yet. `None` if a value is outside its bounds, which a stored record
    /// never has.
    pub fn of(record: &NodeSettings<'_>) -> Option<Self> {
        Some(Self {
            windows: WINDOWS.holds(record.windows)?,
            shells: SHELLS.holds(record.shells)?,
        })
    }
}

/// After how many seconds without a key or the pointer this person's screen
/// locks: the shorter of the realm's time and their own. So a realm that
/// lowers its time needs no change of anybody's record.
pub fn lock_s(realm: &OfRealm, person: &PrincipalRecord<'_>) -> u32 {
    person
        .lock_s
        .map_or(realm.lock_s, |own| own.min(realm.lock_s))
}
