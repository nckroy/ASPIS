// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a source can be, and what each kind earns (ADR 0076, rules 2 and 3).

use crate::limits::{Cutoffs, HARDWARE, HARDWARE_CREDIT, JITTER};

/// What a source is. The service's program knows it from the role of the
/// grant that a session was bound on, or because the session is its own. A
/// source never says it.
///
/// The values are `source_kind`'s of `aspis.entropy/1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    /// The virtio entropy device.
    VirtioRng = 1,
    /// The seed that storage kept from the last run.
    PersistedSeed = 2,
    /// What an operator brought.
    Operator = 3,
    /// The Raspberry Pi 4's generator. It has no row in the table until C63
    /// writes one, and is refused.
    Pi4Rng = 4,
    /// The register RNDRRS, which the service's sampler reads.
    Rndrrs = 5,
    /// The processor's timing, which the sampler measures.
    Jitter = 6,
}

/// The kinds that the service uses, in the order of its rows.
pub const USED: [Kind; ROWS] = [
    Kind::VirtioRng,
    Kind::PersistedSeed,
    Kind::Operator,
    Kind::Rndrrs,
    Kind::Jitter,
];

/// How many there are.
pub const ROWS: usize = 5;

impl Kind {
    /// The place of the kind's row, if the service uses it.
    pub fn row(self) -> Option<usize> {
        USED.iter().position(|&k| k == self)
    }

    /// The bits that an octet earns, once the start-up test has passed.
    pub fn credit(self) -> u32 {
        match self {
            Kind::VirtioRng | Kind::Rndrrs => HARDWARE_CREDIT,
            // Never for a persisted seed and an operator's octets (ADR 0021,
            // rule 4). Not yet for jitter and the Pi 4's generator (C63).
            Kind::PersistedSeed | Kind::Operator | Kind::Pi4Rng | Kind::Jitter => 0,
        }
    }

    /// Whether what it earns counts as physical (ADR 0076, rule 7).
    pub fn physical(self) -> bool {
        matches!(self, Kind::VirtioRng | Kind::Rndrrs)
    }

    /// Its tests' cutoffs. None is a source that gives too few octets to
    /// test, and earns nothing.
    pub fn cutoffs(self) -> Option<Cutoffs> {
        match self {
            Kind::VirtioRng | Kind::Rndrrs => Some(HARDWARE),
            Kind::Jitter => Some(JITTER),
            Kind::PersistedSeed | Kind::Operator | Kind::Pi4Rng => None,
        }
    }
}

/// How a source does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// It gave nothing in this boot.
    Absent,
    /// Its start-up test runs.
    Starting,
    /// It passed the start-up test, and no test failed since.
    Healthy,
    /// It failed for good in this boot.
    Stopped,
    /// Its octets are mixed in, and aren't tested.
    Untested,
}

/// What `status` says of a source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceStatus {
    pub kind: Kind,
    pub state: State,
    /// How often one of its tests failed in this boot.
    pub alarms: u32,
    /// The bits it earned since the last reseed, and still has.
    pub credit: u32,
}
