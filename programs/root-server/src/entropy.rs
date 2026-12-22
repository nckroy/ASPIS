// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot's seed and the processes' request-ID prefixes (ADR 0021; ADR
//! 0071, rule 1).
//!
//! C21 owns this file.

use crate::routes::Answer;

/// The request-ID prefix of this boot's `spawn`th process, counted from 1.
///
/// None fails the start: a process without one, or with another's, could
/// have its calls taken for another's.
///
/// It is the count, until the entropy service's gate opens. From then on a
/// prefix must be 64 random bits, which C21 adds here.
pub fn prefix(spawn: u64) -> Option<[u8; 8]> {
    // Number 0 is the root server's own.
    let n = u32::try_from(spawn).ok().filter(|&n| n > 0)?;
    Some(aspis_startup_block::spawn_prefix(n))
}

/// The route of the firmware's seed. A machine whose firmware gives none
/// has it [`Answer::Absent`].
pub fn seed() -> Answer {
    Answer::NotYet
}
