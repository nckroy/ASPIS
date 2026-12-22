// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot's seed and the processes' request-ID prefixes (ADR 0021; ADR
//! 0071, rule 1).
//!
//! C21 owns this file.

use aspis_rt::interfaces::cnode::v1::types::Rights;

use crate::routes::{Answer, Boot};
use crate::slots::delete;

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
/// has it [`Answer::Absent`]. So has every run after the first that got it:
/// a seed is used once.
///
/// Nobody here reads the page, or maps it. Its next holder may write to it
/// too, to erase what it has read.
pub fn seed(boot: &Boot) -> Answer {
    Answer::of(boot.seed.get(), Rights(Rights::READ.0 | Rights::WRITE.0))
}

/// The seed's one entry runs, with a copy of the seed. The root server's own
/// goes, so the entry alone has it.
pub fn given(boot: &Boot) {
    if let Some(slot) = boot.seed.take() {
        delete(&slot);
        log!(INFO, "the seed is given, and nobody else has it");
    }
}
