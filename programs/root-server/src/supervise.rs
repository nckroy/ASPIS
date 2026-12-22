// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What an entry's end means for the boot (ADR 0082).
//!
//! C73 owns this file, and replaces the interim policy with its
//! supervision: restarts within bounds, and a reboot when a critical entry
//! can't be kept running.

use aspis_boot::plan::Interim;

/// The policy that B gives to `Plan::new`.
pub fn policy() -> Interim {
    Interim
}
