// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot monitor (ADR 0073, rule 11), in test builds alone.
//!
//! Step 6 of C19 fills it in: a thread of the lowest priority that reads
//! commands from the serial line (`aspis_boot::command`), and asks B for
//! what they want through its own cell (`aspis_boot::cells::Asker::Monitor`).

use aspis_boot::check::MONITOR_SHARE;
use aspis_rt::slots::Slots;
use aspis_rt::untyped::Pool;

use crate::threads::Maker;

/// Starts the monitor's thread, with `slots` and the share
/// [`MONITOR_SHARE`]. The arguments are as
/// [`crate::devices::start_server`]'s. For now it does nothing.
pub fn start(maker: &mut Maker, slots: Slots, own: &mut Slots, memory: &mut Pool<1>) {
    debug_assert_eq!(slots.remaining(), crate::slots::MONITOR_SLOTS);
    let _ = (maker, slots, own, memory, MONITOR_SHARE);
}
