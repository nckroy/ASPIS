// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shell as an entry (C87, step dm 5; ADR 0105, proposed), in the boot test's
//! tables `shell` and `shell-node` alone, whose dm is a stand-in
//! (`crate::test_shell`). **Beside the real dm the process manager starts the
//! shells** (`super::process_manager`), and they are no entries.

use aspis_interfaces::aspis::pad::v1 as pad;
use aspis_shell::shares::{self, CORE, ENDPOINT, FIRST, LIVENESS_MS, PAD};

use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The entry, and its executable's name.
pub const SHELL: &str = aspis_process_manager::shares::SHELL;

/// What it may do with dm: what every program in a pad may, and take the pads of
/// a login. **It has no other grant.** Whatever a command needs, dm asks for with
/// the rights of the person who is logged in.
const GROUPS: &[&str] = &["program", "shell"];

/// The pages that a run has from the start, 3 MiB: its program, both heaps, the
/// stacks, and the rooms for long messages.
const PAGES: u32 = 768;
/// The most that it may use, 4 MiB.
const LIMIT: u32 = 1_024;

/// It has nothing to save, and nobody waits for a line of its at a shutdown.
const STOPS_MS: u32 = 1_000;
const READY_WITHIN_MS: u32 = 20_000;

/// The shell, whose pads come from the entry `dm` at its endpoint `at`. It is
/// ready before anybody has logged in.
///
/// A run that ends after `lo`, or since its pad was closed, was done. When dm
/// ends, the shell does too, and starts again with it. It has the bound of any
/// other entry (ADR 0082, rule 1).
///
/// What a person types goes through it, a passphrase at the wrong place too. So
/// nobody may debug it.
pub fn shell(dm: &str, at: &str) -> Entry {
    let thread = Thread::on(CORE).priority(FIRST.priority);
    Entry::server(SHELL, SHELL)
        // It needs dm alone.
        .without_previous()
        .thread(thread.budget_us(shares::WHOLE_US, shares::PERIOD_US))
        .serves_on_another_thread(ENDPOINT, FIRST.priority)
        .grant(
            PAD,
            dm,
            at,
            None,
            vec![allows(pad::ID, pad::META.major, Some(GROUPS))],
        )
        .restart_with()
        .route("log", Resource::LogWrite)
        .pages(PAGES, LIMIT)
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .never_debug()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Workload)
}
