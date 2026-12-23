// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the name service (C23; ADR 0078).
//!
//! **A production image has none yet.** Only the boot test's tables call
//! [`server`] (`crate::test_entries`).

use crate::table::{Entry, Resource, StopPhase, Thread, role};

/// The name service's entry. The arguments `root.names.` are its own.
pub const NAMES: &str = "names";
/// Its executable's name.
pub const PROGRAM: &str = "name-service";
/// Its endpoint (`programs/name-service/src/main.rs`).
pub const ENDPOINT: &str = "names";
/// Its priority: above its clients'.
pub const NAMES_AT: u8 = 130;
/// Its core.
pub const CORE: u16 = 2;

/// None until C23's last step.
pub fn entries() -> Vec<Entry> {
    Vec::new()
}

/// The name service.
///
/// - **1% of core 2,** 1 ms in every 100 ms. A start takes some 20 ms of
///   processor time in QEMU, where each piece of code is slow the first time
///   that it runs. With 1 ms in 500 ms it wasn't ready in 10 s.
/// - **10 s to be ready, and no more.** The root server's calls for the
///   grants of one client's start have that time together
///   (`aspis_boot::plan`), and when it is over the service is ended for not
///   answering. The boot goes on without it. The start and six such calls,
///   which is what a client may need, each take less than a third of it on a
///   fast machine.
/// - **A larger share before a program of a production image names anything
///   through it.** One client can use all of this one, and then every other
///   waits.
/// - A shutdown doesn't ask it, since it has nothing to save (ADR 0081, rule
///   4).
pub fn server() -> Entry {
    Entry::server(NAMES, PROGRAM)
        .role(role::NAMES)
        .thread(
            Thread::on(CORE)
                .priority(NAMES_AT)
                .budget_us(1_000, 100_000),
        )
        .serves(ENDPOINT, NAMES_AT)
        .route("log", Resource::LogWrite)
        .ready_within_ms(10_000)
        .may_be_late()
        .stops(StopPhase::Server)
}
