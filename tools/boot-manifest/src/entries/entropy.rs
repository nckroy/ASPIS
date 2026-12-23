// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the entropy service, which gets the seed (ADR 0076; C21).
//!
//! It is the first, since everybody needs randomness, and the node starts
//! again when it ends. It gives the condition `gate` once its generator has
//! its first full seed.
//!
//! **Its share, 4% of core 0:** the guardian's 1 ms in 100 ms, which is the
//! main thread's, the spare's 1 ms in 50 ms and the sampler's 5 ms in 500 ms
//! (`programs/entropy-service/src/setup.rs`). The main thread starts with
//! 3 ms, and goes down to its 1 ms once it has set everything up, before the
//! other two get theirs. The server's own thread runs on its callers' time.
//!
//! **A shutdown** ends it with whoever holds secrets, before the storage is
//! gone, and it has nothing to save.

use crate::table::{Class, Entry, Resource, StopPhase, Thread, role};

/// The entry, its executable, and the endpoint that serves both of its
/// interfaces.
pub const ENTROPY: &str = "entropy";
pub const ENTROPY_SERVICE: &str = "entropy-service";
pub const MAIN: &str = "main";

/// The condition that the gate is open, which is the report of detail 1.
pub const GATE: &str = "gate";

/// The guardian's priority, and the server's, which is at or above every
/// client's.
const GUARDIAN_AT: u8 = 160;
const SERVES_AT: u8 = 151;

/// It uses 176, all of them from its start on: 128 are the server's stack
/// (the monitor's `jobs`, less the 64 of what the spawn engine makes).
const PAGES: u32 = 224;

/// It takes 3 s to be ready on a laptop, and three times as long on a slow
/// machine with other work.
const READY_WITHIN_MS: u32 = 20_000;

pub fn entries() -> Vec<Entry> {
    vec![entropy()]
}

/// The entropy service.
pub fn entropy() -> Entry {
    Entry::server(ENTROPY, ENTROPY_SERVICE)
        .role(role::ENTROPY)
        .class(Class::Reboot)
        .never_debug()
        .thread(
            Thread::on(0)
                .priority(GUARDIAN_AT)
                .budget_us(3_000, 100_000),
        )
        .ready_within_ms(READY_WITHIN_MS)
        .share(0, 4_000, 100_000)
        .pages(PAGES, PAGES)
        .serves_passively(MAIN, SERVES_AT)
        .route("seed", Resource::Seed)
        .route("restore", Resource::RestoreSignal)
        .route("log", Resource::LogWrite)
        .condition(GATE, 1)
        .stops(StopPhase::Secrets)
}
