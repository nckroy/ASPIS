// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `job-handed` (ADR 0113, proposed): one entry with a
//! job for programs, and nobody else, not even a memory server. It stands in
//! for the process manager. What it does with the job is in
//! `programs/test-entry/src/handed.rs`, and the run that boots it in
//! `xtask/src/boot_test/handed.rs`.

use crate::table::{Entry, Resource, Thread};

/// The pages that its programs have, and may have: nobody lends them more.
pub const PAGES: u32 = 512;
/// The piece of their job, as a power of two in octets.
pub const PIECE_BITS: u8 = 17;
/// What they get of core 1, in microseconds.
pub const SHARE: (u32, u32) = (5_000, 40_000);

pub fn table() -> Vec<Entry> {
    let (budget, period) = SHARE;
    let e = Entry::server("job-handed", crate::test_entries::PROGRAM)
        .thread(Thread::on(1).budget_us(4_000, 40_000))
        .pages(256, 512)
        .pieces(19, 17)
        .programs(PAGES, PAGES, PIECE_BITS)
        .programs_share(1, budget, period)
        .never_debug()
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", "handed")
        .env("NAME", "job-handed")
        .env("PAGES", PAGES.to_string())
        .env("PIECE_BITS", PIECE_BITS.to_string())
        .env("BUDGET_US", budget.to_string())
        .env("PERIOD_US", period.to_string());
    vec![e]
}
