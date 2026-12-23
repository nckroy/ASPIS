// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the memory server, which gets the pool (C83).

use aspis_memory::settings::LIVENESS_MS;

use crate::table::{Class, Entry, Resource, StopPhase, Thread, role};

/// The program's name in the image.
pub const PROGRAM: &str = "memory-server";

/// The memory server (ADR 0074).
///
/// - **Its threads** have 17% of core 1: three of them 1 ms in 20 ms, and one
///   1 ms in 50 ms. Two serve, at the priority of the highest of their
///   callers.
/// - **It never borrows,** since it is what lends. So its limit is its
///   reservation. Measured on QEMU, it takes some 445 pages with all of its
///   stacks, and 65 KiB of its 128 KiB for kernel objects. The entry's spawn
///   takes 64 pages more than the number here.
/// - **Its table** of 1,024 slots has one for each piece it can lend.
/// - **Its keep node** has a slot for each original of the node's memory, up
///   to 256, and its keep memory one page, which says where they lie.
/// - **It says that it hangs** when the thread that serves the jobs has been in
///   one call for half of its [`LIVENESS_MS`].
pub fn entries() -> Vec<Entry> {
    vec![
        Entry::server("memory", PROGRAM)
            .role(role::MEMORY)
            .thread(
                Thread::on(1)
                    .priority(128)
                    .max_priority(191)
                    .budget_us(1_000, 20_000),
            )
            .share(1, 17_000, 100_000)
            .serves_on_another_thread("manage", 191)
            .serves_on_another_thread("memory", 191)
            .pieces(18, 17)
            .pages(512, 512)
            .table_bits(10)
            .keep_slots(8)
            .keep_pages(1)
            .route("pool", Resource::Pool)
            .route("log", Resource::LogWrite)
            .class(Class::Reboot)
            .lifecycle()
            .liveness_ms(LIVENESS_MS)
            .stops(StopPhase::Last),
    ]
}
