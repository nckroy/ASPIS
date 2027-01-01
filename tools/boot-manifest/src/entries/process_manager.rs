// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the process manager (ADR 0113, proposed), which starts the shells
//! of whoever is logged in on dm's pads, and ends them with the logout.
//!
//! **No production table has it yet:** it comes with dm, and dm with the login.

use aspis_boot::programs::PROGRAMS_PROGRAM;
use aspis_interfaces::aspis::{
    entropy::v1 as randomness, pad::programs::v1 as programs, status::v1 as status,
};
use aspis_process_manager::limits::{ROOM_BUDGET_US, ROOM_CORE, ROOM_PAGES, ROOM_PERIOD_US, ROOMS};
use aspis_process_manager::shares::{
    CORE, DM, ENDPOINT, ENTROPY, FIRST, LIVENESS_MS, PERIOD_US, PROGRAMS, WHOLE_US,
};

use super::entropy;
use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The entry. Its programs' lines in the log are `programs`, and its own have this
/// name.
pub const PROCESSES: &str = "processes";
/// Its executable's name, which the check knows.
pub const PROGRAM: &str = PROGRAMS_PROGRAM;

/// The node manager's grant on it (`aspis_node_manager::behind::PROGRAMS`, which a
/// test compares).
pub const SHOWN: &str = "programs";

/// The pages that it has for itself, 1.5 MiB, and the most that it may use, 2 MiB.
/// Its programs' are beside these.
const PAGES: (u32, u32) = (384, 512);
/// What its programs have, and can have: nobody lends them more.
const PROGRAMS_PAGES: u32 = ROOMS as u32 * ROOM_PAGES as u32;
/// The piece of their job, 512 KiB: 64 KiB for each program, and 4 KiB for the
/// record of each job (`programs/process-manager/src/jobs.rs`).
const PROGRAMS_PIECE_BITS: u8 = 19;

/// It has nothing to save. Its programs end with it, and a person's line is lost
/// at a shutdown in any case.
const STOPS_MS: u32 = 1_000;
const READY_WITHIN_MS: u32 = 20_000;

/// The process manager, for `count` programs at most at a time, whose pads come
/// from the entry `dm` at its endpoint `at`. It is ready before anybody has logged
/// in, and starts a shell once a pad wants one.
///
/// **It is never given up** (ADR 0082, rule 1), since a person has no shell
/// without it. So its grants are of two kinds:
///
/// - on dm one with `restart_with`: when dm ends, it ends too, with all of its
///   programs, and starts again with dm;
/// - on the entropy service one that it starts without, for the request IDs of its
///   programs. Without that service it starts none, and tries again.
///
/// Its programs have core 1, with room for one more than may run: the next login's
/// first shell doesn't wait until the last login's memory is cleared.
///
/// What people type goes through its programs, whose memory it could read. So
/// nobody may debug it.
pub fn process_manager(count: usize, dm: &str, at: &str) -> Entry {
    let thread = Thread::on(CORE).priority(FIRST.priority);
    let whole = (ROOMS as u64 * ROOM_BUDGET_US) as u32;
    Entry::server(PROCESSES, PROGRAM)
        // It needs dm alone.
        .without_previous()
        .thread(thread.budget_us(WHOLE_US, PERIOD_US))
        .serves_on_another_thread(ENDPOINT, FIRST.priority)
        .grant(
            DM,
            dm,
            at,
            None,
            vec![allows(programs::ID, programs::META.major, None)],
        )
        .restart_with()
        .grant(
            ENTROPY,
            entropy::ENTROPY,
            entropy::MAIN,
            None,
            vec![allows(
                randomness::ID,
                randomness::META.major,
                Some(&["draw"]),
            )],
        )
        .start_without()
        .route("log", Resource::LogWrite)
        .env(PROGRAMS, count.to_string())
        .pages(PAGES.0, PAGES.1)
        // Its own table of 1,024 slots, and the programs' piece beside its own.
        .pieces(20, 18)
        .table_bits(10)
        .programs(PROGRAMS_PAGES, PROGRAMS_PAGES, PROGRAMS_PIECE_BITS)
        .programs_share(ROOM_CORE, whole, ROOM_PERIOD_US as u32)
        .never_given_up()
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .never_debug()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Workload)
}

/// The node manager `node`, which shows the programs too (`pst`). It goes on
/// without the process manager, and has no programs to show then.
pub fn shows_programs(node: Entry) -> Entry {
    node.grant(
        SHOWN,
        PROCESSES,
        ENDPOINT,
        None,
        vec![allows(status::ID, status::META.major, Some(&["read"]))],
    )
    .start_without()
}
