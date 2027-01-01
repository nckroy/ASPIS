// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shell's threads: their core, their shares and their priorities, in one
//! place for the program and for the boot manifest's row.
//!
//! The first thread comes before the second, so a command that takes the core
//! for good keeps it from nothing: it still sees a STOP, and still answers
//! that it is alive.

/// The endpoint, as the boot manifest and the process manager name it. Who started
/// the shell alone calls there.
pub const ENDPOINT: &str = "lifecycle";
/// The grant on dm.
pub const PAD: &str = "pad";

/// The core of every thread, modulo the cores online.
pub const CORE: u16 = 1;

/// A thread's budget and period, in microseconds, and its priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub budget_us: u32,
    pub period_us: u32,
    pub priority: u8,
}

/// The period of every thread. In the boot test a line takes 1 ms of the first
/// thread, 2 ms of the second and 0.4 ms of dm's waker. A command that needs less than its thread's
/// budget isn't interrupted.
pub const PERIOD_US: u32 = 100_000;

/// The one that waits: lines, STOPs, the questions of who started it.
pub const FIRST: Share = Share {
    budget_us: 1_500,
    period_us: PERIOD_US,
    priority: 100,
};
/// The one that runs commands.
pub const SECOND: Share = Share {
    budget_us: 3_000,
    period_us: PERIOD_US,
    priority: 90,
};
/// The one that waits for dm's eventcount, and rings the first one's bell.
pub const WAKER: Share = Share {
    budget_us: 500,
    period_us: PERIOD_US,
    priority: 100,
};

/// The entry's share, 5% of a core for all of its threads.
pub const WHOLE_US: u32 = FIRST.budget_us + SECOND.budget_us + WAKER.budget_us;
const _: () = assert!(WHOLE_US * 100 == 5 * PERIOD_US);

/// In how long it must answer that it lives (ADR 0082, rule 7). Its first thread
/// waits for dm alone, for 2 s at most.
pub const LIVENESS_MS: u32 = 20_000;
