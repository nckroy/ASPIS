// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process manager's own threads: their core, their shares and their
//! priorities, in one place for the program and for the boot manifest's row.
//!
//! | Thread | Does |
//! |---|---|
//! | main, dm's waker | waits for dm's eventcount, and rings the bell of the first |
//! | faults | takes the message of a program that ended or crashed, and rings the same bell |
//! | first | everything else but the end of jobs |
//! | second | ends jobs, which clears their memory on its time |
//!
//! The first three are what the record calls the first thread, and have its share
//! together: the other two do nothing but wait for it.

/// The endpoint, as the boot manifest names it: the programs, the node manager and
/// the root server call there.
pub const ENDPOINT: &str = "main";
/// The grant on dm, and the one on the entropy service.
pub const DM: &str = "dm";
pub const ENTROPY: &str = "entropy";

/// The variable with the number of programs that may run at once, which the row
/// says: 1 to [`PROGRAMS`](crate::limits::PROGRAMS).
pub const PROGRAMS: &str = "PROGRAMS";

/// The core of all four, modulo the cores online.
pub const CORE: u16 = 0;

/// A thread's budget and period, in microseconds, and its priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub budget_us: u32,
    pub period_us: u32,
    pub priority: u8,
}

pub const PERIOD_US: u32 = 100_000;

/// The one that decides. It runs no higher than dm's endpoint is served at, which
/// it calls, and no lower than the node manager, which calls it.
pub const FIRST: Share = Share {
    budget_us: 2_200,
    period_us: PERIOD_US,
    priority: 120,
};
pub const WAKER: Share = Share {
    budget_us: 400,
    ..FIRST
};
pub const FAULTS: Share = Share {
    budget_us: 400,
    ..FIRST
};
/// The one that ends jobs. It comes after everybody else on the core.
pub const SECOND: Share = Share {
    budget_us: 8_000,
    period_us: PERIOD_US,
    priority: 90,
};

/// The entry's share, for all of them: 11% of a core.
pub const WHOLE_US: u32 = FIRST.budget_us + WAKER.budget_us + FAULTS.budget_us + SECOND.budget_us;
const _: () = assert!(WHOLE_US * 100 == 11 * PERIOD_US);

/// In how long it must answer that it lives (ADR 0082, rule 7). A turn has at most
/// a start, a question to a program, and a few calls to dm.
pub const LIVENESS_MS: u32 = 20_000;

/// The program that it starts, by its name in the initial image, which is its name
/// in `pst` too. There is one so far.
pub const SHELL: &str = "shell";
/// The priority of a program's main thread, and the most that it may give one of
/// its own.
pub const PROGRAM_PRIORITY: u8 = 100;
/// The names of what a program gets beside its session with the process manager.
pub const LOG: &str = "log";
pub const PAD: &str = "pad";
pub const LIFECYCLE: &str = "lifecycle";
