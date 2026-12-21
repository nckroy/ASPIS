// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The priorities and CPU shares that keep the fuzzer running whatever the
//! random calls do, so that "no progress" is a finding and never the
//! scheduler obeying a random call. `tests/sandbox.rs` checks them against
//! each other with the kernel's own share check.
//!
//! - **Priority.** Every thread in the pool has a maximum controlled
//!   priority of at most [`POOL_MCP`], below [`EXECUTOR_PRIORITY`], and the
//!   kernel bounds `thread/set_priority` by it. So no random call can put a
//!   pool thread level with an executor. Equal wouldn't do: a context may
//!   hold a budget equal to its period, up to an hour, and yields to its
//!   equals only when that ends.
//! - **Share.** On each core from 1, an executor has 9 ms in every 10. The
//!   victims' job and the arena's job, where the pool's objects live, share
//!   the last one. The root job's share is one whole core, so an executor
//!   can't have it all. The kernel refuses a context past its job's share.
//! - **Core 0** is the supervisor's. The pool holds no scheduling control
//!   for it.

/// The supervisor's priority, on core 0.
pub const SUPERVISOR_PRIORITY: u8 = 255;
/// The executors' priority, on the cores from 1.
pub const EXECUTOR_PRIORITY: u8 = 100;
/// The highest maximum controlled priority of any thread in the pool.
pub const POOL_MCP: u8 = 50;
/// The victims' priority at the start.
pub const VICTIM_PRIORITY: u8 = 40;

/// The period of every share below, in microseconds.
pub const PERIOD_US: u64 = 10_000;
/// An executor's budget, and its job's share of each core from 1.
pub const EXECUTOR_BUDGET_US: u64 = 9_000;
/// The victims' job's share of each core from 1.
pub const VICTIMS_BUDGET_US: u64 = 600;
/// The arena's job's share of each core from 1, for the contexts random
/// calls configure.
pub const ARENA_BUDGET_US: u64 = 400;

/// The most executors, one a core from core 1.
pub const MAX_EXECUTORS: u8 = 3;
/// The most victims, one a core from core 1.
pub const MAX_VICTIMS: u8 = 3;
/// The most executors and victims the supervisor runs, whatever a
/// program's header says ([`crate::program::Program::fit`]): all of them.
/// A machine of fewer cores runs fewer, one of each on a core from core 1.
pub const RUN_EXECUTORS: u8 = MAX_EXECUTORS;
pub const RUN_VICTIMS: u8 = MAX_VICTIMS;

/// The longest a [`crate::program::Choice::Soon`] deadline is away, in
/// microseconds.
pub const SOON_US: u64 = 5_000;
/// The most instructions between two debug exceptions that a program may
/// ask for: the interval is below this.
pub const MAX_STEP_INTERVAL: u64 = 1_024;
