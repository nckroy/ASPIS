// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory server (ADR 0074; C83): it has the node's memory, and lends
//! it to the jobs that need more than they reserved.
//!
//! What it decides is in `aspis-memory`, and tested on the host. Here is
//! what does it: the threads, the capability slots and the kernel's calls.
//!
//! # Its threads
//!
//! | Thread | Module | Does | Waits for |
//! |---|---|---|---|
//! | **W**, the first | [`helper`] | Starts the others, and then what takes as long as the memory is large: resets, gives, take-backs, deletes | S's next task |
//! | **S** | [`state`] | Has all that is known of the memory. Lends it, answers the kernel, asks the pagers. Serves `aspis.memory.manage`, and `aspis.lifecycle` for itself and C | its endpoint, and the time |
//! | **C** | [`calls`] | Serves the jobs: `aspis.memory` and `aspis.memory.pager`. Has every session | its endpoint, and S's answer |
//! | **E** | [`release`] | Releases the badges of sessions that ended | C's next badge |
//!
//! S waits for no other thread, so no cycle can form. How they ask each
//! other is in [`aspis_memory::shared`]. When the root server asks whether the
//! server still takes calls, S says no if C has been in one turn for too long.
//!
//! **Two endpoints.** The kernel's requests and the root server's calls come
//! on one that no job has a capability to. So nothing that a job sends can
//! hold them up (ADR 0074, rule 5).
//!
//! # What it must never do
//!
//! - **Borrow.** Its job reserves all that it may ever hold, and it has no
//!   memory endpoint of its own. So a shortage of its own shows at its start.
//! - **End.** Everybody's memory depends on it, so its end stops the node
//!   (class `reboot`). A bug that it finds panics.
//!
//! The crate has no `unsafe` code of its own: `aspis-rt` holds it all.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[macro_use]
mod log;

mod calls;
mod helper;
mod release;
mod state;
mod table;

use aspis_memory::shared::Shared;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;

/// What the threads ask each other, and the rows' states.
static SHARED: Shared = Shared::new();

/// The eventcounts, each in a slot of W's. Any thread may advance one.
#[derive(Clone, Copy)]
struct Bells {
    /// Bound to S: C asks something, or W is done, or C is done with a row.
    state: CSlot,
    /// Bound to C: a job of a row has ended, or S asks whether C goes on.
    calls: CSlot,
    /// S answered C. C waits on it, and receives nothing meanwhile.
    answer: CSlot,
    /// S has a task for W, or C something to report. As the server starts,
    /// that S and C are ready.
    helper: CSlot,
    /// C has a badge for E.
    release: CSlot,
    /// The pressure eventcount, which every job may read.
    pressure: CSlot,
}

/// Milliseconds since the boot, from the node's virtual count.
fn ms(count: u64, hz: u64) -> u64 {
    let hz = hz.max(1);
    count / hz * 1_000 + count % hz * 1_000 / hz
}

/// The counts of so many milliseconds.
fn counts(ms: u64, hz: u64) -> u64 {
    ms.saturating_mul(hz) / 1_000
}

/// The microseconds from one count of the clock to another.
fn us(from: u64, to: u64) -> u64 {
    let counts = to.saturating_sub(from);
    aspis_rt::time::to_nanos(counts).map_or(0, |ns| ns / 1_000)
}

/// The first thread, W.
fn main(start: &mut Start<'_>) -> u64 {
    helper::run(start)
}

aspis_rt::entry!(main, panic = log::panic);
