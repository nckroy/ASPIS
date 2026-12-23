// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entropy service: the node's one source of randomness (ADR 0076; ADR
//! 0021). It serves `aspis.entropy/1` and `aspis.entropy.source/1` on the
//! endpoint `main`. Its logic is `crates/entropy`'s, tested on the host.
//!
//! **The root server asks it** whether it still takes calls
//! (`aspis.lifecycle`; ADR 0082, rule 7). The worker answers, on the root
//! server's own time. That says nothing of the sampler: a source that gives
//! nothing any more shows in `status`.
//!
//! | Thread | Does | Priority | Time |
//! |---|---|---|---|
//! | Main ([`setup`], then the guardian) | Makes the others, and keeps the worker going | Above the others | The entry's row |
//! | [`worker`], passive | Owns all state, and serves | [`setup::WORKER_AT`] | Its caller's, or the spare that the guardian lends |
//! | [`sampler`] | Reads the processor's sources, and gives the tick | [`setup::SAMPLER_AT`] | Its own |
//!
//! The worker calls nobody, so no cycle of calls goes through the service.
//! The sampler is a client of the worker, on two sessions that the worker
//! made for it. The root server's boot thread is one too.
//!
//! **When it can't go on,** the process ends, and the node starts again: the
//! class of its entry says so (ADR 0082, rule 2). What a client or a source
//! can cause never ends it.
//!
//! **Secrets.** No type here that holds one has `Debug`. The seed's page, the
//! samples and the answers are cleared once they are used. The pool and the
//! generator clear themselves.
//!
//! **The seed hook** of test builds is behind the feature `hook` (ADR 0076,
//! rule 13): with `root.entropy.seed=<hex>` on the kernel's command line, all
//! output comes from that seed. A production service doesn't have it, and
//! ignores the variable.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[cfg(all(feature = "hook", not(aspis_test_build)))]
compile_error!("the seed hook is for test builds: xtask gives the feature with their cfg");

mod outside;
mod sampler;
mod seed;
mod service;
mod setup;
mod worker;

use aspis_rt::start::{Start, for_good};

/// The exit codes. A line of the log goes before each.
mod code {
    /// The worker didn't get to its first receive in time.
    pub const NOT_STARTED: u64 = 1;
    /// The guardian stopped.
    pub const UNGUARDED: u64 = 2;
    /// The root server didn't take the report that the gate is open.
    pub const UNREPORTED: u64 = 3;
}

fn main(start: &mut Start<'_>) -> u64 {
    for_good(start, setup::run)
}

aspis_rt::entry!(main);
