// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service: the node's identity, its keys, and their signatures (ADR
//! 0086; ADR 0087). What it does is `crates/keys`', and how it talks to its
//! clients and servers `crates/key-sessions`', both tested on the host. Here
//! are its two threads, its heap, its clock and its log.
//!
//! | Thread | Does | Priority | Time |
//! |---|---|---|---|
//! | [`server`], **S** | All sessions, every key and every signature | [`setup::SERVER_AT`] | The variable `SERVER_US`, on core 2 |
//! | Main ([`setup`], then [`search`]), **W** | The search for a key's primes, and nothing else | The entry's | The entry's, on core 3 |
//!
//! **S isn't the main thread** because no eventcount can be bound to that one,
//! and S has to hear of W's results while it waits for clients. So W makes S,
//! hands it the process, and keeps two eventcounts.
//!
//! **The search has a core to itself where there are four,** since the time
//! that it takes says something about the primes ([ADR 0069], rule 3). It
//! calls nobody. The two threads share one record
//! ([`aspis_keys::job::Job`]), and no object of either one's heap.
//!
//! **Ready means that it takes calls,** and not that there is a key. A search
//! may take minutes on a slow machine, and the entropy service or the storage
//! server may not answer yet. Clients wait on the eventcount of
//! `aspis.keys.manage/1.wait_points`.
//!
//! **Secrets.** The heap clears every block that is freed. Each thread clears
//! its stack after work with a key, and S its message buffer too. The log
//! gets fixed words and integers alone, which `cargo xtask lint` checks.
//! **The genesis slot isn't sealed yet:** whoever has the disk has the genesis
//! key, without the passphrase (ADR 0086, rule 6). The other keys are in the
//! volume, which is encrypted.
//!
//! **When it can't go on,** the process ends and starts again: every key is
//! on the disk before anybody hears of it, so nothing is lost.
//!
//! **A test build** can take its keys from a committed stock (`test_keys`).
//! No production build has that.
//!
//! [ADR 0069]: ../../../docs/decisions/0069-cryptography-libraries.md

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value, as everywhere in ASPIS's programs.
#![allow(clippy::result_large_err)]

extern crate alloc;

mod outside;
mod record;
mod search;
mod server;
mod setup;
#[cfg(aspis_test_build)]
mod test_keys;

use aspis_keys::job::Job;
use aspis_rt::heap::{Arenas, Heap};
use aspis_rt::start::{Start, for_good};

/// S's arena. An open key takes 158,824 octets, and there are seven at the most
/// (`crates/keys`' tests count them). The fullest moment is a certificate by
/// the genesis key beside six live ones: it reaches 1,298,672 octets of the
/// arena on the host (`crates/rt/tests/heap_key.rs`), and 1,414,075 in QEMU
/// with the rest of what S holds. An eighth stays free, which 1.5 MiB wouldn't
/// leave.
const SERVER_HEAP: usize = 1792 << 10;
/// W's.
const SEARCH_HEAP: usize = 256 << 10;

/// **The first thread that claims an arena has the first,** so S claims
/// before W may ([`server::run`]), and nobody allocates before that.
#[global_allocator]
static HEAP: Heap<SERVER_HEAP, SEARCH_HEAP> = Heap::new(Arenas::new());

/// What S asks W for, and what W finds.
static JOB: Job = Job::new();

fn main(start: &mut Start<'_>) -> u64 {
    for_good(start, setup::run)
}

aspis_rt::entry!(main);
