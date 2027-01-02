// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization service: it keeps the realm's authorization tree, has its
//! roots signed, and writes the audit log (ADR 0016; ADR 0084; ADR 0091).
//! What it does is `crates/authz`', and how it talks to its
//! clients and servers `crates/authz-sessions`', both tested on the host. Here
//! are its one thread, its memory, its clock and its log.
//!
//! **It is ready as soon as it takes calls,** before it has asked anybody for
//! anything. The key service or the storage server may take minutes to answer,
//! and `status` says meanwhile that the service is starting. **Without a realm
//! it serves nothing else:** it says `no_realm`, and waits for the realm
//! ceremony.
//!
//! **One message, then at most one piece of its own work.** Each of the two is
//! a turn, which ends within [`LONGEST_TURN_MS`]. So whoever asks whether the
//! service hangs has an answer after two.
//!
//! **When it can't go on, the process ends and starts again.** A page of a
//! file that never comes ends it too. Every set was stored before its client
//! heard of it, and the next run puts back what wasn't.
//!
//! **It has no secret key.** The key service signs the roots, with a grant for
//! the tree's key alone.
//!
//! **ASPIS has no enterprise number yet** (ADR 0083, rule 9), without which no
//! realm can be founded. So a production build has none to give, and `found`
//! answers so. A build for the boot test has the number for documentation.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value, as everywhere in ASPIS's programs.
#![allow(clippy::result_large_err)]

extern crate alloc;

#[cfg(aspis_test_build)]
mod measure;
mod record;
mod serve;

use aspis_authz::limits::LONGEST_TURN_MS;
use aspis_driver::with;
use aspis_rt::heap::Arenas;
use aspis_rt::start::Start;

/// The heap. In QEMU it had 358 KiB at the most: after a set of 128 KiB of
/// records and one of 424 dirty pages, on a tree with 30,000 of its 32,768 nodes
/// (the boot test's `authz-full`). With a new realm of 63 records it had 339.
pub const HEAP_OCTETS: usize = 512 << 10;

type Arena = Arenas<aspis_rt::heap::ThreadPointer, HEAP_OCTETS, 0>;

/// It clears each block that is freed. That isn't needed here, but it is the
/// one heap that programs have.
#[cfg(not(aspis_test_build))]
#[global_allocator]
static HEAP: aspis_rt::heap::Clearing<Arena> = aspis_rt::heap::Clearing::new(Arenas::new());

/// A test build counts what the heap has.
#[cfg(aspis_test_build)]
#[global_allocator]
static HEAP: aspis_rt::heap::Clearing<aspis_rt::heap::Counted<Arena>> =
    aspis_rt::heap::Clearing::new(aspis_rt::heap::Counted::new(Arenas::new()));

// The root server asks for the time of `liveness_ms` whether it still takes
// calls (`tools/boot-manifest/src/entries/authz.rs`).
const _: () = assert!(2 * LONGEST_TURN_MS < 110_000);

fn main(start: &mut Start<'_>) -> u64 {
    with(start, record::NAME, |p| {
        record::start(p);
        serve::serve(p)
    })
}

aspis_rt::entry!(main);
