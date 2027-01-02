// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's provider on this node: who has an account, how a person logs in,
//! and the tokens that they and their program get (ADR 0099; C38).
//! What it does is `crates/provider`'s, and how it talks to its clients and
//! servers `crates/provider-sessions`', both tested on the host. Here are its
//! one thread, its memory, its clock and its log.
//!
//! **One thread serves everybody in turn,** and one passphrase is checked at a
//! time. That is a turn of several seconds at the entry's share, and whoever
//! else calls waits meanwhile.
//!
//! **It is ready as soon as it takes calls,** before it has read its rows or the
//! realm's tree. Until then it says at the pad what it waits for.
//!
//! **Secrets.** A passphrase, a code, their hashes and the signatures under
//! tokens are here. So the heap clears every block that is freed. After each
//! turn the thread clears its stack, its message buffer and where the answer
//! was written. The log gets fixed words and integers alone, which `cargo xtask
//! lint` checks. The entry is `never_debug`, so nobody reads its memory.
//!
//! **The hash of a passphrase takes 64 MiB,** in a memory object of its own
//! ([`aspis_rt::heap::large`]). After the start the thread takes its pages a few
//! at a time between two calls, and keeps them. The entry's reservation has
//! room for them, so that they are there for whoever comes to log in. What a
//! hash leaves in them is cleared when it ends.
//!
//! **When it can't go on,** the process ends and starts again. A wrong try is
//! stored before it is checked, so no restart gives one back. The logins that
//! were open are over.
//!
//! **No production image has it yet** (`cargo xtask check-production`). ASPIS
//! has no enterprise number (ADR 0083, rule 9), without which no realm can be
//! founded, and the program that founds one isn't in production either.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value, as everywhere in ASPIS's programs.
#![allow(clippy::result_large_err)]

extern crate alloc;

#[cfg(aspis_test_build)]
mod dies;
#[cfg(aspis_test_build)]
mod guest;
#[cfg(aspis_test_build)]
mod measure;
mod record;
mod serve;

use aspis_driver::with;
use aspis_rt::heap::{Arenas, Clearing, ThreadPointer, large::Large};
use aspis_rt::start::Start;

/// What `check-production` looks for, as long as no production image may have
/// the provider (crate docs).
pub const MARKER: &[u8; 20] = b"ASPIS-REALM-PROVIDER";
/// Kept in a loaded segment of the program, whatever its linker drops.
#[used]
static KEPT: [u8; 20] = *MARKER;

/// The heap for all but the hash. **The realm's tree takes most of it.** The
/// provider keeps as large a one as the authorization service takes
/// ([`serve::BOUNDS`]), and for a while two. By their sizes two of the largest
/// have 30 MiB, and what is checked of tokens 1.5. A page is only taken when it
/// is written to, and a new realm's provider has a few MiB.
pub const HEAP_OCTETS: usize = 36 << 20;

type Arena = Arenas<ThreadPointer, HEAP_OCTETS, 0>;

/// It clears each block that is freed, that of the hash too.
#[cfg(not(aspis_test_build))]
#[global_allocator]
static HEAP: Clearing<Large<Arena>> = Clearing::new(Large::new(Arenas::new()));

/// A test build counts what the heap has.
#[cfg(aspis_test_build)]
#[global_allocator]
static HEAP: Clearing<Large<aspis_rt::heap::Counted<Arena>>> =
    Clearing::new(Large::new(aspis_rt::heap::Counted::new(Arenas::new())));

fn main(start: &mut Start<'_>) -> u64 {
    with(start, record::NAME, |p| {
        record::start(p);
        serve::serve(p)
    })
}

aspis_rt::entry!(main);
