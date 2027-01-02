// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server (ADR 0073; C19): the node's first process. It reads the
//! boot manifest in the initial image, starts the servers that the manifest
//! names, in order, and does what each one's end calls for.
//!
//! # Its threads
//!
//! | Thread | Module | Does | Never does |
//! |---|---|---|---|
//! | **B**, the first | [`boot`] | Runs the boot's plan: starts entries, waits, asks them whether they still answer, ends them | Serves anybody |
//! | **S** | [`manager`], [`serve`] | Serves `aspis.manager` | Calls a server, or waits for B |
//! | **K** | [`watch`] | Takes the kernel's messages: faults, memory requests | Calls a server, or waits for B |
//! | **D** | [`devices`], [`serve`] | Serves `aspis.device_authority` to the device manager | Makes a capability, or waits for B |
//! | **P** | [`shutdown`], [`serve`] | Serves `aspis.root`: who may turn the node off. Starts the one shutdown | Calls a server, or waits for one |
//! | **W** | [`shutdown`] | Runs the one shutdown, up to the power object. It takes nothing of the core before | Waits for B, S, K or P |
//! | **M**, in test builds | `monitor` | Answers commands typed on the serial line | Uses a capability of an entry |
//!
//! B calls servers that it started, and such a server may at that moment be
//! calling S, or waiting for memory that K lends. S, K, D and P wait for
//! nobody, so no cycle can form. How they talk is in [`cells`].
//!
//! # What it must never do
//!
//! - **Fault.** None of its threads has a fault endpoint, so a fault of one
//!   stops the node, and nothing runs on after a broken root server (ADR
//!   0082, rule 6). It also means that no page of its own may be missing:
//!   its image and its first stack are resident from the boot, and every
//!   other stack is touched before the first entry starts.
//! - **Map what another process can take away.** The originals of what it
//!   maps are its own or the kernel's, and no entry gets a right to revoke
//!   them.
//!
//! # Its files, and who fills them in
//!
//! | File | Holds | Later |
//! |---|---|---|
//! | [`boot`] | B: the start-up order and the plan's loop | |
//! | [`serve`], [`manager`] | the loop of every serving thread; `aspis.manager` | |
//! | [`watch`] | K | |
//! | [`cells`], [`threads`], [`slots`], [`cores`], [`log`] | how threads talk, how they are made, the capability slots, the cores online, the log | |
//! | [`entry`](mod@entry), [`jobs`], [`grants`], [`routes`] | the steps of a start and an end | C22: the cache job, in [`jobs`] |
//! | [`programs`] | the job for the programs that an entry starts itself | |
//! | [`memory`] | the bank, the store, the pool, lending | |
//! | [`lending`] | the calls to the memory server | |
//! | [`devices`] | the interrupt controller's and the SMMUv3's tables, D, the drivers' device memory and interrupts | |
//! | [`entropy`] | the seed, the restore eventcount, request-ID prefixes and the root server's own grant for them | |
//! | [`display`] | the framebuffers | C24 |
//! | [`ask`] | the calls to a server: whether it still answers, whether it finishes, and those to the watchdog's driver | |
//! | [`shutdown`] | the machine's power: P and W | C20b: the power key's driver |
//! | [`supervise`] | the bridge to the policy for what an end means; the watchdog in a shutdown | |
//! | [`last_boot`] | the panic region: the last boot's report, the counts of the boots that went wrong, and why this one reboots | |
//! | `monitor` | the boot monitor, in test builds | |
//!
//! A route that a later chunk builds answers "not built yet"
//! ([`routes::Answer::NotYet`]). An entry that has one isn't started, and
//! the boot goes on.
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

mod ask;
mod boot;
mod cells;
mod cores;
mod devices;
mod display;
mod entropy;
mod entry;
mod grants;
mod jobs;
mod last_boot;
mod lending;
mod manager;
mod memory;
#[cfg(aspis_test_build)]
mod monitor;
mod programs;
mod routes;
mod serve;
mod shutdown;
mod slots;
mod status;
mod supervise;
mod threads;
mod watch;

use aspis_rt::start::Start;

/// The first thread, B.
fn main(start: &mut Start<'_>) -> u64 {
    boot::run(start)
}

aspis_rt::entry!(main, panic = log::panic);
