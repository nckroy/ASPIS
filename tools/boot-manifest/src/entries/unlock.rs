// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The entry of the unlock service (ADR 0110), which asks for the disk's
//! passphrase once the node runs, in place of the boot stub. Only the Raspberry Pi
//! 4's table has it so far: the console that it asks at is on that board's USB-C
//! port.
//!
//! **It comes right after the drivers,** and asks as soon as it can. **The storage
//! server waits for its condition** [`UNLOCKED`], and comes last of all: whatever
//! comes after that waits for the person too.

use aspis_driver::console;
use aspis_interfaces::aspis::block::v1 as block;
use aspis_interfaces::aspis::console::v1 as talk;
use aspis_interfaces::aspis::entropy::v1 as randomness;

use super::devices::{BLOCK, CONSOLE, store_role};
use super::entropy;
use super::storage::{DISK, DISK_KEY, RANDOM};
use crate::table::{Entry, Resource, StopPhase, Thread, allows, condition, ready};

/// The unlock service's entry.
pub const UNLOCK: &str = "unlock";
/// Its executable's name.
pub const PROGRAM: &str = aspis_boot::check::UNLOCK_PROGRAM;
/// The page with the disk's key is as it stays: the disk is unlocked, or there is
/// nothing to unlock (`programs/unlock/src/main.rs`).
pub const UNLOCKED: &str = "unlocked";
const DONE: u32 = 1;

/// Below the servers that it calls.
const PRIORITY: u8 = 100;
/// The core that nobody else in the Raspberry Pi 4's table has a share of. The
/// derivation is work for the processor alone, and a person or the disk waits for
/// it, so it gets nearly all of that core. Afterwards the service does nothing.
const CORE: u16 = 3;
/// What it has without the derivation's memory.
const PAGES: u32 = 256;
/// The derivation's: `HEAP_PAGES` in the program, and the index of its object.
/// The memory server lends it, and gets it back before anybody waits for storage.
const HEAP_PAGES: u32 = (288 << 20) / 4_096;
const INDEX_PAGES: u32 = 512;

/// The service, for the disk that the entry `disk` drives and the console of the
/// entry `console`.
///
/// **It is critical,** as storage is, which can't start without it, and so are the
/// two drivers. It is ready at once, whoever is there to answer it.
pub fn unlock(disk: &str, console: &str) -> Entry {
    Entry::server(UNLOCK, PROGRAM)
        .thread(
            Thread::on(CORE)
                .priority(PRIORITY)
                .budget_us(18_000, 20_000),
        )
        .pages(PAGES, PAGES + HEAP_PAGES + INDEX_PAGES)
        .waits_for(ready(disk))
        .waits_for(ready(console))
        // A new disk's lock needs random numbers.
        .waits_for(condition(entropy::GATE))
        .grant(
            DISK,
            disk,
            BLOCK,
            store_role(disk),
            vec![allows(block::ID, block::META.major, Some(&["read"]))],
        )
        .grant(
            CONSOLE,
            console,
            CONSOLE,
            Some(console::UNLOCK),
            vec![allows(talk::ID, talk::META.major, None)],
        )
        .grant(
            RANDOM,
            entropy::ENTROPY,
            entropy::MAIN,
            None,
            vec![allows(
                randomness::ID,
                randomness::META.major,
                Some(&["draw"]),
            )],
        )
        .route("log", Resource::LogWrite)
        .route(DISK_KEY, Resource::DiskKey)
        .condition(UNLOCKED, DONE)
        .never_debug()
        .critical()
        .stops(StopPhase::Server)
}
