// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The entry of the update program (ADR 0111), which makes the system that runs the
//! normal one, if that was started for one time and the node works. Only the
//! Raspberry Pi 4's table has it: there the board's own bootloader chooses between
//! two systems on the disk.
//!
//! **Nobody waits for it, and nothing depends on it.** It is ready at once, and a node
//! that gives it up goes on, with the system that was the normal one before.

use aspis_driver::blk;
use aspis_interfaces::aspis::block::v1 as block;

use super::devices::BLOCK;
use super::storage::DISK;
use crate::table::{Entry, Resource, StopPhase, Thread, allows, ready};

/// Its entry, and its executable's name.
pub const UPDATE: &str = aspis_boot::check::UPDATE_PROGRAM;

/// Below storage, whose requests to the disk's driver so come first.
const PRIORITY: u8 = 100;

/// The program, for the disk that the entry `disk` drives.
pub fn update(disk: &str) -> Entry {
    Entry::server(UPDATE, UPDATE)
        .thread(Thread::on(2).priority(PRIORITY).budget_us(1_000, 100_000))
        .waits_for(ready(disk))
        .grant(
            DISK,
            disk,
            BLOCK,
            Some(blk::BOOT),
            vec![allows(
                block::ID,
                block::META.major,
                Some(&["read", "write"]),
            )],
        )
        .route("log", Resource::LogWrite)
        .route("information", Resource::BootInformation)
        .route("works", Resource::NodeWorks)
        .may_be_late()
        .stops(StopPhase::Server)
}
