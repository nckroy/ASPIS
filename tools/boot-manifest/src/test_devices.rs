// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `devices` (C20b): the device manager and its
//! drivers, as production has them, and their clients, which are all one
//! program, `programs/test-device`. The runs that boot it are in
//! `xtask/src/boot_test.rs`.
//!
//! The whole table must fit on one core beside a test build's root server,
//! so each client gets 2% or less.

use aspis_devices::entries::WATCHDOG;
use aspis_interfaces::aspis::{devices::v1 as devices, watchdog::v1 as watchdog};

use crate::entries::devices::{DEVICE_MANAGER, DEVICES, entries};
use crate::table::{Entry, Resource, Thread, allows, ready};

/// The clients' program, by its name in the image.
pub const PROGRAM: &str = "test-device";

/// The table's own entries, by the names of their modules.
pub fn clients() -> Vec<(&'static str, Entry)> {
    vec![
        client("t-watchdog", |e| {
            // Its driver starts on request, so the boot waits for it here.
            e.waits_for(ready(WATCHDOG)).grant(
                WATCHDOG,
                WATCHDOG,
                WATCHDOG,
                None,
                vec![allows(
                    watchdog::ID,
                    watchdog::META.major,
                    Some(&["read", "control"]),
                )],
            )
        }),
        // The boot monitor starts it, once the others are done.
        client("t-report", |e| {
            e.on_request().grant(
                DEVICES,
                DEVICE_MANAGER,
                DEVICES,
                None,
                vec![allows(devices::ID, devices::META.major, None)],
            )
        }),
    ]
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    let clients = clients().into_iter().map(|(_, e)| e);
    entries().into_iter().chain(clients).collect()
}

fn client(name: &'static str, with: impl FnOnce(Entry) -> Entry) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(1).budget_us(1_000, 50_000))
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", name);
    (name, with(e))
}
