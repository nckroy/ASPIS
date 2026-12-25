// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `input` (C86): the drivers of a keyboard and of a
//! tablet, what they need, and their server, `programs/test-input`, in Display
//! SVG's place. The runs that boot it are in `xtask/src/boot_test.rs`, and
//! each says with `root.test-input.BEHAVIOR=` what the server does.

use aspis_devices::roles::role;

use crate::entries::devices::{DRIVERS_AT, device_manager, pcie, virtio_input};
use crate::table::{Entry, Resource, StopPhase, Thread};

/// The server's entry and its program.
pub const PROGRAM: &str = "test-input";
/// Its endpoint.
const MAIN: &str = "main";

/// The server. Its clients are drivers, so it runs at their priority, and
/// stops after them.
pub fn server() -> Vec<(&'static str, Entry)> {
    let e = Entry::server(PROGRAM, PROGRAM)
        .thread(Thread::on(1).priority(DRIVERS_AT).budget_us(2_000, 20_000))
        .serves(MAIN, DRIVERS_AT)
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", "order")
        .stops(StopPhase::Device);
    vec![(PROGRAM, e)]
}

/// The whole table. A machine without the devices never starts their drivers.
pub fn table() -> Vec<Entry> {
    let drivers = [
        virtio_input("virtio-input-0", role::INPUT, PROGRAM, MAIN),
        virtio_input("virtio-input-1", role::INPUT_1, PROGRAM, MAIN),
    ];
    let server = server().into_iter().map(|(_, e)| e);
    server
        .chain([device_manager(), pcie()])
        .chain(drivers)
        .collect()
}
