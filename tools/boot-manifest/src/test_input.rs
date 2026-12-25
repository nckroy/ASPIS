// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `input` (C86): the drivers of a keyboard and of a
//! tablet, what they need, and their server, `programs/test-input`, in Display
//! SVG's place. The runs that boot it are in `xtask/src/boot_test.rs`, and
//! each says with `root.test-input.does=` what the server does.
//!
//! The table `input-show` ([`show`]) has the display driver too, and a server
//! that shows a person each key: `cargo xtask run --window --show-keys` boots
//! it, and one run.

use aspis_devices::roles::role;

use crate::entries::devices::{DRIVERS_AT, device_manager, pcie, virtio_input};
use crate::table::{Entry, Resource, StopPhase, Thread};
use crate::test_display;

/// The server's entry and its program.
pub const PROGRAM: &str = "test-input";
/// Its endpoint.
const MAIN: &str = "main";

/// The server, which does `does` unless a run says otherwise. Its clients are
/// drivers, so it runs at their priority, and stops after them.
fn does(does: &str) -> Entry {
    Entry::server(PROGRAM, PROGRAM)
        .thread(Thread::on(1).priority(DRIVERS_AT).budget_us(2_000, 20_000))
        .serves(MAIN, DRIVERS_AT)
        .route("log", Resource::LogWrite)
        .env("does", does)
        .stops(StopPhase::Device)
}

/// The server of most runs.
pub fn server() -> Vec<(&'static str, Entry)> {
    vec![(PROGRAM, does("order"))]
}

/// The server that shows what arrives. It draws on the screen, as the clients of
/// [`test_display`] do, with a buffer as large as the screen.
pub fn shows() -> Vec<(&'static str, Entry)> {
    let thread = Thread::on(2).priority(DRIVERS_AT).budget_us(2_000, 20_000);
    let e = test_display::draws(does("show").thread(thread));
    vec![(PROGRAM, e.ready_within_ms(20_000))]
}

/// The whole table. A machine without the devices never starts their drivers.
pub fn table() -> Vec<Entry> {
    with_drivers(server().into_iter().map(|(_, e)| e).collect())
}

/// The table of [`shows`]. The display driver stops as late as the server that
/// draws, which has to outlive its own clients. The devices' phase has 5 s, of
/// which the PCIe driver may take 3. With this share of a core its answer takes
/// far less than with production's.
pub fn show() -> Vec<Entry> {
    let mut entries = test_display::quick(shows());
    let screen = entries.remove(0).stops(StopPhase::Device);
    entries.insert(0, screen.stop_within_ms(1_000));
    with_drivers(entries)
}

/// These entries, and then the drivers and what they need.
fn with_drivers(first: Vec<Entry>) -> Vec<Entry> {
    let drivers = [
        virtio_input("virtio-input-0", role::INPUT, PROGRAM, MAIN),
        virtio_input("virtio-input-1", role::INPUT_1, PROGRAM, MAIN),
    ];
    let first = first.into_iter();
    first
        .chain([device_manager(), pcie()])
        .chain(drivers)
        .collect()
}
