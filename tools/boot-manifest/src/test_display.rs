// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's display tables (C24): the driver `bootfb`, as production
//! has it but for its waits, and its clients, which are all one program,
//! `programs/test-display`. The runs that boot them are in
//! `xtask/src/boot_test.rs`.

use aspis_interfaces::aspis::display::v1 as display;

use crate::entries::bootfb::{BOOTFB, DISPLAY, bootfb};
use crate::table::{Entry, Resource, Thread, allows};

/// The clients' program.
pub const PROGRAM: &str = "test-display";

/// The client on a machine without a framebuffer.
pub fn none() -> Vec<(&'static str, Entry)> {
    vec![client("none")]
}

/// The driver, and then its clients.
pub fn table(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let clients = clients.into_iter().map(|(_, e)| e);
    [bootfb()].into_iter().chain(clients).collect()
}

/// An entry that does what the module of its name does, on core 0, with
/// 1 ms in 50 ms, and has a grant on the driver.
fn client(name: &'static str) -> (&'static str, Entry) {
    let every = vec![allows(display::ID, display::META.major, None)];
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(0).budget_us(1_000, 50_000))
        .route("log", Resource::LogWrite)
        .grant("display", BOOTFB, DISPLAY, None, every)
        .ready_within_ms(20_000)
        .env("BEHAVIOR", name);
    (name, e)
}
