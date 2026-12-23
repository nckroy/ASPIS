// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `net` (C75): the IP server with what it needs, as
//! production has them, and two clients of it, which are
//! `programs/test-device`. The runs that boot it are in
//! `xtask/src/boot_test.rs`.
//!
//! The card's driver has one client at a time, so `t-link` of the table
//! `devices` is never here. The memory server is left out, since none of
//! these borrows: the table then fits on one core with room to spare.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::net::udp::v1 as udp;
use aspis_ip_server::serving::ENDPOINT;
use aspis_net::policy::{TEST_CLIENT, TEST_CONFINED};

use crate::entries::{devices, entropy, net};
use crate::table::{Entry, Resource, Thread, allows};
use crate::test_devices::PROGRAM;

/// The clients, by the names of their modules, and what the script starts.
pub fn clients() -> Vec<(&'static str, Entry)> {
    vec![
        client("t-udp", |e| {
            let thread = Thread::on(1).budget_us(1_000, 20_000);
            flow(e.thread(thread), TEST_CLIENT.role)
        }),
        client("t-udp-confined", |e| {
            flow(e.without_previous(), TEST_CONFINED.role)
        }),
        client("t-restore", |e| {
            e.on_request().route("restore", Resource::RestoreSignal)
        }),
    ]
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    let before = [
        entropy::entropy(),
        devices::device_manager(),
        devices::pcie(),
        devices::virtio_net(devices::VIRTIO_NET, role::NET),
        entropy::virtio_rng(),
        net::ip_server(),
    ];
    let clients = clients().into_iter().map(|(_, e)| e);
    before.into_iter().chain(clients).collect()
}

/// A client of the IP server, whose role says which flow it has.
fn flow(e: Entry, role: u32) -> Entry {
    let all = vec![allows(udp::ID, udp::META.major, None)];
    e.grant("udp", net::IP_SERVER, ENDPOINT, Some(role), all)
}

fn client(name: &'static str, with: impl FnOnce(Entry) -> Entry) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(1).budget_us(1_000, 50_000))
        .route("log", Resource::LogWrite)
        .may_be_late()
        .env("BEHAVIOR", name);
    (name, with(e))
}
