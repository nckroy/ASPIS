// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `nts` (C34c): a node that has no clock and gets its
//! date from time servers. The entropy service, the card's driver, the IP
//! server, the time service and `network-time` are as production has them. The
//! runs that boot it are in `xtask/src/boot_test.rs`.
//!
//! The hardware clock's driver is left out, and so is the memory server, since
//! none of these borrows.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::time::v1 as time;

use crate::entries::{devices, entropy, net, time as service};
use crate::table::{Entry, Resource, Thread, allows};
use crate::test_entries::PROGRAM;

/// The one client, which waits for the date.
pub fn clients() -> Vec<(&'static str, Entry)> {
    let endpoint = aspis_time::service::ENDPOINT;
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let e = Entry::server("t-date", PROGRAM)
        .thread(Thread::on(1).budget_us(1_000, 40_000))
        .route("log", Resource::LogWrite)
        .grant("time", service::TIME, endpoint, None, vec![read])
        .env("BEHAVIOR", "timed/t-date");
    vec![("t-date", e)]
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    let before = [
        entropy::entropy(),
        devices::device_manager(),
        devices::pcie(),
        devices::virtio_net(devices::VIRTIO_NET, role::NET),
        entropy::virtio_rng(),
        service::time(),
        net::ip_server(),
        net::network_time(),
    ];
    let clients = clients().into_iter().map(|(_, e)| e);
    before.into_iter().chain(clients).collect()
}
