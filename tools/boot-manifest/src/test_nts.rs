// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables `nts` and `nts-kept` (C34c), of nodes that get their
//! date from time servers. The entropy service, the card's driver, the IP
//! server, the time service and `network-time` are as production has them. The
//! runs that boot them are in `xtask/src/boot_test.rs`.
//!
//! **`nts`** has no hardware clock. **`nts-kept`** has one, and a storage
//! server, on which the time service keeps its record as in the table
//! `time-kept`.
//!
//! The memory server is left out, since none of these borrows.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::time::{control::v1 as control, v1 as time};

use crate::entries::{devices, entropy, net, storage, time as service};
use crate::table::{Entry, Resource, Thread, allows};
use crate::test_entries::PROGRAM;

/// The one client, which waits for the date. In some runs it is also the person
/// who says one.
pub fn clients() -> Vec<(&'static str, Entry)> {
    let endpoint = aspis_time::service::ENDPOINT;
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let confirm = allows(control::ID, control::META.major, Some(&["confirm"]));
    let e = Entry::server("t-date", PROGRAM)
        .thread(Thread::on(1).budget_us(1_000, 40_000))
        .route("log", Resource::LogWrite)
        .grant("time", service::TIME, endpoint, None, vec![read])
        .grant("control", service::TIME, endpoint, None, vec![confirm])
        .env("BEHAVIOR", "timed/t-date");
    vec![("t-date", e)]
}

/// The whole table `nts`.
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

/// The whole table `nts-kept`.
pub fn kept_table() -> Vec<Entry> {
    // All that its cache job may have is reserved: there is no memory server.
    let server = storage::server().cache(1_024, 1_024, storage::CACHE_PIECE_BITS);
    let server = storage::drawing(server);
    let before = [
        entropy::entropy(),
        devices::device_manager(),
        devices::pcie(),
        devices::virtio_blk(devices::VIRTIO_BLK, role::BLK).critical(),
        devices::virtio_net(devices::VIRTIO_NET, role::NET),
        entropy::virtio_rng(),
        server,
        service::kept(),
        service::pl031(),
        net::ip_server(),
        net::network_time(),
    ];
    let clients = clients().into_iter().map(|(_, e)| e);
    before.into_iter().chain(clients).collect()
}
