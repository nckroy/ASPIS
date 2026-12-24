// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `rpc` (C29): the network server, whose test build is
//! a node of the test realm, with what it needs, as production has them; a
//! manager that other nodes may call; and a client of the other node's. Those
//! two are `programs/test-rpc`. The run that boots it is `rpc-call`, in
//! `xtask/src/boot_test.rs`.
//!
//! **The date is as real as here:** it goes from the hardware clock through its
//! driver and the time service to the network server.
//!
//! The memory server is left out, since none of these borrows.

use aspis_interfaces::aspis::rpc::peers::v1 as nodes;
use aspis_network_server::serving as peers;
use aspis_rpc_trial::v1 as trial;

use crate::entries::{devices, entropy, net, time};
use crate::table::{Entry, Resource, Thread, allows};

/// The program of both.
pub const PROGRAM: &str = "test-rpc";

const SERVER: &str = "t-rpc-server";
/// The server's endpoint.
const TRIAL: &str = "trial";
/// Whoever calls it runs no higher: the network server's threads, by its row.
const SERVES_AT: u8 = peers::MAIN.priority;

/// Each has 20 buffers or one of 64 KiB, and a stack of 2 MiB.
const SERVER_PAGES: u32 = 1_024;
const CLIENT_PAGES: u32 = 704;

/// As many as production's row has, and the asker's larger stack and heap,
/// since it signs here.
const NETWORK_PAGES: u32 = net::PEERS_PAGES + 512;

/// The manager and the client, by their names.
pub fn clients() -> Vec<(&'static str, Entry)> {
    vec![
        entry(SERVER, |e| {
            let thread = Thread::on(1).priority(SERVES_AT);
            e.thread(thread.budget_us(2_000, 40_000))
                .serves(TRIAL, SERVES_AT)
                .takes_remote()
                .table_bits(9)
                .pages(SERVER_PAGES, SERVER_PAGES)
        }),
        entry("t-rpc-client", |e| {
            let all = vec![allows(nodes::ID, nodes::META.major, None)];
            let e = e
                .thread(Thread::on(0).priority(100).budget_us(2_000, 40_000))
                .pages(CLIENT_PAGES, CLIENT_PAGES)
                .grant("nodes", net::NETWORK_SERVER, peers::ENDPOINT, None, all);
            calls_the_manager(e, "own")
        }),
    ]
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    let [(_, server), (_, client)] = <[_; 2]>::try_from(clients()).unwrap_or_else(|_| {
        unreachable!("clients() has two");
    });
    // One grant for each node that the network server has a place for.
    // Beside so few others, one core has room for it.
    let mut network = net::network_server_of(peers::TEST_BUDGET_US)
        .fewest_cores(1)
        .pages(NETWORK_PAGES, NETWORK_PAGES);
    for n in 0..peers::GRANTS {
        network = calls_the_manager(network, &format!("peer_{n}")).remote();
    }
    let before = [
        entropy::entropy(),
        devices::device_manager(),
        devices::pcie(),
        devices::virtio_net(devices::VIRTIO_NET, aspis_devices::roles::role::NET),
        entropy::virtio_rng(),
    ];
    before
        .into_iter()
        .chain(time::entries())
        .chain([net::ip_server(), server, network, client])
        .collect()
}

fn calls_the_manager(e: Entry, grant: &str) -> Entry {
    let all = vec![allows(trial::ID, trial::META.major, None)];
    e.grant(grant, SERVER, TRIAL, None, all)
}

fn entry(name: &'static str, with: impl FnOnce(Entry) -> Entry) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .route("log", Resource::LogWrite)
        .ready_within_ms(30_000)
        .may_be_late()
        .env("BEHAVIOR", name);
    (name, with(e))
}
