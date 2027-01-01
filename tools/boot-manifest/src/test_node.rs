// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `node` (C39a): the node manager with all that it asks,
//! as production's own rows have them, in the realm that the ceremony founds,
//! which the stand-in for the authorization service holds
//! (`programs/test-tree/src/founded.rs`). Its client is
//! `programs/test-entry/src/pdp/p_people.rs`, two people with one program.
//!
//! **It needs two cores,** as the full system does: the policy decision point
//! alone has 40% of one. On a machine with one core, the root server leaves out
//! that one and all who need it. The runs that boot it are in
//! `xtask/src/boot_test.rs`.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::{node::v1 as node, time::v1 as time};

use crate::{
    entries::{
        devices, entropy, net,
        node::{ENDPOINT, NODE, node_manager},
        pdp, time as dates,
    },
    table::{Entry, Thread, allows},
    test_pdp::{TREE, client, orders, stand_in},
};

/// The node manager's share of core 1: 5%, in short periods, so that nobody
/// waits long for a turn that is short. It is what production is to have (ADR 0107).
pub const SHARE: (u32, u32) = (1_000, 20_000);

/// The people's program. A share of 7% is for its signatures.
pub fn clients() -> Vec<(&'static str, Entry)> {
    vec![client("p-people", |e| {
        let read = allows(time::ID, time::META.major, Some(&["read"]));
        let all = allows(node::ID, node::META.major, None);
        orders(e)
            .fewest_cores(2)
            .grant(
                "time",
                dates::TIME,
                aspis_time::service::ENDPOINT,
                None,
                vec![read],
            )
            .grant("node", NODE, ENDPOINT, None, vec![all])
            // No higher than it is served.
            .thread(Thread::on(0).priority(120).budget_us(1_400, 20_000))
            .pages(512, 1_024)
    })]
}

/// The node manager, and all that it asks.
pub fn servers() -> Vec<Entry> {
    let tree = stand_in().env("REALM", "founded");
    vec![
        entropy::entropy(),
        devices::device_manager(),
        devices::pcie(),
        devices::virtio_net(devices::VIRTIO_NET, role::NET),
        entropy::virtio_rng(),
        dates::time(),
        net::ip_server(),
        tree.fewest_cores(2),
        pdp::pdp(TREE, TREE).fewest_cores(2),
        node_manager(SHARE.0, SHARE.1).fewest_cores(2),
    ]
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    let clients = clients().into_iter().map(|(_, e)| e);
    servers().into_iter().chain(clients).collect()
}
