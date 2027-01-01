// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `dm` (C46a, step dm 6): dm on the real screen, with
//! some shells for its pads, and everything that a person's commands ask: the node
//! manager, and the name service that checks people, with its directories in the
//! node's store. `cargo xtask run --window --dm` boots it, and so do the runs
//! `dm` and `dm-*` of `xtask/src/boot_test.rs`.
//!
//! **Nobody logs in.** The realm is the one that the ceremony founds, held by the
//! stand-in for the authorization service (`programs/test-tree/src/founded.rs`),
//! and the test build of dm shows the tokens of its first administrator. Everybody
//! has the keys of that realm, so no such image may ever ship.
//!
//! **One authority, the founder's,** is in three servers: the store has a row for
//! it, the name service serves its root directory, since the policies that ship name
//! that one, and the node manager is that node's.
//!
//! **The rows of the servers are production's own,** but for their environment and
//! two shares: the name service has 5% of core 1, as `names-people` has it, and the
//! stand-in is on core 2, since core 1 is full.
//!
//! **There is no driver of the hardware clock.** The certificates of the realm are
//! good from 2027-02-01 on, and the stand-in confirms that day if nobody else knows
//! the date (`programs/test-tree/src/papers.rs`). So the screen has a date that
//! isn't the real one.
//!
//! **It needs four cores,** as Display SVG does.

use aspis_devices::roles::role;
use aspis_display_svg::shares::{ENDPOINT, FEWEST_CORES};
use aspis_dm::shares::ENDPOINT as PADS;
use aspis_interfaces::aspis::pad::v1 as pad;

use crate::entries::{
    devices,
    display_svg::DISPLAY_SVG,
    dm::{DM, of_trial},
    entropy, memory, net,
    node::node_manager,
    pdp, shell, storage, time,
};
use crate::table::{Entry, Resource, StopPhase, Thread, allows, ready};
use crate::test_input::drivers;
use crate::test_node::SHARE;
use crate::test_pdp::{TREE, stand_in};
use crate::test_people::{FASTER, FOUNDER, people};
use crate::test_screen::large_display;
use crate::test_shell::PROGRAM;

/// [`FOUNDER`] in the text form of a UUID, as the node manager reads it.
fn founder() -> String {
    let (a, rest) = FOUNDER.split_at(8);
    let (b, rest) = rest.split_at(4);
    let (c, rest) = rest.split_at(4);
    let (d, e) = rest.split_at(4);
    format!("{a}-{b}-{c}-{d}-{e}")
}

/// The stand-in for the authorization service, whose people are there from the
/// start: nobody here orders an epoch.
fn tree() -> Entry {
    stand_in()
        .env("REALM", "founded")
        .env("EPOCH", "2")
        .thread(Thread::on(2).priority(130).budget_us(2_400, 20_000))
}

/// A node that has no Display SVG has nobody who takes keys, and no pads. So
/// nobody asks these either.
fn with_screen(e: Entry) -> Entry {
    e.fewest_cores(FEWEST_CORES as u8)
}

/// The whole table, with this many shells.
fn node(shells: usize) -> Vec<Entry> {
    let store = storage::server()
        .env("SEQUENCE", "1")
        .env("AUTHORITY", FOUNDER);
    let mut all = vec![entropy::entropy()];
    all.extend(memory::entries());
    all.extend([devices::device_manager(), devices::pcie()]);
    all.extend(entropy::sources());
    // The screen comes early, so that a person sees something meanwhile.
    all.extend(large_display());
    all.extend(drivers(DISPLAY_SVG, ENDPOINT).map(with_screen));
    all.extend([
        devices::virtio_blk(devices::VIRTIO_BLK, role::BLK).critical(),
        devices::virtio_net(devices::VIRTIO_NET, role::NET),
        storage::drawing(store),
        time::time(),
        net::ip_server(),
        with_screen(tree()),
        with_screen(pdp::pdp(TREE, TREE)),
        with_screen(people(FASTER)),
        with_screen(node_manager(SHARE.0, SHARE.1)).env("test-node", founder()),
        of_trial(),
    ]);
    all.extend(shell::shells(shells, DM, PADS).into_iter().map(with_screen));
    all
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    node(shell::SHELLS)
}

/// The programs in [`with_clients`], in the order in which they get the pads that
/// the shells leave.
pub const CLIENTS: [&str; 3] = ["flood", "silent", "hostile"];

/// The same node with two shells, and then three programs that no node should have
/// (`programs/test-dm/src/clients.rs`), each with the grant of a shell. So the first
/// two pads that a person opens have a shell, the next one floods, the one after it
/// has a program that never answers, and the last one a hostile one.
///
/// dm gives a pad to whoever has waited longest, and a shell waits for one before it
/// is ready. So each of the three comes after both shells: after the second one as
/// the entry before it, and after the first by a wait of its own.
pub fn with_clients() -> Vec<Entry> {
    let mut all = node(2);
    // The one that floods has more of its core than dm's worker has of its own.
    all.extend(CLIENTS.map(|name| client(name, if name == "flood" { 25_000 } else { 2_000 })));
    all
}

/// A program of `programs/test-dm/src/clients.rs` with the grant of a shell. It is
/// below everybody else, on the core with the most room, of which it gets so many
/// microseconds in 100 ms. It comes after the first shell.
pub fn client(name: &'static str, budget_us: u32) -> Entry {
    let thread = Thread::on(0).priority(90).budget_us(budget_us, 100_000);
    with_screen(
        Entry::server(name, PROGRAM)
            .waits_for(ready(shell::SHELL))
            .thread(thread)
            .grant(
                "pad",
                DM,
                PADS,
                None,
                vec![allows(pad::ID, pad::META.major, None)],
            )
            .route("log", Resource::LogWrite)
            .env("BEHAVIOR", name)
            .pages(3_072, 3_584)
            .ready_within_ms(60_000)
            .stops(StopPhase::Workload),
    )
}
