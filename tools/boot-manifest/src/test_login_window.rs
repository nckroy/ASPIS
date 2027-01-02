// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `login-window` (C38 and C46a, step L9): the everyday
//! image of a node on which people log in at the screen. `cargo xtask run
//! --window --login` boots it, and so do the runs `login-window*` of
//! `xtask/src/boot_test.rs`.
//!
//! **It boots the disk of a realm that the ceremony founded** (`cargo xtask
//! found`, and `crate::test_ceremony`), and has no stand-in: the authorization
//! service, the policy decision point, the realm's provider and dm are those that
//! a real node is to have. On an empty disk nobody can log in.
//!
//! **A test build's servers don't know which node this is.** The key service does,
//! and no client of it says so to the others yet. So whoever boots this image
//! gives the node's authority to four of them ([`ARGUMENTS`]).
//!
//! **What differs from what production is to have:**
//!
//! - the key service has the 12% of core 2 that the boot tests give it, and 4% in
//!   its row for production;
//! - the name service has 5% of core 1, as `names-people` has it. Production's,
//!   which checks nobody yet, has 1% of core 2;
//! - the entries that nobody may debug have limits of more than 160 MiB together,
//!   which production's check refuses
//!   (`aspis_boot::check::MAX_CLEARED_PAGES_OF_TESTS`);
//! - people can load fonts from a second disk, which production has none of;
//! - no watchdog, power key, time from the network and calls between nodes are
//!   there.
//!
//! **It needs four cores,** as Display SVG and the provider do. A node with fewer
//! starts neither them nor any other server of the realm but the key service.

use aspis_devices::roles::role;
use aspis_display_svg::shares::{ENDPOINT as KEYS_COME_TO, FEWEST_CORES};
use aspis_dm::shares::ENDPOINT as PADS;
use aspis_process_manager::limits::PROGRAMS;

use crate::{
    entries::{
        authz::{self, AUTHZ},
        devices,
        display_svg::DISPLAY_SVG,
        dm::{DM, PROGRAM, dm},
        entropy, fonts, keys, memory, names, net,
        node::{self, NODE, node_manager},
        pdp,
        process_manager::{process_manager, shows_programs},
        provider::provider,
        storage, time,
    },
    table::Entry,
    test_dm::client,
    test_input::drivers,
    test_keys,
    test_node::SHARE,
    test_people::{FASTER, checks_people},
    test_screen::large_display,
};

/// The kernel arguments that say which node this is: a UUID of version 8, in its
/// text form or, for the name service, its 32 digits.
pub const ARGUMENTS: [&str; 4] = [
    "root.names.test-node",
    "root.node.test-node",
    "root.dm.test-node",
    "root.fonts.test-node",
];
const _: () =
    assert!(names::NAMES.len() == 5 && NODE.len() == 4 && DM.len() == 2 && fonts::FONTS.len() == 5);

fn on_four(e: Entry) -> Entry {
    e.fewest_cores(FEWEST_CORES as u8)
}

/// The whole table. Whoever is asked comes before whoever asks.
pub fn table() -> Vec<Entry> {
    node(PROGRAMS)
}

/// The program that plays the login in its window, in [`with_poser`].
pub const POSER: &str = "poses";

/// The same node with one shell at most, and a program that no node should have
/// (`programs/test-dm/src/clients.rs`), with the grant of a shell, which the run
/// starts. So the first pad that a person opens has a shell, and the second one that
/// program. It is the table
/// `login-hostile`, for the run `login-window-hostile` alone.
pub fn with_poser() -> Vec<Entry> {
    let mut all = node(1);
    all.push(client(POSER, 2_000));
    all
}

/// The node with this many shells at most.
fn node(shells: usize) -> Vec<Entry> {
    let store = storage::server()
        .env(keys::SEQUENCE, "1")
        .env(test_keys::NO_TEST_AUTHORITY, "1");
    let blk = devices::virtio_blk(devices::VIRTIO_BLK, role::BLK);
    let mut all = vec![entropy::entropy()];
    all.extend(memory::entries());
    all.extend([devices::device_manager(), devices::pcie()]);
    all.extend(entropy::sources());
    // The screen comes early, so that a person sees something meanwhile.
    let [_, gpu, firmwares, display] = large_display();
    // People load fonts here (C44b).
    let fonts = fonts::loading().env("ends-in", "");
    all.extend([fonts, gpu, firmwares, display]);
    all.extend(drivers(DISPLAY_SVG, KEYS_COME_TO).map(on_four));
    all.extend([
        blk.critical().never_debug(),
        devices::virtio_net(devices::VIRTIO_NET, role::NET),
        storage::drawing(store),
        on_four(fonts::disk()),
        // The provider is critical, and so is all that it can't start without.
        time::kept().critical(),
        time::pl031(),
        // dm waits for the screen and the time alone.
        dm(),
        test_keys::for_sessions(),
        on_four(authz::server()).critical(),
        on_four(pdp::pdp(AUTHZ, authz::ENDPOINT)).critical(),
        provider(&[PROGRAM]),
        on_four(checks_people(FASTER)),
        net::ip_server(),
        shows_programs(on_four(node::with_fonts(node_manager(SHARE.0, SHARE.1)))),
        // It needs dm alone, so it comes last.
        on_four(process_manager(shells, DM, PADS)),
    ]);
    all
}
