// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `devices` (C20b): the device manager and its
//! drivers, as production has them, and their clients, which are all one
//! program, `programs/test-device`. The runs that boot it are in
//! `xtask/src/boot_test.rs`.
//!
//! The whole table must fit on one core beside a test build's root server,
//! so each client gets 2% or less.

use aspis_devices::entries::{PCIE, WATCHDOG};
use aspis_devices::roles::role;
use aspis_interfaces::aspis::boot::manifest::v1::types::Allowed;
use aspis_interfaces::aspis::{
    block::v1 as block, devices::v1 as devices, net::link::v1 as link, pci::v1 as pci,
    watchdog::v1 as watchdog,
};

use crate::entries::devices::{
    BLOCK, DEVICE_MANAGER, DEVICES, LINK, PCI, VIRTIO_BLK, VIRTIO_NET, VIRTIO_RNG, entries,
    function_driver, virtio_blk, virtio_rng,
};
use crate::table::{Entry, Resource, StopPhase, Thread, allows, ready};

/// The clients' program, by its name in the image.
pub const PROGRAM: &str = "test-device";

/// The table's own entries, by the names of their modules.
pub fn clients() -> Vec<(&'static str, Entry)> {
    vec![
        client("t-watchdog", |e| {
            // Its driver starts on request, so the boot waits for it here.
            e.waits_for(ready(WATCHDOG)).grant(
                WATCHDOG,
                WATCHDOG,
                WATCHDOG,
                None,
                vec![allows(
                    watchdog::ID,
                    watchdog::META.major,
                    Some(&["read", "control"]),
                )],
            )
        }),
        // The boot monitor starts it, once the others are done. The PCIe
        // driver makes the first report.
        client("t-report", |e| {
            e.on_request().waits_for(ready(PCIE)).grant(
                DEVICES,
                DEVICE_MANAGER,
                DEVICES,
                None,
                vec![allows(devices::ID, devices::META.major, None)],
            )
        }),
        client("t-no-role", |e| {
            e.waits_for(ready(PCIE)).grant(
                PCI,
                PCIE,
                PCI,
                Some(NO_ROLE),
                vec![allows(pci::ID, pci::META.major, None)],
            )
        }),
        // In the entropy service's place. Its callers are drivers, which run
        // at 150.
        client("t-entropy", |e| {
            e.thread(Thread::on(1).priority(150).budget_us(1_000, 50_000))
                .serves("entropy", 150)
                .stops(StopPhase::Device)
        }),
        client("t-block", |e| {
            // `reading` is a second grant on the disk, for what it refuses.
            e.thread(busy())
                .waits_for(ready("virtio-blk-1"))
                .grant(BLOCK, "virtio-blk-1", BLOCK, None, vec![disk(None)])
                .grant("reading", "virtio-blk-1", BLOCK, None, vec![disk(READ)])
        }),
        // It may only read: no test writes to the boot disk.
        client("t-block-read", |e| {
            e.waits_for(ready(VIRTIO_BLK))
                .grant(BLOCK, VIRTIO_BLK, BLOCK, None, vec![disk(READ)])
        }),
        // The one client of the network. C75's server takes its place in a
        // boot of its own, never in the same one.
        client("t-link", |e| {
            e.waits_for(ready(VIRTIO_NET)).grant(
                LINK,
                VIRTIO_NET,
                LINK,
                None,
                vec![allows(link::ID, link::META.major, None)],
            )
        }),
        // The boot monitor starts it once a driver has ended in a read.
        client("t-pages", |e| {
            e.thread(busy()).on_request().pages(1_200, 1_600)
        }),
        // The driver of the second random number generator, which misbehaves.
        ("virtio-rng-1", {
            function_driver("virtio-rng-1", role::RNG_1, 2)
                .executable(PROGRAM)
                .env("BEHAVIOR", "virtio-rng-1")
        }),
    ]
}

/// What a grant on a disk allows: these groups of `aspis.block`, or all.
fn disk(groups: Option<&[&str]>) -> Allowed<'static> {
    allows(block::ID, block::META.major, groups)
}
const READ: Option<&[&str]> = Some(&["read"]);

/// A role that the device manager gives to no function.
const NO_ROLE: u32 = 99;

/// The whole table.
pub fn table() -> Vec<Entry> {
    let clients = clients().into_iter().map(|(_, e)| e);
    let rng = virtio_rng(VIRTIO_RNG, role::RNG, "t-entropy", "entropy");
    // The production driver, for the second disk: the one disk that a test
    // writes to.
    let scratch = virtio_blk("virtio-blk-1", role::BLK_1);
    let drivers = entries().into_iter().chain([scratch]);
    drivers.chain(clients).chain([rng]).collect()
}

/// The thread of a client on which the whole boot test waits.
fn busy() -> Thread {
    Thread::on(1).budget_us(1_000, 20_000)
}

fn client(name: &'static str, with: impl FnOnce(Entry) -> Entry) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(1).budget_us(1_000, 50_000))
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", name);
    (name, with(e))
}
