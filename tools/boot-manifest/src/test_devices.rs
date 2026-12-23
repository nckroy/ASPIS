// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables `devices` and `faults` (C20b): the device manager
//! and its drivers, as production has them, and their clients, which are all
//! one program, `programs/test-device`. The runs that boot them are in
//! `xtask/src/boot_test.rs`. In `devices` each client tries one thing after
//! the other. In `faults` each works for good, while the script starts the
//! drivers again.
//!
//! A whole table must fit on one core beside a test build's root server, so
//! most clients get 2%.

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

/// The clients of the fault runs. The disks' and the network's share memory
/// with a driver, which goes when the driver's run ends, so a fault can end
/// them. The root server then starts them again, and what they must know lasts
/// in their keep memory. Their grants are without `restart_with`: a client that
/// the end of its driver's run didn't hurt goes on, and binds again.
pub fn load() -> Vec<(&'static str, Entry)> {
    vec![
        client("t-load-disk", |e| {
            e.thread(share(2_000))
                .keep_pages(1)
                .waits_for(ready("virtio-blk-1"))
                .grant(BLOCK, "virtio-blk-1", BLOCK, None, vec![disk(None)])
        }),
        client("t-load-boot-disk", |e| {
            e.thread(share(1_000))
                .keep_pages(1)
                .waits_for(ready(VIRTIO_BLK))
                .grant(BLOCK, VIRTIO_BLK, BLOCK, None, vec![disk(READ)])
        }),
        client("t-load-link", |e| {
            e.thread(share(1_000)).waits_for(ready(VIRTIO_NET)).grant(
                LINK,
                VIRTIO_NET,
                LINK,
                None,
                vec![allows(link::ID, link::META.major, None)],
            )
        }),
        client("t-load-watchdog", |e| {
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
        client("t-load-entropy", |e| {
            e.thread(share(1_000).priority(150))
                .serves("entropy", 150)
                .stops(StopPhase::Device)
        }),
    ]
}

/// The whole table of the fault runs.
pub fn faults() -> Vec<Entry> {
    with_drivers(load(), "t-load-entropy")
}

/// The drivers, these clients of theirs, and `virtio-rng`, whose samples go
/// to the client `entropy`.
fn with_drivers(clients: Vec<(&'static str, Entry)>, entropy: &str) -> Vec<Entry> {
    let clients = clients.into_iter().map(|(_, e)| e);
    let rng = virtio_rng(VIRTIO_RNG, role::RNG, entropy, "entropy");
    // The production driver, for the second disk: the one disk that a test
    // writes to.
    let scratch = virtio_blk("virtio-blk-1", role::BLK_1);
    let drivers = entries().into_iter().chain([scratch]);
    drivers.chain(clients).chain([rng]).collect()
}

/// A role that the device manager gives to no function.
const NO_ROLE: u32 = 99;

/// The whole table of the runs `devices`.
pub fn table() -> Vec<Entry> {
    with_drivers(clients(), "t-entropy")
}

/// The thread of a client on which the whole boot test waits.
fn busy() -> Thread {
    share(1_000)
}

/// So many microseconds in each 20 ms.
fn share(budget_us: u32) -> Thread {
    Thread::on(1).budget_us(budget_us, 20_000)
}

fn client(name: &'static str, with: impl FnOnce(Entry) -> Entry) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(1).budget_us(1_000, 50_000))
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", name);
    (name, with(e))
}
