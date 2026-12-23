// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the device manager and the drivers it starts on request
//! (ADR 0075; C20b).
//!
//! The device manager starts in its turn. A driver's entry has no wait: the
//! device manager asks for it, with the registers and interrupts that the
//! device tree gives it, once it is ready itself. A machine without the
//! device never starts it.
//!
//! **A shutdown** stops the watchdog's driver last of all, since the
//! watchdog guards the shutdown too, and the others with the devices.

use aspis_devices::entries::{PCIE, POWER_KEY, WATCHDOG};
use aspis_devices::roles::role;
use aspis_driver::{blk, net};
use aspis_interfaces::aspis::{
    devices::v1 as devices,
    entropy::{source::v1 as source, v1::types::SourceKind},
    pci::v1 as pci,
};

use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The device manager's entry, and its executable's name.
pub const DEVICE_MANAGER: &str = "device-manager";
/// Its endpoint, and the PCIe driver's.
pub const DEVICES: &str = "devices";
pub const PCI: &str = "pci";
/// The executable of the driver of a virtio random number generator.
pub const VIRTIO_RNG: &str = "virtio-rng";
/// That of a virtio disk's, which is also the entry of the boot disk's. The
/// device manager asks for it by that name (`aspis_devices::roles`).
pub const VIRTIO_BLK: &str = "virtio-blk";
/// Its endpoint, which serves `aspis.block`.
pub const BLOCK: &str = "block";
/// The entry and the executable of a virtio network device's driver.
pub const VIRTIO_NET: &str = "virtio-net";
/// Its endpoint, which serves `aspis.net.link`.
pub const LINK: &str = "link";

/// The priorities: each above its callers'.
const MANAGER_AT: u8 = 170;
const PCIE_AT: u8 = 160;
pub const DRIVERS_AT: u8 = 150;

pub fn entries() -> Vec<Entry> {
    vec![
        device_manager(),
        pcie(),
        virtio_blk(VIRTIO_BLK, role::BLK),
        virtio_net(VIRTIO_NET, role::NET),
        watchdog(),
        power_key(),
    ]
}

/// The device manager. The boot goes on without it, and then without
/// drivers.
pub fn device_manager() -> Entry {
    Entry::server(DEVICE_MANAGER, DEVICE_MANAGER)
        .thread(Thread::on(0).priority(MANAGER_AT).budget_us(1_000, 50_000))
        .serves(DEVICES, MANAGER_AT)
        .route("log", Resource::LogWrite)
        .route("device_tree", Resource::DeviceTree)
        .route("device_authority", Resource::DeviceAuthority)
        .stops(StopPhase::Device)
        .may_be_late()
}

/// The PCIe driver, which serves `aspis.pci` to the functions' drivers. It
/// gets 2% of core 0.
///
/// Its instance piece holds, besides the process, 68 KiB for each of the
/// eight functions that may have a role. The kept page tells its next run
/// that a function may still be in a reset.
///
/// An entry that waits for it on a machine without a PCIe bridge, where
/// nobody asks for it, goes on once [`PCIE_WITHIN_MS`] have passed.
pub fn pcie() -> Entry {
    Entry::server(PCIE, PCIE)
        .on_request()
        .pieces(21, 20)
        .keep_pages(1)
        .thread(Thread::on(0).priority(PCIE_AT).budget_us(1_000, 50_000))
        .serves(PCI, PCIE_AT)
        .grant(
            DEVICES,
            DEVICE_MANAGER,
            DEVICES,
            None,
            vec![allows(devices::ID, devices::META.major, None)],
        )
        .route("log", Resource::LogWrite)
        .route("device_control", Resource::DeviceControl)
        .stops(StopPhase::Device)
        .ready_within_ms(PCIE_WITHIN_MS)
        .may_be_late()
}

/// How long the PCIe driver has to get ready. It starts first of the drivers,
/// scans the bus and reports, while the root server checks and starts the
/// others on the same core: that took 8.4 seconds once here, and a hosted
/// runner is 2 to 3 times slower. A new run also waits for 1.1 s before it
/// looks at the functions. Its functions' drivers wait for it however late
/// it is, but what waits for them doesn't.
const PCIE_WITHIN_MS: u32 = 30_000;

/// The driver of the PCIe function with the role `role`
/// (`aspis_devices::roles`), whose entry is `name`, as that table has it. All
/// memory that its device reaches is its keep memory, of `pages` pages.
///
/// It comes after [`pcie`] in the table, and after what it calls: of one
/// phase, the later entry is stopped first.
pub fn function_driver(name: &str, role: u32, pages: u32) -> Entry {
    driver(name)
        .keep_pages(pages)
        .grant(
            PCI,
            PCIE,
            PCI,
            Some(role),
            vec![allows(pci::ID, pci::META.major, None)],
        )
        .stops(StopPhase::Device)
}

/// How long a driver has to get ready, and to answer the root server when
/// that mints a grant at its endpoint. A driver's share is small, and it takes
/// its first pages and calls the PCIe driver on a core that others keep busy:
/// `virtio-rng`, with 1% of core 0, took more than 5 seconds once here, and a
/// hosted runner is 2 to 3 times slower.
const DRIVER_WITHIN_MS: u32 = 20_000;
/// A call's deadline, where its caller sets none (ADR 0071, rule 7).
const CALL_MS: u64 = 30_000;

// A flush that takes too long, and the reset after it, are the driver's
// longest call. It neither makes the driver look late nor outlasts the
// deadline of a client that waits for it, which so hears what happened.
const _: () = assert!(blk::LONGEST_MS < DRIVER_WITHIN_MS as u64);
const _: () = assert!((DRIVER_WITHIN_MS as u64) < CALL_MS);

/// The driver of the virtio disk of this role, which serves `aspis.block`.
/// It gets 5% of core 0.
///
/// A client's entry has a grant on it, with the group `read`, or `read` and
/// `write`, and waits for it (`ready(VIRTIO_BLK)`): it comes on request. One
/// client has the disk at a time, so one entry should have a grant. A node
/// without its disk can't go on, so an entry that waits holds the boot, and
/// the root server says so.
pub fn virtio_blk(name: &str, role: u32) -> Entry {
    function_driver(name, role, blk::PAGES as u32)
        .executable(VIRTIO_BLK)
        .thread(Thread::on(0).priority(DRIVERS_AT).budget_us(1_000, 20_000))
        .serves(BLOCK, DRIVERS_AT)
        .must_be_ready()
}

/// The driver of the virtio network device of this role, which serves
/// `aspis.net.link`. It gets 2% of core 0, nearly all for a worker
/// (`aspis_driver::worker`), which is the thread that serves.
///
/// A client's entry has a grant on it, with the groups `receive` and `send`.
/// A node without a network goes on. A client whose driver is late isn't
/// started.
pub fn virtio_net(name: &str, role: u32) -> Entry {
    let whole = net::SHARE.whole;
    let main = Thread::on(net::SHARE.core)
        .priority(net::PRIORITY)
        .budget_us(whole.budget_us as u32, whole.period_us as u32);
    function_driver(name, role, net::PAGES as u32)
        .executable(VIRTIO_NET)
        .thread(main)
        .serves_on_another_thread(LINK, net::PRIORITY)
}

const _: () = assert!(net::PRIORITY == DRIVERS_AT);

/// The driver of the random number generator of this role, a source of the
/// entropy service: the entry `service`, at its endpoint `endpoint`, which
/// must run at the drivers' priority or above. The role of its grant there
/// says what kind of source it is (ADR 0076, rule 3).
///
/// Production's is [`crate::entries::entropy::virtio_rng`].
pub fn virtio_rng(name: &str, role: u32, service: &str, endpoint: &str) -> Entry {
    function_driver(name, role, 2).executable(VIRTIO_RNG).grant(
        "source",
        service,
        endpoint,
        Some(SourceKind::VIRTIO_RNG.0.into()),
        vec![allows(source::ID, source::META.major, None)],
    )
}

/// The watchdog's driver, which serves `aspis.watchdog`.
pub fn watchdog() -> Entry {
    driver(WATCHDOG)
        .serves(WATCHDOG, DRIVERS_AT)
        .stops(StopPhase::Last)
}

/// The power key's driver, which only logs so far.
pub fn power_key() -> Entry {
    driver(POWER_KEY).stops(StopPhase::Device)
}

/// A driver, which the device manager asks for: it gets 1% of core 0.
fn driver(name: &str) -> Entry {
    Entry::server(name, name)
        .on_request()
        .thread(Thread::on(0).priority(DRIVERS_AT).budget_us(1_000, 100_000))
        .route("log", Resource::LogWrite)
        .ready_within_ms(DRIVER_WITHIN_MS)
        .may_be_late()
}
