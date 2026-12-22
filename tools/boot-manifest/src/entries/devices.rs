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
use aspis_interfaces::aspis::{
    devices::v1 as devices, entropy::source::v1 as source, pci::v1 as pci,
};

use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The device manager's entry, and its executable's name.
pub const DEVICE_MANAGER: &str = "device-manager";
/// Its endpoint, and the PCIe driver's.
pub const DEVICES: &str = "devices";
pub const PCI: &str = "pci";
/// The executable of the driver of a virtio random number generator.
pub const VIRTIO_RNG: &str = "virtio-rng";

/// The priorities: each above its callers'.
const MANAGER_AT: u8 = 170;
const PCIE_AT: u8 = 160;
const DRIVERS_AT: u8 = 150;

pub fn entries() -> Vec<Entry> {
    vec![device_manager(), pcie(), watchdog(), power_key()]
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
/// nobody asks for it, goes on once `ready_within_ms` has passed.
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
        // A new run waits for 1.1 s before it looks at the functions, and a
        // driver whose PCIe driver isn't ready in time isn't started.
        .ready_within_ms(10_000)
        .may_be_late()
}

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

/// The driver of the random number generator of this role, a source of the
/// entropy service: the entry `service`, at its endpoint `endpoint`, which
/// must run at the drivers' priority or above.
///
/// Production has no such entry until that service is there (C21).
pub fn virtio_rng(name: &str, role: u32, service: &str, endpoint: &str) -> Entry {
    function_driver(name, role, 2).executable(VIRTIO_RNG).grant(
        "source",
        service,
        endpoint,
        None,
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
        .may_be_late()
}
