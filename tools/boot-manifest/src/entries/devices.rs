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

use aspis_devices::entries::{POWER_KEY, WATCHDOG};

use crate::table::{Entry, Resource, StopPhase, Thread};

/// The device manager's entry, and its executable's name.
pub const DEVICE_MANAGER: &str = "device-manager";
/// Its endpoint, and the watchdog's.
pub const DEVICES: &str = "devices";

/// The priorities: each above its callers'.
const MANAGER_AT: u8 = 170;
const DRIVERS_AT: u8 = 150;

pub fn entries() -> Vec<Entry> {
    vec![device_manager(), watchdog(), power_key()]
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
