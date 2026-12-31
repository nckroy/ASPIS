// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The device manager's logic, tested on the host (ADR 0075, rule 1; C20b).
//!
//! - [`tree`]: the devices that the flattened device tree describes, with
//!   the registers and interrupts of each;
//! - [`roles`]: which PCIe (Peripheral Component Interconnect Express)
//!   function gets which role, and which manifest entry drives it;
//! - [`report`](mod@report): how the PCIe driver tells the device manager
//!   what it found, and starts again when the device manager ends.
//!
//! What it all comes to is a list of [`Ask`]s: the calls of
//! `aspis.device_authority`'s `start` that the device manager makes.
//!
//! **When an ask says `again`.** `again` ends an entry that runs, and
//! starts it anew. Only the entries of roles are ever asked for so, and only
//! when the PCIe driver says that its own run is new
//! ([`roles::Functions::scanned`]): it has turned every function off, and an
//! idle driver can't notice that. The entries that the device tree asks for
//! are never asked for so ([`tree::Tree::asks`]), so a device manager that
//! starts again leaves the drivers that run alone.
//!
//! Nothing here calls the kernel, allocates, or panics on a tree's or a
//! caller's content.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

mod list;
pub mod report;
pub mod roles;
pub mod tree;

pub use aspis_interfaces::aspis::device_authority::v1::types::{Interrupt, Region, Requesters};
pub use list::{Full, List};
pub use report::report;

use aspis_interfaces::aspis::device_authority::v1::consts::MAX_RESOURCES;

/// The manifest entries that the device manager asks for because of the
/// device tree. The manifest tool names them by these.
pub mod entries {
    /// The driver of the Raspberry Pi 4's SD card.
    pub const EMMC2: &str = "emmc2";
    /// The PCIe driver.
    pub const PCIE: &str = "pcie";
    /// The driver of Arm's real-time clock, the PL031.
    pub const PL031: &str = "pl031";
    /// The power key's driver.
    pub const POWER_KEY: &str = "power-key";
    /// The driver of the Raspberry Pi 4's random number generator.
    pub const RNG200: &str = "rng200";
    /// The driver that makes the Raspberry Pi 4's USB-C port a console.
    pub const USB_CONSOLE: &str = "usb-console";
    /// The watchdog's driver.
    pub const WATCHDOG: &str = "watchdog";
}

/// Most regions, and most interrupts, of one entry, as a length.
pub const RESOURCES: usize = MAX_RESOURCES as usize;

/// What a driver is to have, in the plain numbers of
/// `aspis.device_authority`. The order of each list is the order of the
/// names that the driver finds them by: `mmio0`, `mmio1`, `irq0`.
#[derive(Clone, Debug, PartialEq)]
pub struct Resources {
    pub memory: List<Region, RESOURCES>,
    pub interrupts: List<Interrupt, RESOURCES>,
    pub requesters: Option<Requesters>,
}

impl Resources {
    /// Nothing, which is what a PCIe function's driver is started with: the
    /// PCIe driver gives it the rest.
    pub const NONE: Resources = Resources {
        memory: List::new([const { Region { base: 0, bits: 0 } }; RESOURCES]),
        interrupts: List::new(
            [const {
                Interrupt {
                    intid: 0,
                    edge: false,
                }
            }; RESOURCES],
        ),
        requesters: None,
    };
}

/// One call of `aspis.device_authority`'s `start`.
#[derive(Clone, Debug, PartialEq)]
pub struct Ask {
    /// The manifest entry's name.
    pub entry: &'static str,
    pub resources: Resources,
    /// Whether an entry that runs is ended and started anew (the crate's
    /// own text says when).
    pub again: bool,
}

/// The bus that the PCIe driver serves, as `aspis.devices`' `bridge`
/// answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bus {
    /// The requester ID of the bus's device 0, function 0.
    pub first_requester: u32,
    /// The bus's number.
    pub bus: u8,
    /// Where BARs (base address registers) go: the processor's address, the
    /// address on the bus, and the size in octets.
    pub window_cpu: u64,
    pub window_bus: u64,
    pub window_size: u64,
}
