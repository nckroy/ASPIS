// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The PCIe (Peripheral Component Interconnect Express) driver's logic,
//! tested on the host (ADR 0075, rule 5).
//!
//! - [`config`]: configuration space, behind a trait;
//! - [`scan`](mod@scan): one bus's functions, each turned off and then read
//!   once into private memory: its IDs, its capability list, the sizes of
//!   its BARs (base address registers) and the place of its MSI-X table;
//! - [`place`]: where each BAR goes in the bridge's window;
//! - [`unit`](mod@unit): a function that a driver may open, and the order in
//!   which `open` and a stop take it from one driver and give it to the
//!   next;
//! - [`node`]: which slot of the driver's CNode holds what;
//! - [`fuzz`]: the entry function of the fuzz target `pci-config`.
//!
//! **A device is not trusted.** What it says is read once, each walk has a
//! bound, and a function that doesn't make sense is not used: a [`Fault`]
//! says why, and the function stays off.
//!
//! What it doesn't do: bridges, buses beyond the first, I/O BARs, INTx, and
//! MSI as opposed to MSI-X (C63, C65).
//!
//! Nothing here calls the kernel, allocates, or panics on what a device
//! says.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

mod bars;
pub mod config;
pub mod fuzz;
mod msix;
pub mod node;
pub mod place;
pub mod scan;
pub mod unit;

pub use bars::{Bar, MAX_BAR, Memory};
pub use config::{Config, Place, Sleep};
pub use msix::{Msix, VECTORS};
pub use place::{Plan, Step, Window};
pub use scan::{Function, Ids, Scan, scan};
pub use unit::{Machine, UNITS, Unit, Units};

/// How many BARs a function has.
pub const BARS: usize = 6;

/// Why a function isn't used. It stays off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Its header isn't an endpoint's: the header's type.
    Header(u8),
    /// Its capability list comes back to where it was.
    CapabilityLoop,
    /// A capability lies before the list's part of the space, or runs past
    /// its end.
    CapabilityPlace,
    /// It has a capability twice that it may have once.
    CapabilityTwice,
    /// This BAR is of no kind that exists, or changed its kind while it was
    /// sized.
    BarType(u8),
    /// This BAR's size is no power of two, or over [`MAX_BAR`].
    BarSize(u8),
    /// The last BAR says that it is of 64 bits, and has no second half.
    BarLast,
    /// Its MSI-X table, or the table's pending bits, isn't in a memory BAR
    /// of its own, or runs past that BAR's end.
    MsixPlace,
    /// The window has no room for its BARs.
    NoRoom,
}

impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Fault::Header(t) => write!(f, "a header of type {t}, not an endpoint's"),
            Fault::CapabilityLoop => f.write_str("a capability list that loops"),
            Fault::CapabilityPlace => f.write_str("a capability out of place"),
            Fault::CapabilityTwice => f.write_str("a capability twice"),
            Fault::BarType(i) => write!(f, "BAR {i} of an unknown type"),
            Fault::BarSize(i) => write!(f, "BAR {i} of a size that can't be used"),
            Fault::BarLast => f.write_str("the last BAR of 64 bits"),
            Fault::MsixPlace => f.write_str("an MSI-X table out of place"),
            Fault::NoRoom => f.write_str("no room for its BARs"),
        }
    }
}
