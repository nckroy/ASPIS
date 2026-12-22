// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The library of the virtio drivers, tested on the host (ADR 0075, rules 6
//! and 8; VIRTIO 1.4, sections 2.7, 3.1 and 4.1).
//!
//! - [`regions`]: where a device's registers are, from its capabilities;
//! - [`transport`]: its reset, its features, its queues' setup and its
//!   configuration;
//! - [`queue`]: the split virtqueue;
//! - [`memory`]: the memory that the driver and the device share, behind a
//!   trait, with the barriers;
//! - [`model`]: a device in memory, honest or hostile, for tests;
//! - [`fuzz`]: the entry function of the fuzz target `virtio-device`.
//!
//! **A device is not trusted.** Private memory is the truth: what the driver
//! wrote to shared memory is never read back, and what the device writes is
//! read once, checked, and then used from the copy. A queue whose device
//! breaks a rule is [`Broken`], and nothing more is taken from it until the
//! device was reset.
//!
//! **What a driver does,** in this order:
//!
//! 1. [`Regions::find`], and [`Transport::new`];
//! 2. [`Transport::reset`]. Only then may it touch the memory that an
//!    earlier run's device could still write to, zero it, and map it for the
//!    device;
//! 3. [`Transport::negotiate`], which turns bus mastering on first;
//! 4. [`Transport::attach`] for each queue, and [`Transport::run`];
//! 5. [`Queue::submit`], [`Transport::notify`] and [`Queue::poll`];
//! 6. after a [`Broken`] queue, or an answer that is too late, from 2 on
//!    again.
//!
//! What it doesn't do: legacy devices, packed queues, indirect descriptors,
//! event indexes, and interrupts without MSI-X.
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

pub mod fuzz;
pub mod memory;
pub mod model;
pub mod queue;
pub mod regions;
pub mod transport;

pub use memory::Shared;
pub use queue::{Broken, Completion, Completions, Queue, Refused, Segment};
pub use regions::{Part, Region, Regions};
pub use transport::{Configuration, Features, Transport};

/// The registers in a function's BARs (base address registers). `bar` is a
/// BAR that [`Regions::find`] was told the size of, and `at` a multiple of
/// the access's size, inside that BAR.
///
/// Each call makes one access of its size to device memory, in the order of
/// the calls. Values are little-endian in the registers.
pub trait Registers {
    fn read8(&mut self, bar: u8, at: u64) -> u8;
    fn read16(&mut self, bar: u8, at: u64) -> u16;
    fn read32(&mut self, bar: u8, at: u64) -> u32;
    fn write8(&mut self, bar: u8, at: u64, value: u8);
    fn write16(&mut self, bar: u8, at: u64, value: u16);
    fn write32(&mut self, bar: u8, at: u64, value: u32);
}

impl<R: Registers + ?Sized> Registers for &mut R {
    fn read8(&mut self, bar: u8, at: u64) -> u8 {
        (**self).read8(bar, at)
    }
    fn read16(&mut self, bar: u8, at: u64) -> u16 {
        (**self).read16(bar, at)
    }
    fn read32(&mut self, bar: u8, at: u64) -> u32 {
        (**self).read32(bar, at)
    }
    fn write8(&mut self, bar: u8, at: u64, value: u8) {
        (**self).write8(bar, at, value);
    }
    fn write16(&mut self, bar: u8, at: u64, value: u16) {
        (**self).write16(bar, at, value);
    }
    fn write32(&mut self, bar: u8, at: u64, value: u32) {
        (**self).write32(bar, at, value);
    }
}

/// Time, for the wait after a reset.
pub trait Time {
    /// Milliseconds since some moment. It never goes back.
    fn now_ms(&mut self) -> u64;
    /// Waits for a millisecond, or a little more.
    fn pause(&mut self);
}

/// Why a device can't be used, or not go on. Only a reset can help.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Its configuration space couldn't be read.
    Space,
    /// Its capability list loops, or leaves its part of the space.
    List,
    /// It has no usable structure of this kind.
    Missing(Part),
    /// Its structure of this kind is too short, not aligned, or not inside
    /// its BAR.
    Region(Part),
    /// It didn't come out of its reset within [`transport::RESET_MS`].
    Reset,
    /// The PCIe driver didn't turn bus mastering on.
    Master,
    /// It doesn't offer these features, which the driver needs.
    Features(u64),
    /// It didn't take the features that were chosen from those it offers.
    FeaturesRefused,
    /// It says that it needs a reset.
    NeedsReset,
    /// Its queue of this number has under [`queue::MIN_SIZE`] entries, or is
    /// on already.
    Queue(u16),
    /// Its queue of this number has its notification outside the structure.
    Notify(u16),
    /// It didn't take an interrupt vector.
    Vector(u16),
    /// Its configuration is shorter than what is read of it.
    Configuration,
    /// Its configuration changed at each of [`transport::TRIES`] tries.
    Generation,
    /// The driver's own mistake: a queue's rings aren't in a page of the
    /// shared memory.
    Memory,
    /// The driver's own mistake: a call out of order.
    Stage,
}

impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Fault::Space => f.write_str("its configuration space can't be read"),
            Fault::List => f.write_str("a broken capability list"),
            Fault::Missing(p) => write!(f, "no {p} structure"),
            Fault::Region(p) => write!(f, "its {p} structure out of place"),
            Fault::Reset => f.write_str("it stays in its reset"),
            Fault::Master => f.write_str("bus mastering stays off"),
            Fault::Features(b) => write!(f, "it lacks the features {b:#x}"),
            Fault::FeaturesRefused => f.write_str("it refuses its own features"),
            Fault::NeedsReset => f.write_str("it needs a reset"),
            Fault::Queue(n) => write!(f, "queue {n} can't be used"),
            Fault::Notify(n) => write!(f, "queue {n}'s notification out of place"),
            Fault::Vector(v) => write!(f, "it refuses vector {v}"),
            Fault::Configuration => f.write_str("a configuration that is too short"),
            Fault::Generation => f.write_str("a configuration that never settles"),
            Fault::Memory => f.write_str("a queue's rings out of place"),
            Fault::Stage => f.write_str("a call out of order"),
        }
    }
}
