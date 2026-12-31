// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the driver programs share, the device manager's included (ADR 0075;
//! C20b).
//!
//! - [`process`](mod@process): the process as its program sees it: its log,
//!   its named capabilities, its calls' deadlines, and its session with the
//!   root server;
//! - [`server`]: a server with a few clients and no streams, on the main
//!   thread;
//! - [`irq`]: an interrupt, with the eventcount that it advances;
//! - [`reporter`]: the PCIe driver's session with the device manager;
//! - [`pci`]: a PCIe function, as its driver has it;
//! - [`virtio`](mod@virtio): a virtio device of such a function: its
//!   registers, the memory that it shares, and its start;
//! - [`device`](mod@device): the same device, as the logic of its requests
//!   sees it, which a test gives a model in place of;
//! - [`rng`]: a virtio random number generator;
//! - [`blk`]: a disk behind `aspis.block`, and a virtio disk as one, tested on
//!   the host;
//! - [`sd`]: an SD card as such a disk, tested on the host;
//! - [`block`]: the program of a disk's driver;
//! - [`net`]: a virtio network device, behind `aspis.net.link`, tested on
//!   the host;
//! - [`input`]: a virtio keyboard, mouse or tablet, which hands in what
//!   happened there, tested on the host;
//! - [`lent`]: the memory and the eventcount that a client has for a while;
//! - [`worker`](mod@worker): the thread that a server needs which an
//!   eventcount wakes too;
//! - [`storage`]: the storage server's share, since its program is set up as
//!   a driver is;
//! - [`source`]: the loop of a driver that is a source of the entropy service;
//! - [`gwdt`], [`pm_wdt`], [`pl061`] and [`rng200`]: the register logic of the
//!   watchdog, of the Raspberry Pi 4's, of the general-purpose I/O (GPIO)
//!   controller that the power key is on, and of the Raspberry Pi 4's random
//!   number generator, tested on the host against models;
//! - [`usb_serial`]: the Raspberry Pi 4's USB-C port as a serial port of the
//!   computer at the other end, tested on the host against a model of both;
//! - [`typing`]: the screen of the one with the log, and the line that is typed
//!   there;
//! - [`mod@console`]: the other one, at which one program at a time has the focus.
//!
//! **A driver that can't go on panics.** The root server logs the message,
//! and starts the entry again as the manifest says. What a device or a
//! client can cause never panics.
//!
//! There is no unsafe code here or in a driver: what touches registers is
//! `aspis_rt::window`'s.

#![no_std]
#![forbid(unsafe_code)]

pub mod blk;
pub mod block;
pub mod console;
pub mod device;
pub mod gwdt;
pub mod input;
pub mod irq;
pub mod lent;
pub mod net;
pub mod pci;
pub mod pl061;
pub mod pm_wdt;
pub mod process;
pub mod reporter;
pub mod rng;
pub mod rng200;
pub mod sd;
pub mod server;
pub mod source;
pub mod storage;
pub mod typing;
pub mod usb_serial;
pub mod virtio;
pub mod worker;

pub use device::{Buffer, Device, Held};
pub use process::{Calls, Log, Process, limit, now_ms, opts, sleep_ms, stay, with, with_area};

use aspis_rt::window::Mmio;

/// Logs a line: `say!(p, "holds {n} pages")`.
#[macro_export]
macro_rules! say {
    ($p:expr, $($text:tt)+) => { $p.say(format_args!($($text)+)) };
}

/// A device's registers of 32 bits, by their offsets.
pub trait Registers {
    fn read(&self, at: u64) -> u32;
    fn write(&self, at: u64, value: u32);
}

impl Registers for Mmio {
    fn read(&self, at: u64) -> u32 {
        self.read32(at)
    }

    fn write(&self, at: u64, value: u32) {
        self.write32(at, value);
    }
}
