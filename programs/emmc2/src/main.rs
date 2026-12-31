// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The driver of the Raspberry Pi 4's SD card (ADR 0075), which serves
//! `aspis.block` to two clients: whoever has the store, and whoever has the systems
//! that the board starts from (ADR 0111). How it serves is
//! [`aspis_driver::block`]'s, how a card is a disk [`aspis_driver::sd`]'s, and
//! how the card is run `aspis_sdcard`'s.
//!
//! **It uses no DMA.** Nothing on this board could keep the controller from the
//! memory of others, so the driver copies each word itself, and the root server
//! gives it no more than the registers and their interrupt.
//!
//! **Without a card it isn't started:** the controller always says that it has
//! one, so the boot loader asks the card, and names the controller in the device
//! tree only if one answers. A card that goes later ends this program.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt;

use aspis_driver::irq::Irq;
use aspis_driver::sd::{Port, Sd};
use aspis_driver::{Log, Process, block, say, with};
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_rt::window::Mmio;
use aspis_sdcard::Host;

/// The registers take a page.
const REGISTER_BITS: u8 = 12;

struct Slot {
    registers: Mmio,
    irq: Irq,
    log: Log,
}

impl Host for Slot {
    fn read(&mut self, at: u32) -> u32 {
        self.registers.read32(at.into())
    }

    fn write(&mut self, at: u32, value: u32) {
        self.registers.write32(at.into(), value);
    }

    fn now_us(&mut self) -> u64 {
        match time::now().and_then(time::to_nanos) {
            Ok(ns) => ns / 1_000,
            Err(e) => panic!("no clock: {e:?}"),
        }
    }

    /// The last interrupt was seen to, since its cause is cleared before the
    /// next wait. If the controller still asks, it comes at once.
    fn wait(&mut self, us: u64) {
        self.irq.done();
        self.irq.wait_for(us.div_ceil(1_000));
    }
}

impl Port for Slot {
    fn log(&mut self, line: fmt::Arguments<'_>) {
        self.log.say(line);
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let slot = Slot {
        registers: p.registers("mmio0", REGISTER_BITS),
        irq: Irq::named(p, "irq0"),
        log: p.log(),
    };
    let (store, boot) = (block::buffer(p), block::buffer(p));
    block::run(p, Sd::new(slot), store, Some(boot), |p, i| {
        let writes = if i.read_only { "read-only, " } else { "" };
        say!(
            p,
            "ready: an SD card of {} sectors, {writes}{} at once",
            i.sectors,
            i.max_sectors
        );
    })
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "emmc2", run)
}

aspis_rt::entry!(main);
