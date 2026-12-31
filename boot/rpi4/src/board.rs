// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! What the loader finds out about the board and leaves it with: whether there is an SD card, an empty page
//! for the disk's key, the watchdog, and a person who presses Enter.
//!
//! **It asks for no passphrase.** The unlock service does that once the node runs (ADR 0110). If the settings
//! of the board's bootloader have one, this hands it on, and clears its own copy.

use aspis_driver::Registers;
use aspis_driver::pm_wdt::PmWdt;
use aspis_rpi4::DISK_KEY_AT;
use aspis_sdcard::{Card, Failed, Unusable};
use aspis_seal::kept;
use bootinfo::{BootKeys, PAGE_SIZE};
use core::fmt::Write as _;
use fdt::Fdt;
use zeroize::Zeroize;

use crate::{Slot, Uart, counter, take};

/// Whether there is an SD card, which only the card can say. ASPIS's driver starts it anew.
///
/// Any failure but an empty slot ends the boot: the driver would fail too, and the node would start again and
/// again.
pub fn card() -> Result<bool, &'static str> {
    match Card::new(Slot).start() {
        Ok(facts) => {
            say!("aspis loader: an SD card of {} sectors", facts.sectors);
            Ok(true)
        }
        Err(why @ (Failed::NoCard | Failed::Unusable(Unusable::Size))) => {
            say!("aspis loader: no SD card is used: {why}");
            Ok(false)
        }
        Err(why) => {
            say!("aspis loader: the SD card: {why}");
            Err("what this node stores may be on the card, which can't be used")
        }
    }
}

/// The most of the bootloader's settings that are looked at: all that its EEPROM has room for.
const SETTINGS: usize = 2_048;
static mut KEPT: [u8; SETTINGS] = [0; SETTINGS];

/// Copies the settings of the board's bootloader, of which the firmware leaves a copy in memory of its own
/// (`raspberrypi,bootloader-config` in its device tree).
///
/// # Safety
///
/// Call it once, with the caches off: that memory isn't mapped later.
pub unsafe fn keep_settings(tree: &Fdt<'_>) {
    let Some(node) = tree.find_compatible(&["raspberrypi,bootloader-config"]) else {
        return;
    };
    let status = node.property("status").and_then(|p| p.as_str());
    let Some(at) = node.reg().and_then(|mut r| r.next()) else {
        return;
    };
    let from = at.starting_address;
    let len = at.size.unwrap_or(0).min(SETTINGS);
    if status != Some("okay") || from.is_null() {
        return;
    }
    let to = (&raw mut KEPT).cast::<u8>();
    for n in 0..len {
        // SAFETY: one octet at a time, as this is device memory for now. The firmware's tree says that the
        // first is there, and the second is within `KEPT`, which nobody else has now.
        unsafe { to.add(n).write_volatile(from.add(n).read_volatile()) };
    }
}

/// The page that the storage server gets with the disk's key, if the `image` has that program: of zeros, for
/// the unlock service to fill, but for a passphrase that the bootloader's settings have (`aspis_seal::kept`). The kernel keeps such a page out of the caches, and the root server clears it
/// last (ADR 0097, rules 6 and 8).
///
/// # Safety
///
/// Call it once, with the caches on. The page must be free RAM.
pub unsafe fn key_page(image: &[u8]) -> Result<BootKeys, &'static str> {
    let image = initfs::Image::parse(image).map_err(|_| "the initial image is malformed")?;
    if image.has_executable(initfs::KEY_SERVICE_NAME) {
        return Err("the image has the key service, whose page nobody could fill");
    }
    match (
        image.has_executable(initfs::STORAGE_SERVER_NAME),
        image.has_executable(initfs::UNLOCK_NAME),
    ) {
        (true, true) => {
            let kept_here = &raw mut KEPT;
            // SAFETY: the caller's contract, and nobody else has the settings any more.
            let (page, settings) = unsafe { (take(DISK_KEY_AT, PAGE_SIZE), &mut *kept_here) };
            let place = page.get_mut(kept::AT..).and_then(|p| p.first_chunk_mut());
            if let (Some(phrase), Some(place)) = (kept::find(settings), place) {
                kept::put(place, phrase);
                say!("aspis loader: this board keeps a passphrase");
            }
            settings.zeroize();
            Ok(BootKeys {
                disk: Some(DISK_KEY_AT),
                slot: None,
            })
        }
        (true, false) => Err("the image has storage, and nobody who asks for its passphrase"),
        (false, _) => Ok(BootKeys::default()),
    }
}

/// The watchdog, whose other registers nothing here touches.
struct Power;

impl Power {
    const AT: u64 = 0xfe10_0000;

    fn watchdog() -> PmWdt<Self> {
        PmWdt::adopt(Power, counter().1)
    }
}

impl Registers for Power {
    fn read(&self, at: u64) -> u32 {
        // SAFETY: a register of the board's, which nothing else uses before the kernel runs; the tables
        // map its block.
        unsafe { ((Self::AT + at) as *const u32).read_volatile() }
    }

    fn write(&self, at: u64, value: u32) {
        // SAFETY: as above.
        unsafe { ((Self::AT + at) as *mut u32).write_volatile(value) };
    }
}

/// Has the board reset if ASPIS doesn't get as far as its watchdog's driver within 15 s (`HARDWARE_S`).
/// That takes it 4 s, and the root server then has the driver go on, or turn it off (ADR 0082, rules 7 and 8).
pub fn watch() {
    // It counts no longer than that, whatever is asked for.
    let _ = Power::watchdog().arm(u32::MAX, 0);
}

/// What the last system asked of the board's bootloader counts for one start, which is this one
/// (`aspis.watchdog`'s `start_from`).
pub fn starts_as_usual_next() {
    Power::watchdog().start_from_computer(false);
}

/// Keeps what was said on the serial port until somebody presses Enter. The board can't reset by itself
/// meanwhile.
pub fn stay() {
    Power::watchdog().disarm();
    // What was typed before counts for nothing, and a line that floods doesn't hold this up for good.
    for _ in 0..1024 {
        if Uart::typed().is_none() {
            break;
        }
    }
    say!("Press Enter to start this board again.");
    while !matches!(Uart::typed(), Some(Some(b'\r' | b'\n'))) {}
}
