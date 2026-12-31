// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! What the Raspberry Pi 4's loader works out before it enters the kernel: the memory map
//! ([`memmap`]), the device tree ([`tree`]), its own page tables ([`paging`]) and what it asks the firmware
//! for ([`mailbox`]). None of it touches hardware, allocates or panics on what the firmware gives, so the
//! host tests it.

#![no_std]

use bootinfo::StartedSystem;

pub mod mailbox;
pub mod memmap;
pub mod paging;
pub mod tree;

/// Where the firmware puts the loader, and `link.ld` links it.
pub const LOADER_AT: u64 = 0x8_0000;
/// Where the loader puts the kernel: RAM on every Raspberry Pi 4, on a 2 MiB boundary, above the
/// loader itself, which `link.ld` keeps below this.
pub const KERNEL_AT: u64 = 0x200_0000;
/// Where it puts the boot information, and right after it the device tree.
pub const INFO_AT: u64 = 0x400_0000;
pub const INFO_LEN: u64 = 64 << 10;
pub const TREE_AT: u64 = INFO_AT + INFO_LEN;
pub const TREE_LEN: u64 = 4096;
/// Then the page for the disk's key, which the unlock service fills (ADR 0110).
pub const DISK_KEY_AT: u64 = TREE_AT + TREE_LEN;
/// Where it puts the root server, and the most it may take. The initial image comes above, where
/// `config.txt` has the firmware put it.
pub const ROOT_AT: u64 = 0x500_0000;
pub const ROOT_MAX: u64 = 16 << 20;
/// The panic region (ADR 0082, rule 8), which keeps what the last boot wrote there. **Nothing of the loader's
/// may write to it.** It isn't where the UEFI stub has it, 128 MiB above the start of RAM: the firmware puts
/// the initial image there. This place kept all it had over a reset and another load by USB, as tried on a
/// Raspberry Pi 400 on 2026-12-29, like all RAM from 480 MiB to 2 GiB. The firmware's own work there would
/// show as a record that isn't whole, which counts as none.
pub const PANIC_AT: u64 = 0x3000_0000;
/// The records' pages, and the 8 MiB behind them that a test build's kernel wants too. The loader is one
/// build for both.
pub const PANIC_LEN: u64 = 0x4000 + (8 << 20);
/// Trusted Firmware-A's memory: where it runs, for as long as the machine does.
pub const FIRMWARE: (u64, u64) = (0, LOADER_AT);
/// The start of the BCM2711's device registers, which reach to 4 GiB.
pub const IO_AT: u64 = 0xfc00_0000;
pub const IO_END: u64 = 1 << 32;

/// Where the firmware put the initial image, as `(base, size)`, from the device tree's
/// `linux,initrd-start` and `linux,initrd-end`, each of one cell or two. `None` if they don't say.
pub fn initrd(start: &[u8], end: &[u8]) -> Option<(u64, u64)> {
    let address = |b: &[u8]| match b.len() {
        4 => Some(u32::from_be_bytes(b.try_into().ok()?).into()),
        8 => Some(u64::from_be_bytes(b.try_into().ok()?)),
        _ => None,
    };
    let (start, end) = (address(start)?, address(end)?);
    let size = end.checked_sub(start)?;
    (size > 0).then_some((start, size))
}

/// Which system the board's bootloader started, from `partition` and `tryboot` in `/chosen/bootloader` of the
/// firmware's device tree, each of one cell. `None` if they don't say, and then nobody keeps this system
/// (ADR 0111, rule 8).
pub fn started(partition: Option<&[u8]>, tryboot: Option<&[u8]>) -> Option<StartedSystem> {
    let cell = |b: Option<&[u8]>| Some(u32::from_be_bytes(b?.try_into().ok()?));
    Some(StartedSystem {
        partition: cell(partition)?,
        once: match cell(tryboot)? {
            0 => false,
            1 => true,
            _ => return None,
        },
    })
}
