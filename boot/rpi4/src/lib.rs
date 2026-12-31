// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! What the Raspberry Pi 4's loader works out before it enters the kernel: the memory map
//! ([`memmap`]), the device tree ([`tree`]) and its own page tables ([`paging`]), and how it leaves the
//! watchdog ([`watchdog`]). None of it touches hardware, allocates or panics on what the firmware gives, so
//! the host tests it.

#![no_std]

pub mod memmap;
pub mod paging;
pub mod tree;
pub mod watchdog;

use bootinfo::PAGE_SIZE;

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
/// Then the page with the disk's key, for the storage server, and the key service's (ADR 0097, rule 6).
pub const DISK_KEY_AT: u64 = TREE_AT + TREE_LEN;
pub const SLOT_KEY_AT: u64 = DISK_KEY_AT + PAGE_SIZE;
/// Where it puts the root server, and the most it may take. The initial image comes above, where
/// `config.txt` has the firmware put it.
pub const ROOT_AT: u64 = 0x500_0000;
pub const ROOT_MAX: u64 = 16 << 20;
/// The loader's own heap, above the initial image: what a new passphrase costs at the most, 256 MiB, and
/// room for the allocator, which looks for a block a sixteenth larger. A lock that is there already may ask
/// for up to 1 GiB (ADR 0097, rule 5). Such a one this loader refuses. The kernel gets the heap as free RAM.
pub const HEAP_AT: u64 = 0x1000_0000;
pub const HEAP_LEN: u64 = 288 << 20;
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
