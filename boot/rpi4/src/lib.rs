// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! What the Raspberry Pi 4's loader works out before it enters the kernel: the memory map
//! ([`memmap`]) and the device tree ([`tree`]). Neither touches hardware, allocates or panics on what
//! the firmware gives, so the host tests them.

#![no_std]

pub mod memmap;
pub mod tree;

/// Where the loader puts the kernel: RAM on every Raspberry Pi 4, on a 2 MiB boundary, above the
/// loader itself, which the firmware puts at 0x80000 and `link.ld` keeps below this.
pub const KERNEL_AT: u64 = 0x200_0000;
/// Where it puts the boot information, and right after it the device tree.
pub const INFO_AT: u64 = 0x400_0000;
pub const INFO_LEN: u64 = 64 << 10;
pub const TREE_AT: u64 = INFO_AT + INFO_LEN;
pub const TREE_LEN: u64 = 4096;
/// Trusted Firmware-A's memory: where it runs, for as long as the machine does.
pub const FIRMWARE: (u64, u64) = (0, 0x8_0000);
/// The start of the BCM2711's device registers, which reach to 4 GiB.
pub const IO_AT: u64 = 0xfc00_0000;
pub const IO_END: u64 = 1 << 32;
