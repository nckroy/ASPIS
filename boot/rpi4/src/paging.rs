// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The loader's own page tables, for EL2: every address is its own, RAM is cached, and of the devices
//! only those that the loader uses are there. With them on, the initial image is hashed from the caches,
//! and the disk's key made in them; the kernel is entered with them off again (ADR 0041, rule 1).
//!
//! They map whole 2 MiB blocks, and only those that are RAM from end to end, so nothing of the
//! VideoCore's memory is ever read ahead into a cache.

use crate::{IO_END, KERNEL_AT};

const BLOCK: u64 = 2 << 20;
const GIB: u64 = 1 << 30;
/// The block of the watchdog and the random number generator, and that of the serial port and the SD
/// card's controller.
const DEVICES: [u64; 2] = [0xfe00_0000, 0xfe20_0000];

/// `MAIR_EL2`: attribute 0 is device memory (nGnRE), 1 is normal write-back memory.
pub const MAIR: u64 = 0xff04;
/// `TCR_EL2`: 32 bits of address, so that the walk starts at a level-1 table; 4 KiB pages; walks
/// through the caches, inner shareable; physical addresses of 32 bits. Bits 31 and 23 are RES1.
pub const TCR: u64 = 1 << 31 | 1 << 23 | 3 << 12 | 1 << 10 | 1 << 8 | 32;

const TABLE: u64 = 0b11;
/// A valid block, read-write at EL2 (AP[1] is RES1 there), accessed.
const BLOCK_RW: u64 = 1 | 1 << 6 | 1 << 10;
const NORMAL: u64 = BLOCK_RW | 1 << 2 | 3 << 8;
const NEVER_EXECUTE: u64 = 1 << 54;

/// A level-1 table, whose first four entries are the four level-2 tables after it, 1 GiB each.
#[repr(C, align(4096))]
pub struct Tables([[u64; 512]; 5]);

impl Tables {
    pub const fn new() -> Self {
        Self([[0; 512]; 5])
    }

    /// Fills the tables, which are at physical address `at`, for the RAM in `ram`, as `(base,
    /// size)`. Only the memory below the kernel's place, where the loader is, can be executed.
    pub fn fill(&mut self, at: u64, ram: &[(u64, u64)]) {
        let [first, second @ ..] = &mut self.0;
        for (i, (entry, table)) in first.iter_mut().zip(second.iter_mut()).enumerate() {
            *entry = (at + 4096 * (i as u64 + 1)) | TABLE;
            for (n, block) in table.iter_mut().enumerate() {
                let base = i as u64 * GIB + n as u64 * BLOCK;
                let is_ram = ram.iter().any(|&(s, len)| {
                    s <= base && s.checked_add(len).is_some_and(|e| base + BLOCK <= e)
                });
                *block = if DEVICES.contains(&base) {
                    base | BLOCK_RW | NEVER_EXECUTE
                } else if !is_ram {
                    0
                } else if base < KERNEL_AT {
                    base | NORMAL
                } else {
                    base | NORMAL | NEVER_EXECUTE
                };
            }
        }
    }

    /// Whether all of `[base, base + len)` is mapped as RAM.
    pub fn covers(&self, base: u64, len: u64) -> bool {
        let Some(end) = base.checked_add(len) else {
            return false;
        };
        if end > IO_END {
            return false;
        }
        let mut at = base & !(BLOCK - 1);
        while at < end {
            let entry = self.0[1 + (at / GIB) as usize][(at % GIB / BLOCK) as usize];
            if entry & NORMAL != NORMAL {
                return false;
            }
            at += BLOCK;
        }
        true
    }
}

impl Default for Tables {
    fn default() -> Self {
        Self::new()
    }
}
