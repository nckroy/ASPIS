// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The context descriptor, CD: one device's address space (Arm IHI 0070
//! H.a, 5.4). It is 64 octets, eight 64-bit words.

use crate::address;
use crate::regs::{INNER_SHAREABLE, WRITE_BACK};

/// A descriptor's size in octets, and its alignment.
pub const BYTES: u64 = 64;
/// A descriptor's size in words.
pub const WORDS: usize = 8;

/// The kernel's tables' granule, and so the level 0 table's alignment.
const TABLE_BYTES: u64 = 0x1000;

/// What differs between two devices' descriptors, and what the node gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    /// The level 0 table's physical address.
    pub table: u64,
    /// The address space identifier: the device's stream ID (kernel
    /// specification K86).
    pub asid: u16,
    /// The kernel's `MAIR_EL1`, whose attribute indexes the tables use.
    pub mair: u64,
    /// The bits of a physical address the tables may give:
    /// [`Caps::pa_bits`](crate::caps::Caps::pa_bits).
    pub pa_bits: u32,
}

/// `IPS`'s encoding of an address size: the largest it can name that is no
/// more than `bits`, or `None` below the smallest, 32.
const fn ips(bits: u32) -> Option<u64> {
    Some(match bits {
        0..32 => return None,
        32..36 => 0b000,
        36..40 => 0b001,
        40..42 => 0b010,
        42..44 => 0b011,
        44..48 => 0b100,
        _ => 0b101,
    })
}

impl Context {
    /// The descriptor, or `None` where the table isn't page-aligned or
    /// doesn't lie in `pa_bits` bits, which the SMMU would refuse with
    /// `C_BAD_CD`.
    ///
    /// | Field | Bits | Value |
    /// |---|---|---|
    /// | `T0SZ` | 5:0 | 16: 48-bit I/O addresses |
    /// | `TG0` | 7:6 | 0b00, 4 KiB |
    /// | `IR0`, `OR0` | 9:8, 11:10 | 0b01, write-back |
    /// | `SH0` | 13:12 | 0b11, inner shareable |
    /// | `EPD0`, `ENDI` | 14, 15 | 0: the walks are on, and little-endian |
    /// | `EPD1` | 30 | 1: no upper range |
    /// | `V` | 31 | 1 |
    /// | `IPS` | 34:32 | from `pa_bits` |
    /// | `AA64` | 41 | 1, VMSAv8-64 |
    /// | `HD`, `HA` | 42, 43 | 0: the SMMU writes no table |
    /// | `S`, `R`, `A` | 44, 45, 46 | 0, 1, 1: a fault aborts and is recorded, never stalls |
    /// | `ASET` | 47 | 1: the ASID isn't one of the cores' |
    /// | `ASID` | 63:48 | `asid` |
    /// | `TTB0` | 115:68 | `table` |
    /// | `MAIR0`, `MAIR1` | 223:192, 255:224 | `mair` |
    ///
    /// Every other field is 0.
    pub const fn encode(&self) -> Option<[u64; WORDS]> {
        let (Some(table), Some(ips)) = (address(self.table, TABLE_BYTES), ips(self.pa_bits)) else {
            return None;
        };
        if self.pa_bits < 64 && table >> self.pa_bits != 0 {
            return None;
        }
        Some([
            16 | WRITE_BACK << 8
                | WRITE_BACK << 10
                | INNER_SHAREABLE << 12
                | 1 << 30
                | 1 << 31
                | ips << 32
                | 1 << 41
                | 1 << 45
                | 1 << 46
                | 1 << 47
                | (self.asid as u64) << 48,
            table,
            0,
            self.mair,
            0,
            0,
            0,
            0,
        ])
    }
}
