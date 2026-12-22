// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What an SMMUv3 can do, from its ID registers, and why the kernel can't
//! use one (Arm IHI 0070 H.a, 6.3.1, 6.3.2, 6.3.4 and 6.3.6).

use crate::PA_BITS;
use crate::queue::{COMMAND_BITS, EVENT_BITS};
use crate::regs::{CR0_ATSCHK, CR2_PTM, CR2_RECINVSID};

/// Why the kernel can't use an SMMU. It then stays off with every stream
/// aborting, and a device behind it is "unavailable" (K85).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// No stage 1 translation (`IDR0.S1P`).
    Stage1,
    /// No VMSAv8-64 translation tables (`IDR0.TTF`).
    TableFormat,
    /// Its table walks can't read little-endian tables, or `IDR0.TTENDIAN`
    /// is a reserved value.
    Endian,
    /// It must stall every fault, or `IDR0.STALL_MODEL` is a reserved
    /// value: the kernel answers no stalled transaction.
    Stall,
    /// Address space identifiers of 8 bits only (`IDR0.ASID16`): the kernel
    /// uses the 16-bit stream ID.
    Asid,
    /// It doesn't read its tables and queues coherently with the caches
    /// (`IDR0.COHACC`).
    Coherence,
    /// No 4 KiB pages (`IDR5.GRAN4K`).
    Granule,
    /// Its tables or queues are at fixed addresses (`IDR1.TABLES_PRESET`,
    /// `IDR1.QUEUES_PRESET`).
    Preset,
    /// `IDR1.CMDQS` is below the command queue's size, or reserved.
    CommandQueue,
    /// `IDR1.EVENTQS` is below the event queue's size, or reserved.
    EventQueue,
    /// `IDR1.SIDSIZE` is a reserved value.
    StreamIds,
}

/// The ID registers, decoded: the fields the kernel uses of an SMMU it can
/// use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// The bits of a physical address the SMMU puts out (`IDR5.OAS`), 32 to
    /// 56.
    pub oas_bits: u32,
    /// The bits of a stream ID (`IDR1.SIDSIZE`), 0 to 32.
    pub sid_bits: u8,
    /// Software chooses whether a fault stalls or ends a transaction
    /// (`IDR0.STALL_MODEL` is 0b00); else every fault ends it. A stream
    /// table entry says so ([`crate::ste::translate`]).
    pub stall_configurable: bool,
    /// PCIe address translation services are supported (`IDR0.ATS`), so
    /// `CR0.ATSCHK` exists.
    pub ats: bool,
    /// The SMMU hears the cores' TLB invalidations (`IDR0.BTM`), so
    /// `CR2.PTM` exists.
    pub btm: bool,
    /// One command can invalidate a range (`IDR3.RIL`). The kernel
    /// invalidates a page at a time, and only reports it.
    pub range_invalidation: bool,
}

/// The largest queue size the architecture defines, in bits.
const MAX_QUEUE_BITS: u32 = 19;

const fn field(v: u32, shift: u32, bits: u32) -> u32 {
    (v >> shift) & ((1 << bits) - 1)
}

impl Caps {
    /// The SMMU whose ID registers hold these values, or the first reason
    /// not to use it.
    pub const fn decode(idr0: u32, idr1: u32, idr3: u32, idr5: u32) -> Result<Caps, Unusable> {
        // IDR0: S1P 1, TTF 3:2 (bit 1 for VMSAv8-64), COHACC 4, BTM 5, ATS
        // 10, ASID16 12, TTENDIAN 22:21, STALL_MODEL 25:24.
        if field(idr0, 1, 1) == 0 {
            return Err(Unusable::Stage1);
        }
        if field(idr0, 2, 2) & 0b10 == 0 {
            return Err(Unusable::TableFormat);
        }
        // 0b00 either, 0b10 little-endian, 0b11 big-endian.
        if !matches!(field(idr0, 21, 2), 0b00 | 0b10) {
            return Err(Unusable::Endian);
        }
        // 0b00 stall or terminate, 0b01 terminate, 0b10 stall.
        if !matches!(field(idr0, 24, 2), 0b00 | 0b01) {
            return Err(Unusable::Stall);
        }
        if field(idr0, 12, 1) == 0 {
            return Err(Unusable::Asid);
        }
        if field(idr0, 4, 1) == 0 {
            return Err(Unusable::Coherence);
        }
        // IDR5: OAS 2:0, GRAN4K 4.
        if field(idr5, 4, 1) == 0 {
            return Err(Unusable::Granule);
        }
        // IDR1: SIDSIZE 5:0, EVENTQS 20:16, CMDQS 25:21, QUEUES_PRESET 29,
        // TABLES_PRESET 30.
        if field(idr1, 29, 2) != 0 {
            return Err(Unusable::Preset);
        }
        let cmdqs = field(idr1, 21, 5);
        if cmdqs < COMMAND_BITS as u32 || cmdqs > MAX_QUEUE_BITS {
            return Err(Unusable::CommandQueue);
        }
        let eventqs = field(idr1, 16, 5);
        if eventqs < EVENT_BITS as u32 || eventqs > MAX_QUEUE_BITS {
            return Err(Unusable::EventQueue);
        }
        let sid_bits = field(idr1, 0, 6);
        if sid_bits > 32 {
            return Err(Unusable::StreamIds);
        }
        Ok(Caps {
            oas_bits: match field(idr5, 0, 3) {
                0b000 => 32,
                0b001 => 36,
                0b010 => 40,
                0b011 => 42,
                0b100 => 44,
                0b101 => 48,
                0b110 => 52,
                _ => 56,
            },
            sid_bits: sid_bits as u8,
            stall_configurable: field(idr0, 24, 2) == 0b00,
            ats: field(idr0, 10, 1) != 0,
            btm: field(idr0, 5, 1) != 0,
            range_invalidation: field(idr3, 10, 1) != 0,
        })
    }

    /// The bits of a physical address the kernel can use with this SMMU:
    /// `oas_bits`, or 48 where that is more.
    pub const fn pa_bits(&self) -> u32 {
        if self.oas_bits < PA_BITS {
            self.oas_bits
        } else {
            PA_BITS
        }
    }

    /// Whether the SMMU reaches physical address `pa`. The kernel checks
    /// the last address of RAM and each MSI doorbell.
    pub const fn reaches(&self, pa: u64) -> bool {
        pa >> self.pa_bits() == 0
    }

    /// `CR0.ATSCHK` where the SMMU has it, else 0. A reserved bit never
    /// shows in `CR0ACK`, so waiting for it would never end (6.3.9). An
    /// SMMU without it passes no request that says its address is already
    /// translated (5.2, `STE.EATS`), so there is nothing to check.
    pub const fn cr0_atschk(&self) -> u32 {
        if self.ats { CR0_ATSCHK } else { 0 }
    }

    /// `CR2`'s value: a stream past the table is recorded, and the SMMU
    /// ignores the cores' TLB invalidations, since its address spaces are
    /// its own.
    pub const fn cr2(&self) -> u32 {
        CR2_RECINVSID | if self.btm { CR2_PTM } else { 0 }
    }
}
