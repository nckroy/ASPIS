// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The SMMUv3's registers: offsets from its base, bits, and the values the
//! kernel writes (Arm IHI 0070 H.a, 6.2 and 6.3).
//!
//! The kernel reads and writes the Non-secure programming interface only.
//! Its registers are in page 0, at the base, but for the event queue's two
//! positions, which are in page 1, 64 KiB above.

use crate::address;

/// The bytes of register space the kernel maps: pages 0 and 1.
pub const FRAME_BYTES: u64 = 0x2_0000;

/// ID registers, 32 bits, read-only (6.3.1, 6.3.2, 6.3.4, 6.3.6).
pub const IDR0: usize = 0x00;
pub const IDR1: usize = 0x04;
pub const IDR3: usize = 0x0c;
pub const IDR5: usize = 0x14;
/// 32 bits (6.3.9): the enables. A write takes effect once [`CR0ACK`]
/// shows it.
pub const CR0: usize = 0x20;
/// 32 bits, read-only (6.3.10).
pub const CR0ACK: usize = 0x24;
/// 32 bits (6.3.11).
pub const CR1: usize = 0x28;
/// 32 bits (6.3.12).
pub const CR2: usize = 0x2c;
/// 32 bits (6.3.15): what happens to every stream while the SMMU is off.
pub const GBPA: usize = 0x44;
/// 32 bits (6.3.17).
pub const IRQ_CTRL: usize = 0x50;
/// 32 bits, read-only (6.3.18).
pub const IRQ_CTRLACK: usize = 0x54;
/// 32 bits, read-only (6.3.19).
pub const GERROR: usize = 0x60;
/// 32 bits (6.3.20).
pub const GERRORN: usize = 0x64;
/// 64 bits (6.3.24).
pub const STRTAB_BASE: usize = 0x80;
/// 32 bits (6.3.25).
pub const STRTAB_BASE_CFG: usize = 0x88;
/// 64 bits (6.3.26).
pub const CMDQ_BASE: usize = 0x90;
/// 32 bits (6.3.27): the position the kernel writes the next command at.
pub const CMDQ_PROD: usize = 0x98;
/// 32 bits (6.3.28): the position the SMMU reads the next command at, and
/// why it stopped.
pub const CMDQ_CONS: usize = 0x9c;
/// 64 bits (6.3.29).
pub const EVENTQ_BASE: usize = 0xa0;
/// 32 bits, in page 1 (6.3.130): the position the SMMU writes at.
pub const EVENTQ_PROD: usize = 0x1_00a8;
/// 32 bits, in page 1 (6.3.131): the position the kernel reads at.
pub const EVENTQ_CONS: usize = 0x1_00ac;

/// `CR0.SMMUEN`: streams go through the stream table. When clear, `GBPA`
/// decides for every stream.
pub const CR0_SMMUEN: u32 = 1 << 0;
/// `CR0.EVENTQEN`: the SMMU writes the event queue.
pub const CR0_EVENTQEN: u32 = 1 << 2;
/// `CR0.CMDQEN`: the SMMU reads the command queue.
pub const CR0_CMDQEN: u32 = 1 << 3;
/// `CR0.ATSCHK`: a PCIe request that says its address is already translated
/// is checked against the stream table too, rather than passed through
/// unchecked. Reserved, and never acknowledged, where `IDR0.ATS` is 0: see
/// [`Caps::cr0_atschk`](crate::caps::Caps::cr0_atschk).
pub const CR0_ATSCHK: u32 = 1 << 4;

/// `CR2.RECINVSID`: a stream past the stream table is recorded as an event.
pub const CR2_RECINVSID: u32 = 1 << 1;
/// `CR2.PTM`: the SMMU takes no part in the cores' broadcast TLB
/// invalidations. Reserved where `IDR0.BTM` is 0.
pub const CR2_PTM: u32 = 1 << 2;

/// Shareability, as `CR1`, the stream table entry and the context
/// descriptor all encode it: inner shareable.
pub(crate) const INNER_SHAREABLE: u64 = 0b11;
/// Cacheability, as all three encode it: write-back.
pub(crate) const WRITE_BACK: u64 = 0b01;

/// `CR1`'s value (6.3.11): the tables (shareability 11:10, outer 9:8,
/// inner 7:6) and the queues (5:4, 3:2, 1:0) are inner shareable,
/// write-back cacheable memory, as the kernel maps them.
pub const CR1_VALUE: u32 = (INNER_SHAREABLE << 10
    | WRITE_BACK << 8
    | WRITE_BACK << 6
    | INNER_SHAREABLE << 4
    | WRITE_BACK << 2
    | WRITE_BACK) as u32;

/// `GBPA.ABORT`: every stream aborts while the SMMU is off.
pub const GBPA_ABORT: u32 = 1 << 20;
/// `GBPA.Update`: set by the write that changes the register, and cleared
/// by the SMMU once the change is in force (6.3.15.1). A write while it is
/// set may be lost.
pub const GBPA_UPDATE: u32 = 1 << 31;

/// What to write to `GBPA`, given what it reads, so that every stream
/// aborts while the SMMU is off: one write, with `Update` set.
pub const fn gbpa_abort(gbpa: u32) -> u32 {
    gbpa | GBPA_ABORT | GBPA_UPDATE
}

/// Whether `GBPA` reads as aborting every stream, with no change pending.
pub const fn gbpa_aborts(gbpa: u32) -> bool {
    gbpa & (GBPA_ABORT | GBPA_UPDATE) == GBPA_ABORT
}

/// `GERROR.CMDQ_ERR`: the command queue stopped at a command; `CMDQ_CONS`
/// says why (7.1).
pub const GERROR_CMDQ: u32 = 1 << 0;
/// `GERROR.EVENTQ_ABT_ERR`: a write of the event queue aborted, and events
/// may be lost.
pub const GERROR_EVENTQ_ABORT: u32 = 1 << 2;
/// `GERROR.SFM_ERR`: the SMMU has entered service failure mode, and has
/// stopped. Acknowledging it doesn't start it again.
pub const GERROR_SERVICE_FAILURE: u32 = 1 << 8;
/// Every bit of `GERROR` the architecture gives a meaning: 15:2 and 0.
pub const GERROR_MASK: u32 = 0xfffd;

/// The errors that are active: those whose bits differ between `GERROR`
/// and `GERRORN` (6.3.19).
pub const fn gerror_active(gerror: u32, gerrorn: u32) -> u32 {
    (gerror ^ gerrorn) & GERROR_MASK
}

/// What to write to `GERRORN` to acknowledge those of `errors` that are
/// active, and no other.
pub const fn gerrorn_acknowledge(gerror: u32, gerrorn: u32, errors: u32) -> u32 {
    gerrorn ^ (gerror_active(gerror, gerrorn) & errors)
}

/// The read or write allocation hint of the three base registers, bit 62.
pub(crate) const BASE_ALLOCATE: u64 = 1 << 62;

/// `STRTAB_BASE` for a linear stream table of 2^`bits` entries at `pa`, or
/// `None` where the table isn't aligned to its size, which the SMMU would
/// round down silently, or doesn't lie below 2^48.
pub const fn strtab_base(pa: u64, bits: u8) -> Option<u64> {
    if bits > crate::size::MAX_STREAM_BITS {
        return None;
    }
    match address(pa, crate::ste::BYTES << bits) {
        Some(pa) => Some(BASE_ALLOCATE | pa),
        None => None,
    }
}

/// `STRTAB_BASE_CFG` for a linear stream table of 2^`bits` entries: `FMT`
/// (17:16) and `SPLIT` (10:6) are 0, `LOG2SIZE` (5:0) is `bits`.
pub const fn strtab_base_cfg(bits: u8) -> u32 {
    bits as u32 & 0x3f
}
