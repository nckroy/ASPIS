// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The GICv3's LPIs (Arm IHI 0069, "LPIs"; kernel specification, "MSI and
//! the GICv3 ITS", K37): how many the kernel takes, the redistributors'
//! property and pending tables, and the allocation bitmap.
//!
//! - **The number** is fixed: 8192 LPIs, INTIDs 8192 to 16383, so the
//!   tables use 14 ID bits. The kernel takes them only when the GIC
//!   supports them on every core and allows that many; otherwise it takes
//!   none, and MSIs through the ITS are unavailable (K37).
//! - **The property table** holds a byte for each LPI: its priority, and
//!   its enable bit. Every redistributor shares it.
//! - **Each redistributor's pending table** holds a bit for each INTID
//!   below 2^14, and must be aligned to 64 KiB. Its first 1 KiB, where the
//!   bits of INTIDs below 8192 would be, is IMPLEMENTATION DEFINED: the
//!   redistributor may keep its own state there, so it must be zero, and
//!   visible to the redistributor, when the table is first given to it
//!   (IHI 0069, "LPI Pending tables"), as `GICR_PENDBASER.PTZ` also
//!   promises. The kernel zeroes and cleans the whole table, and never uses
//!   that 1 KiB.
//! - **The bitmap** records which LPIs a device holds, a bit each.

use crate::regs::{gicd, gicr};

/// The LPIs the kernel takes (K37).
pub const LPI_COUNT: u32 = 8192;
/// The ID bits the LPI tables cover: INTIDs below 2^14.
pub const ID_BITS: u32 = 14;
/// The property table: one byte per LPI, 8 KiB.
pub const PROPERTY_BYTES: u64 = LPI_COUNT as u64;
/// A pending table: one bit per INTID below 2^14, 2 KiB.
pub const PENDING_BYTES: u64 = (1 << ID_BITS) / 8;
/// A pending table's alignment: `GICR_PENDBASER` holds address bits 51:16.
pub const PENDING_ALIGN: u64 = 0x1_0000;
/// The words of the LPI bitmap.
pub const BITMAP_WORDS: usize = LPI_COUNT as usize / 64;

/// An LPI's property byte: priority [`crate::PRIORITY`] in bits 7:2, bit 1
/// RES1 as Linux's `LPI_PROP_DEFAULT_PRIO | LPI_PROP_GROUP1` writes it, and
/// the enable bit 0.
pub const fn property(enabled: bool) -> u8 {
    crate::PRIORITY | 0b10 | enabled as u8
}

/// A disabled LPI's property byte: 0xa2. The boot fills the table with it.
pub const PROPERTY_DISABLED: u8 = property(false);
/// An enabled LPI's property byte: 0xa3.
pub const PROPERTY_ENABLED: u8 = property(true);

/// The most LPIs a `GICD_TYPER` value allows, whatever the kernel takes:
/// 0 without `LPIS`; else the INTIDs from 8192 below 2^(`IDbits` + 1),
/// bounded by 2^(`num_LPIs` + 1) where `num_LPIs` isn't 0.
pub const fn available(typer: u32) -> u64 {
    if typer & gicd::TYPER_LPIS == 0 {
        return 0;
    }
    let id_bits = ((typer >> gicd::TYPER_IDBITS_SHIFT) & 0x1f) + 1;
    let mut n = (1u64 << id_bits).saturating_sub(crate::intid::LPI_BASE as u64);
    let num = (typer >> gicd::TYPER_NUM_LPIS_SHIFT) & 0x1f;
    if num != 0 {
        let cap = 1u64 << (num + 1);
        if cap < n {
            n = cap;
        }
    }
    n
}

/// The LPIs the kernel takes (K37): [`LPI_COUNT`] when the GIC allows at
/// least that many ([`available`]) and `every_core_plpis`, every core's
/// `GICR_TYPER.PLPIS` set; else 0. The architecture makes `IDbits` at
/// least 13 whenever `LPIS` is set, so 0 means a GIC out of spec, or one
/// whose LPIs a core can't take.
pub const fn count(typer: u32, every_core_plpis: bool) -> u32 {
    if every_core_plpis && available(typer) >= LPI_COUNT as u64 {
        LPI_COUNT
    } else {
        0
    }
}

/// Whether a redistributor's `GICR_TYPER` says it supports physical LPIs.
pub const fn plpis(gicr_typer: u64) -> bool {
    gicr_typer & gicr::TYPER_PLPIS != 0
}

/// The redistributor's processor number in a `GICR_TYPER` value, which
/// names it to the ITS where `GITS_TYPER.PTA` is clear.
pub const fn processor_number(gicr_typer: u64) -> u16 {
    (gicr_typer >> gicr::TYPER_PROCESSOR_NUMBER_SHIFT) as u16
}

/// Inner-shareable, the attribute the kernel asks for.
pub const SHAREABILITY_INNER: u64 = 1;
/// Normal memory, inner write-back, read- and write-allocate.
pub const CACHE_RAWAWB: u64 = 0b111;
/// Normal memory, non-cacheable.
pub const CACHE_NC: u64 = 0b001;
/// Where `GICR_PROPBASER`, `GICR_PENDBASER`, `GITS_CBASER` and
/// `GITS_BASER<n>` keep their shareability: bits 11:10.
pub const SHAREABILITY_SHIFT: u32 = 10;

/// The shareability a table's base register reads back.
pub const fn shareability(readback: u64) -> u64 {
    (readback >> SHAREABILITY_SHIFT) & 3
}

/// Whether the kernel rewrites a table's base register non-cacheable: it
/// read back non-shareable (0), or the reserved 0b11, which the kernel
/// treats as non-shareable. The GIC then doesn't snoop the caches for the
/// table, as Linux's `its_cpu_init_lpis` and `its_setup_baser` take a
/// readback of 0.
pub const fn rewrite_nc(readback: u64) -> bool {
    matches!(shareability(readback), 0 | 3)
}

/// Whether the CPU's writes to a table must be cleaned to the point of
/// coherency, as Linux's `gic_flush_dcache_to_poc` does: whenever the
/// readback's shareability isn't the inner-shareable the kernel wrote.
/// Outer Shareable (0b10) keeps write-back attributes, but stores that only
/// `DSB ISHST` orders aren't guaranteed visible to an observer that uses
/// the memory as Outer Shareable (mismatched shareability), so Linux
/// flushes on any mismatch.
pub const fn needs_flush(readback: u64) -> bool {
    shareability(readback) != SHAREABILITY_INNER
}

/// What programming a table's base register settled ([`program`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Programmed {
    /// Whether the register kept the inner-shareable write-back attributes;
    /// if not, it was written non-shareable and non-cacheable.
    pub cacheable: bool,
    /// Whether the CPU's writes to the table must be cleaned to the point
    /// of coherency ([`needs_flush`] of the first readback).
    pub flush: bool,
    /// The register's last readback.
    pub readback: u64,
}

/// Programs a table's base register, `GICR_PROPBASER`, `GICR_PENDBASER`,
/// `GITS_CBASER` or a `GITS_BASER<n>`, as Linux's `its_cpu_init_lpis`,
/// `its_setup_baser` and `its_alloc_tables` do: `write(c)` writes the
/// register's value with the write-back attributes when `c` is true, or
/// non-shareable and non-cacheable when it is false, and returns what the
/// register then reads back. The first write uses `cacheable`; when that
/// was true and the readback is non-shareable or the reserved 0b11
/// ([`rewrite_nc`]), the register is written again non-cacheable. Every
/// shareability but the inner-shareable written makes the CPU's writes to
/// the table be cleaned ([`needs_flush`]), Outer Shareable included.
pub fn program(cacheable: bool, mut write: impl FnMut(bool) -> u64) -> Programmed {
    let first = write(cacheable);
    let flush = needs_flush(first);
    if cacheable && rewrite_nc(first) {
        Programmed {
            cacheable: false,
            flush,
            readback: write(false),
        }
    } else {
        Programmed {
            cacheable,
            flush,
            readback: first,
        }
    }
}

/// `GICR_PROPBASER` for the property table at `pa`: `IDbits` (bits 4:0)
/// 13, for 14 ID bits; InnerCache (9:7) and Shareability (11:10)
/// inner-shareable write-back, or non-shareable and non-cacheable when
/// `coherent` is false; the address in 51:12; OuterCache (58:56) 0, the
/// same as inner.
pub const fn propbaser(pa: u64, coherent: bool) -> u64 {
    let (cache, share) = attrs(coherent);
    (ID_BITS as u64 - 1) | cache << 7 | share << SHAREABILITY_SHIFT | (pa & addr_mask(12))
}

/// `GICR_PENDBASER` for a pending table at `pa`, aligned to 64 KiB: PTZ
/// (bit 62), the table is zero; the same attributes as [`propbaser`]; the
/// address in 51:16.
pub const fn pendbaser(pa: u64, coherent: bool) -> u64 {
    let (cache, share) = attrs(coherent);
    1 << 62 | cache << 7 | share << SHAREABILITY_SHIFT | (pa & addr_mask(16))
}

/// The attributes for a coherent or a non-coherent table.
const fn attrs(coherent: bool) -> (u64, u64) {
    if coherent {
        (CACHE_RAWAWB, SHAREABILITY_INNER)
    } else {
        (CACHE_NC, 0)
    }
}

/// Address bits 51 down to `low`.
const fn addr_mask(low: u32) -> u64 {
    ((1 << 52) - 1) & !((1 << low) - 1)
}

/// Whether bit `i` of `bits` is set.
pub fn is_set(bits: &[u64], i: usize) -> bool {
    bits.get(i / 64).is_some_and(|w| w & 1 << (i % 64) != 0)
}

/// Sets or clears bits `[start, start + count)` of `bits`; those past its
/// end are ignored.
pub fn set_range(bits: &mut [u64], start: usize, count: usize, value: bool) {
    for i in start..start.saturating_add(count) {
        if let Some(w) = bits.get_mut(i / 64) {
            if value {
                *w |= 1 << (i % 64);
            } else {
                *w &= !(1 << (i % 64));
            }
        }
    }
}

/// Takes the first run of `count` clear bits among the first `total` of
/// `bits`, sets them, and returns the first's index; `None` if there is no
/// such run or `count` is 0.
pub fn alloc(bits: &mut [u64], total: usize, count: usize) -> Option<usize> {
    if count == 0 {
        return None;
    }
    let total = total.min(bits.len() * 64);
    let mut run = 0;
    for i in 0..total {
        if is_set(bits, i) {
            run = 0;
            continue;
        }
        run += 1;
        if run == count {
            let start = i + 1 - count;
            set_range(bits, start, count, true);
            return Some(start);
        }
    }
    None
}

/// Frees bits `[start, start + count)`.
pub fn free(bits: &mut [u64], start: usize, count: usize) {
    set_range(bits, start, count, false);
}
